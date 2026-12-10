// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/sshca"
)

func main() {
	var (
		listenAddr  = flag.String("listen", envOrDefault("CHE_SSH_CA_LISTEN", ":8080"), "HTTP listen address")
		caKeyPath   = flag.String("ca-key", os.Getenv("CHE_SSH_CA_KEY_PATH"), "Path to Ed25519 CA private key PEM (auto-generated if missing)")
		autoGen     = flag.Bool("auto-generate-key", envBoolOrDefault("CHE_SSH_CA_AUTO_GENERATE", true), "Auto-generate CA keypair if missing")
		defaultTTL  = flag.Duration("ttl", envDurationOrDefault("CHE_SSH_CA_TTL", sshca.DefaultCertTTL), "Default OpenSSH user certificate TTL")
		maxTTL      = flag.Duration("max-ttl", envDurationOrDefault("CHE_SSH_CA_MAX_TTL", sshca.DefaultMaxCertTTL), "Maximum OpenSSH user certificate TTL")
		extraPrinc  = flag.String("extra-principals", envOrDefault("CHE_SSH_CA_EXTRA_PRINCIPALS", "dev"), "Comma-separated extra principals added to every signed user cert")
		entraTenant = flag.String("entra-tenant", os.Getenv("ENTRA_TENANT_ID"), "Azure Entra ID tenant ID (derives default issuer and JWKS URL)")
		issuerURL   = flag.String("issuer", os.Getenv("ENTRA_ISSUER_URL"), "Expected OIDC JWT issuer (iss)")
		audience    = flag.String("audience", os.Getenv("ENTRA_AUDIENCE"), "Expected OIDC JWT audience (aud / client ID)")
		jwksURL     = flag.String("jwks-url", os.Getenv("ENTRA_JWKS_URL"), "OIDC JWKS discovery URL")
		auditURL    = flag.String("audit-url", os.Getenv("CHE_AUDIT_URL"), "Optional audit sink base URL (POST /v1/audit)")
		tlsCert     = flag.String("tls-cert", os.Getenv("CHE_SSH_CA_TLS_CERT"), "Optional TLS certificate file")
		tlsKey      = flag.String("tls-key", os.Getenv("CHE_SSH_CA_TLS_KEY"), "Optional TLS private key file")
	)
	flag.Parse()

	tenant := strings.TrimSpace(*entraTenant)
	iss := strings.TrimSpace(*issuerURL)
	jwks := strings.TrimSpace(*jwksURL)
	if tenant != "" {
		if iss == "" {
			iss = fmt.Sprintf("https://login.microsoftonline.com/%s/v2.0", tenant)
		}
		if jwks == "" {
			jwks = fmt.Sprintf("https://login.microsoftonline.com/%s/discovery/v2.0/keys", tenant)
		}
	}

	var extras []string
	for _, p := range strings.Split(*extraPrinc, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			extras = append(extras, p)
		}
	}

	ca, err := sshca.NewCA(sshca.CAConfig{
		PrivateKeyPath:        strings.TrimSpace(*caKeyPath),
		AutoGenerate:          *autoGen,
		DefaultTTL:            *defaultTTL,
		MaxTTL:                *maxTTL,
		ExtraPrincipals:       extras,
		IncludeGroupsMetadata: true,
	})
	if err != nil {
		log.Fatalf("che-ssh-ca: init CA failed: %v", err)
	}

	verifier, err := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{
		Issuer:   iss,
		Audience: strings.TrimSpace(*audience),
		JWKSURL:  jwks,
	})
	if err != nil {
		log.Fatalf("che-ssh-ca: init OIDC verifier failed: %v", err)
	}

	handler, err := sshca.NewServer(sshca.ServerConfig{
		CA:       ca,
		Verifier: verifier,
		AuditURL: strings.TrimSpace(*auditURL),
	})
	if err != nil {
		log.Fatalf("che-ssh-ca: init HTTP server failed: %v", err)
	}

	httpServer := &http.Server{
		Addr:              *listenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	log.Printf("che-ssh-ca listening on %s (CA fingerprint: %s, issuer: %s)", *listenAddr, ca.FingerprintSHA256(), iss)
	if *tlsCert != "" && *tlsKey != "" {
		err = httpServer.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		err = httpServer.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("che-ssh-ca: server error: %v", err)
	}
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBoolOrDefault(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	return strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes")
}

func envDurationOrDefault(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback
	}
	return d
}
