// SPDX-License-Identifier: EPL-2.0

// che-local-oidc is a lightweight local-development RS256 OIDC JWKS & token issuer
// bound strictly to loopback by default so operators can deploy and test che-ssh-ca,
// che-agent, and che-ssh-auth locally without needing an external Entra ID tenant.
package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

type oidcConfig struct {
	Addr             string
	AllowNonLoopback bool
	TokenSecret      string
	Issuer           string
	Audience         string
	LocalUser        string
	Groups           string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], nil); err != nil {
		log.Fatalf("che-local-oidc: %v", err)
	}
}

func parseConfig(args []string) (oidcConfig, error) {
	fs := flag.NewFlagSet("che-local-oidc", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var cfg oidcConfig
	fs.StringVar(&cfg.Addr, "addr", "127.0.0.1:18080", "HTTP listen address (must be loopback unless --allow-non-loopback)")
	fs.BoolVar(&cfg.AllowNonLoopback, "allow-non-loopback", false, "Explicitly permit binding che-local-oidc outside 127.0.0.0/8 or ::1")
	fs.StringVar(&cfg.TokenSecret, "token-secret", os.Getenv("CHE_LOCAL_OIDC_TOKEN_SECRET"), "Optional bearer secret required on /token when non-empty")
	fs.StringVar(&cfg.Issuer, "issuer", "http://127.0.0.1:18080/local-tenant/v2.0", "OIDC issuer URL")
	fs.StringVar(&cfg.Audience, "audience", "che-local-client", "OIDC audience / client ID")
	fs.StringVar(&cfg.LocalUser, "user", defaultLocalUser(), "Default local user UPN")
	fs.StringVar(&cfg.Groups, "groups", "local-devs,local-copilot", "Comma-separated default local group OIDs")

	if err := fs.Parse(args); err != nil {
		return oidcConfig{}, err
	}
	return cfg, nil
}

func buildHandler(cfg oidcConfig, priv *rsa.PrivateKey) (http.Handler, error) {
	if priv == nil {
		var err error
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, fmt.Errorf("generate RSA key: %w", err)
		}
	}
	const kid = "local-dev-rsa-1"

	nB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes())
	eB64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes())
	expectedSecret := strings.TrimSpace(cfg.TokenSecret)

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/discovery/v2.0/keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"use": "sig",
				"alg": "RS256",
				"kid": kid,
				"n":   nB64,
				"e":   eB64,
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if expectedSecret != "" {
			got := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
			if subtle.ConstantTimeCompare([]byte(got), []byte(expectedSecret)) != 1 {
				http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
				return
			}
		}
		u := strings.TrimSpace(r.URL.Query().Get("user"))
		if u == "" {
			u = cfg.LocalUser
		}
		gRaw := strings.TrimSpace(r.URL.Query().Get("groups"))
		if gRaw == "" {
			gRaw = cfg.Groups
		}
		var gList []string
		for _, g := range strings.Split(gRaw, ",") {
			if t := strings.TrimSpace(g); t != "" {
				gList = append(gList, t)
			}
		}

		hdr, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
		now := time.Now().UTC()
		claimMap := map[string]any{
			"iss":                cfg.Issuer,
			"aud":                cfg.Audience,
			"sub":                "local-" + u,
			"oid":                "local-" + u,
			"preferred_username": u,
			"groups":             gList,
			"iat":                now.Add(-1 * time.Minute).Unix(),
			"nbf":                now.Add(-1 * time.Minute).Unix(),
			"exp":                now.Add(8 * time.Hour).Unix(),
		}
		if nonce := strings.TrimSpace(r.URL.Query().Get("nonce")); nonce != "" {
			claimMap["nonce"] = nonce
		}
		claims, _ := json.Marshal(claimMap)
		signingInput := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(claims)
		digest := sha256.Sum256([]byte(signingInput))
		sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		jwt := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id_token": jwt,
			"user":     u,
			"groups":   gList,
		})
	})

	return mux, nil
}

func run(ctx context.Context, args []string, ready chan<- string) error {
	cfg, err := parseConfig(args)
	if err != nil {
		return err
	}
	return runServer(ctx, cfg, ready)
}

func runServer(ctx context.Context, cfg oidcConfig, ready chan<- string) error {
	if !cfg.AllowNonLoopback && !isLoopbackListenAddr(cfg.Addr) {
		return fmt.Errorf("refusing to bind non-loopback address %q without --allow-non-loopback", cfg.Addr)
	}

	handler, err := buildHandler(cfg, nil)
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.Addr, err)
	}

	srv := &http.Server{
		Addr:              ln.Addr().String(),
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	if ready != nil {
		ready <- ln.Addr().String()
	}

	log.Printf("che-local-oidc listening on %s (issuer=%s user=%s)", ln.Addr().String(), cfg.Issuer, cfg.LocalUser)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}
	<-done
	return nil
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func defaultLocalUser() string {
	u := strings.TrimSpace(os.Getenv("USER"))
	if u == "" {
		u = "dev"
	}
	return u + "@localhost"
}
