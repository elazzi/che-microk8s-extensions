// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/sshca"
)

type sshCAConfig struct {
	ListenAddr       string
	CAKeyPath        string
	AutoGen          bool
	DefaultTTL       time.Duration
	MaxTTL           time.Duration
	ExtraPrincipals  string
	PermitAgentFwd   bool
	EntraTenant      string
	IssuerURL        string
	Audience         string
	JWKSURL          string
	AuditURL         string
	LifecycleURL     string
	InternalAPIToken string
	SyncInterval     time.Duration
	TLSCert          string
	TLSKey           string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], nil); err != nil {
		log.Fatalf("che-ssh-ca: %v", err)
	}
}

func parseConfig(args []string) (sshCAConfig, error) {
	fs := flag.NewFlagSet("che-ssh-ca", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var cfg sshCAConfig
	fs.StringVar(&cfg.ListenAddr, "listen", envOrDefault("CHE_SSH_CA_LISTEN", ":8080"), "HTTP listen address")
	fs.StringVar(&cfg.CAKeyPath, "ca-key", os.Getenv("CHE_SSH_CA_KEY_PATH"), "Path to Ed25519 CA private key PEM (auto-generated if missing)")
	fs.BoolVar(&cfg.AutoGen, "auto-generate-key", envBoolOrDefault("CHE_SSH_CA_AUTO_GENERATE", true), "Auto-generate CA keypair if missing")
	fs.DurationVar(&cfg.DefaultTTL, "ttl", envDurationOrDefault("CHE_SSH_CA_TTL", sshca.DefaultCertTTL), "Default OpenSSH user certificate TTL")
	fs.DurationVar(&cfg.MaxTTL, "max-ttl", envDurationOrDefault("CHE_SSH_CA_MAX_TTL", sshca.DefaultMaxCertTTL), "Maximum OpenSSH user certificate TTL")
	fs.StringVar(&cfg.ExtraPrincipals, "extra-principals", envOrDefault("CHE_SSH_CA_EXTRA_PRINCIPALS", "dev"), "Comma-separated extra principals added to every signed user cert")
	fs.BoolVar(&cfg.PermitAgentFwd, "permit-agent-forwarding", envBoolOrDefault("CHE_SSH_CA_PERMIT_AGENT_FORWARDING", false), "Enable permit-agent-forwarding extension on issued SSH certificates")
	fs.StringVar(&cfg.EntraTenant, "entra-tenant", os.Getenv("ENTRA_TENANT_ID"), "Azure Entra ID tenant ID (derives default issuer and JWKS URL)")
	fs.StringVar(&cfg.IssuerURL, "issuer", os.Getenv("ENTRA_ISSUER_URL"), "Expected OIDC JWT issuer (iss)")
	fs.StringVar(&cfg.Audience, "audience", os.Getenv("ENTRA_AUDIENCE"), "Expected OIDC JWT audience (aud / client ID)")
	fs.StringVar(&cfg.JWKSURL, "jwks-url", os.Getenv("ENTRA_JWKS_URL"), "OIDC JWKS discovery URL")
	fs.StringVar(&cfg.AuditURL, "audit-url", os.Getenv("CHE_AUDIT_URL"), "Optional audit sink base URL (POST /v1/audit)")
	fs.StringVar(&cfg.LifecycleURL, "lifecycle-url", os.Getenv("CHE_LIFECYCLE_URL"), "Optional lifecycle controller base URL for SCIM revocation checks and runtime-policy sync")
	fs.StringVar(&cfg.InternalAPIToken, "internal-api-token", os.Getenv("CHE_INTERNAL_API_TOKEN"), "Optional X-Che-Internal-Token sent to lifecycle controller")
	fs.DurationVar(&cfg.SyncInterval, "sync-interval", envDurationOrDefault("CHE_SSH_CA_SYNC_INTERVAL", 15*time.Second), "Control-plane runtime-policy hot-sync interval when --lifecycle-url is set")
	fs.StringVar(&cfg.TLSCert, "tls-cert", os.Getenv("CHE_SSH_CA_TLS_CERT"), "Optional TLS certificate file")
	fs.StringVar(&cfg.TLSKey, "tls-key", os.Getenv("CHE_SSH_CA_TLS_KEY"), "Optional TLS private key file")

	if err := fs.Parse(args); err != nil {
		return sshCAConfig{}, err
	}
	return cfg, nil
}

func resolveEntraEndpoints(tenantRaw, issuerRaw, jwksRaw string) (string, string) {
	tenant := strings.TrimSpace(tenantRaw)
	iss := strings.TrimSpace(issuerRaw)
	jwks := strings.TrimSpace(jwksRaw)
	if tenant != "" {
		if iss == "" {
			iss = fmt.Sprintf("https://login.microsoftonline.com/%s/v2.0", tenant)
		}
		if jwks == "" {
			jwks = fmt.Sprintf("https://login.microsoftonline.com/%s/discovery/v2.0/keys", tenant)
		}
	}
	return iss, jwks
}

func buildHandler(cfg sshCAConfig) (http.Handler, *sshca.CA, string, error) {
	iss, jwks := resolveEntraEndpoints(cfg.EntraTenant, cfg.IssuerURL, cfg.JWKSURL)

	extras := make([]string, 0)
	for _, p := range strings.Split(cfg.ExtraPrincipals, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			extras = append(extras, p)
		}
	}

	ca, err := sshca.NewCA(sshca.CAConfig{
		PrivateKeyPath:        strings.TrimSpace(cfg.CAKeyPath),
		AutoGenerate:          cfg.AutoGen,
		DefaultTTL:            cfg.DefaultTTL,
		MaxTTL:                cfg.MaxTTL,
		ExtraPrincipals:       extras,
		IncludeGroupsMetadata: true,
		PermitAgentForwarding: cfg.PermitAgentFwd,
	})
	if err != nil {
		return nil, nil, "", fmt.Errorf("init CA failed: %w", err)
	}

	verifier, err := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{
		Issuer:   iss,
		Audience: strings.TrimSpace(cfg.Audience),
		JWKSURL:  jwks,
	})
	if err != nil {
		return nil, nil, "", fmt.Errorf("init OIDC verifier failed: %w", err)
	}

	handler, err := sshca.NewServer(sshca.ServerConfig{
		CA:               ca,
		Verifier:         verifier,
		AuditURL:         strings.TrimSpace(cfg.AuditURL),
		LifecycleURL:     strings.TrimSpace(cfg.LifecycleURL),
		InternalAPIToken: strings.TrimSpace(cfg.InternalAPIToken),
	})
	if err != nil {
		return nil, nil, "", fmt.Errorf("init HTTP server failed: %w", err)
	}

	return handler, ca, iss, nil
}

func run(ctx context.Context, args []string, ready chan<- string) error {
	cfg, err := parseConfig(args)
	if err != nil {
		return err
	}
	return runServer(ctx, cfg, ready)
}

func runServer(ctx context.Context, cfg sshCAConfig, ready chan<- string) error {
	handler, ca, iss, err := buildHandler(cfg)
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.ListenAddr, err)
	}

	httpServer := &http.Server{
		Addr:              ln.Addr().String(),
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	if strings.TrimSpace(cfg.LifecycleURL) != "" {
		startRuntimePolicySync(runCtx, cfg.LifecycleURL, cfg.InternalAPIToken, cfg.SyncInterval, ca)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		<-runCtx.Done()
		shutdownCtx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer scancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	if ready != nil {
		ready <- ln.Addr().String()
	}

	log.Printf("che-ssh-ca listening on %s (CA fingerprint: %s, issuer: %s)", ln.Addr().String(), ca.FingerprintSHA256(), iss)
	if cfg.TLSCert != "" && cfg.TLSKey != "" {
		err = httpServer.ServeTLS(ln, cfg.TLSCert, cfg.TLSKey)
	} else {
		err = httpServer.Serve(ln)
	}
	cancel()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("server error: %w", err)
	}
	<-done
	return nil
}

func syncRuntimePolicyOnce(ctx context.Context, client *http.Client, lifecycleURL, internalToken string, ca *sshca.CA) error {
	base := strings.TrimRight(strings.TrimSpace(lifecycleURL), "/")
	if base == "" || ca == nil {
		return nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, base+"/v1/internal/runtime-policy", nil)
	if err != nil {
		return err
	}
	if tok := strings.TrimSpace(internalToken); tok != "" {
		req.Header.Set("X-Che-Internal-Token", tok)
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET /v1/internal/runtime-policy returned HTTP %d", resp.StatusCode)
	}
	var snap struct {
		SSHCertTTL         string `json:"ssh_cert_ttl"`
		DeploymentSettings *struct {
			SSHCertTTL string `json:"ssh_cert_ttl"`
		} `json:"deployment_settings"`
	}
	if err := json.Unmarshal(body, &snap); err != nil {
		return err
	}
	rawTTL := strings.TrimSpace(snap.SSHCertTTL)
	if rawTTL == "" && snap.DeploymentSettings != nil {
		rawTTL = strings.TrimSpace(snap.DeploymentSettings.SSHCertTTL)
	}
	if rawTTL != "" {
		if d, err := time.ParseDuration(rawTTL); err == nil && d > 0 {
			ca.SetDefaultTTL(d)
		}
	}
	return nil
}

func startRuntimePolicySync(ctx context.Context, lifecycleURL, internalToken string, interval time.Duration, ca *sshca.CA) {
	base := strings.TrimRight(strings.TrimSpace(lifecycleURL), "/")
	if base == "" || ca == nil {
		return
	}
	if interval <= 0 {
		interval = 15 * time.Second
	}
	client := &http.Client{Timeout: 5 * time.Second}
	go func() {
		_ = syncRuntimePolicyOnce(ctx, client, base, internalToken, ca)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = syncRuntimePolicyOnce(ctx, client, base, internalToken, ca)
			}
		}
	}()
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
