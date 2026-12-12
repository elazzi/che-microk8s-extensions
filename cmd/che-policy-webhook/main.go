// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
	"crypto/tls"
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
	"sync"
	"syscall"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
	"github.com/elazzi/che-microk8s-extensions/pkg/policy"
)

type webhookConfig struct {
	Addr              string
	TLSCert           string
	TLSKey            string
	ConfigPath        string
	AuditFile         string
	AuditURL          string
	StampSecret       string
	StampSecretFile   string
	RequireCatalog    bool
	ReloadInterval    time.Duration
	LifecycleURL      string
	InternalToken     string
	InternalTokenFile string
	SyncInterval      time.Duration
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], nil); err != nil {
		log.Fatalf("che-policy-webhook: %v", err)
	}
}

func parseConfig(args []string) (webhookConfig, error) {
	fs := flag.NewFlagSet("che-policy-webhook", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var cfg webhookConfig
	fs.StringVar(&cfg.Addr, "addr", envOrDefault("POLICY_WEBHOOK_ADDR", ":8443"), "HTTP/TLS listen address")
	fs.StringVar(&cfg.TLSCert, "tls-cert", os.Getenv("POLICY_TLS_CERT"), "Path to TLS certificate PEM (optional; plain HTTP if empty)")
	fs.StringVar(&cfg.TLSKey, "tls-key", os.Getenv("POLICY_TLS_KEY"), "Path to TLS private key PEM (optional; plain HTTP if empty)")
	fs.StringVar(&cfg.ConfigPath, "policy-config", envOrDefault("POLICY_CONFIG_PATH", "/etc/che-policy/policy.yaml"), "Path to YAML template/Copilot policy catalog")
	fs.StringVar(&cfg.AuditFile, "audit-file", os.Getenv("AUDIT_LOG_FILE"), "Path to append-only JSONL audit file")
	fs.StringVar(&cfg.AuditURL, "audit-url", os.Getenv("AUDIT_REMOTE_URL"), "Optional remote audit sink URL (e.g. http://che-lifecycle-controller:8090/v1/audit)")
	fs.StringVar(&cfg.StampSecret, "stamp-secret", os.Getenv("POLICY_STAMP_SECRET"), "Shared HMAC secret for anti-spoofing policy stamps (prefer POLICY_STAMP_SECRET or --stamp-secret-file)")
	fs.StringVar(&cfg.StampSecretFile, "stamp-secret-file", os.Getenv("POLICY_STAMP_SECRET_FILE"), "Path to 0600 file containing shared HMAC stamp secret")
	fs.BoolVar(&cfg.RequireCatalog, "require-catalog-template", envOrDefault("POLICY_REQUIRE_CATALOG_TEMPLATE", "true") != "false", "Deny DevWorkspace CRs missing a registered catalog template annotation/label")
	fs.DurationVar(&cfg.ReloadInterval, "reload-interval", 30*time.Second, "ConfigMap policy reload interval (0 to disable)")
	fs.StringVar(&cfg.LifecycleURL, "lifecycle-url", os.Getenv("CHE_LIFECYCLE_URL"), "Optional che-lifecycle-controller base URL for hot-syncing /v1/internal/runtime-policy")
	fs.StringVar(&cfg.InternalToken, "internal-api-token", os.Getenv("CHE_INTERNAL_API_TOKEN"), "Optional X-Che-Internal-Token sent to che-lifecycle-controller")
	fs.StringVar(&cfg.InternalTokenFile, "internal-api-token-file", os.Getenv("CHE_INTERNAL_API_TOKEN_FILE"), "Optional path to 0600 file containing CHE_INTERNAL_API_TOKEN")
	fs.DurationVar(&cfg.SyncInterval, "sync-interval", 15*time.Second, "Control-plane runtime-policy hot-sync interval when --lifecycle-url is set")

	if err := fs.Parse(args); err != nil {
		return webhookConfig{}, err
	}
	return cfg, nil
}

func resolveInternalToken(rawTok, fileTok string) string {
	if p := strings.TrimSpace(fileTok); p != "" {
		if raw, err := os.ReadFile(p); err == nil {
			return strings.TrimSpace(string(raw))
		}
	}
	return strings.TrimSpace(rawTok)
}

func run(ctx context.Context, args []string, ready chan<- string) error {
	cfg, err := parseConfig(args)
	if err != nil {
		return err
	}
	return runServer(ctx, cfg, ready)
}

func runServer(ctx context.Context, cfg webhookConfig, ready chan<- string) error {
	resolvedStamp := strings.TrimSpace(cfg.StampSecret)
	if strings.TrimSpace(cfg.StampSecretFile) != "" {
		raw, err := os.ReadFile(strings.TrimSpace(cfg.StampSecretFile))
		if err != nil {
			return fmt.Errorf("read --stamp-secret-file %q: %w", cfg.StampSecretFile, err)
		}
		resolvedStamp = strings.TrimSpace(string(raw))
	}

	store, err := policy.NewFileConfigStore(cfg.ConfigPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && strings.TrimSpace(cfg.LifecycleURL) != "" {
			store, err = policy.NewConfigStore(&policy.PolicyConfig{RequireCatalogTemplate: cfg.RequireCatalog})
		}
		if err != nil {
			return fmt.Errorf("load policy config %q: %w", cfg.ConfigPath, err)
		}
	}

	auditLogger, err := audit.NewLogger(audit.Config{
		FilePath:     cfg.AuditFile,
		MirrorWriter: os.Stdout,
		RemoteURL:    cfg.AuditURL,
	})
	if err != nil {
		return fmt.Errorf("initialize audit logger: %w", err)
	}
	defer func() {
		if cErr := auditLogger.Close(); cErr != nil {
			log.Printf("close audit logger: %v", cErr)
		}
	}()

	var engineOpts []policy.EngineOption
	engineOpts = append(engineOpts, policy.WithAuditRecorder(auditLogger), policy.WithRequireCatalogTemplate(cfg.RequireCatalog))
	if resolvedStamp != "" {
		engineOpts = append(engineOpts, policy.WithStampSecret([]byte(resolvedStamp)))
	}

	engine, err := policy.NewEngine(store, engineOpts...)
	if err != nil {
		return fmt.Errorf("initialize policy engine: %w", err)
	}

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.Addr, err)
	}

	srv := policy.NewServer(engine, auditLogger)
	httpServer := &http.Server{
		Addr:              ln.Addr().String(),
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	resolvedInternal := resolveInternalToken(cfg.InternalToken, cfg.InternalTokenFile)
	if strings.TrimSpace(cfg.LifecycleURL) != "" {
		engine.StartControlPlaneSync(runCtx, cfg.LifecycleURL, resolvedInternal, cfg.SyncInterval)
	}

	var wg sync.WaitGroup
	if cfg.ReloadInterval > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(cfg.ReloadInterval)
			defer ticker.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case <-ticker.C:
					if rErr := store.Reload(); rErr != nil {
						log.Printf("policy config reload failed: %v", rErr)
					}
				}
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		<-runCtx.Done()
		shutdownCtx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer scancel()
		if sErr := httpServer.Shutdown(shutdownCtx); sErr != nil {
			log.Printf("http server shutdown: %v", sErr)
		}
	}()

	if ready != nil {
		ready <- ln.Addr().String()
	}

	log.Printf("che-policy-webhook listening on %s (config=%s lifecycle=%s tls=%v)", ln.Addr().String(), cfg.ConfigPath, strings.TrimSpace(cfg.LifecycleURL), cfg.TLSCert != "")
	if cfg.TLSCert != "" && cfg.TLSKey != "" {
		err = httpServer.ServeTLS(ln, cfg.TLSCert, cfg.TLSKey)
	} else {
		err = httpServer.Serve(ln)
	}
	cancel()
	wg.Wait()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("server failed: %w", err)
	}
	return nil
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
