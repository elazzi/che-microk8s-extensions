// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
	"github.com/elazzi/che-microk8s-extensions/pkg/policy"
)

func main() {
	var (
		addr            = flag.String("addr", envOrDefault("POLICY_WEBHOOK_ADDR", ":8443"), "HTTP/TLS listen address")
		tlsCert         = flag.String("tls-cert", os.Getenv("POLICY_TLS_CERT"), "Path to TLS certificate PEM (optional; plain HTTP if empty)")
		tlsKey          = flag.String("tls-key", os.Getenv("POLICY_TLS_KEY"), "Path to TLS private key PEM (optional; plain HTTP if empty)")
		configPath      = flag.String("policy-config", envOrDefault("POLICY_CONFIG_PATH", "/etc/che-policy/policy.yaml"), "Path to YAML template/Copilot policy catalog")
		auditFile       = flag.String("audit-file", os.Getenv("AUDIT_LOG_FILE"), "Path to append-only JSONL audit file")
		auditURL        = flag.String("audit-url", os.Getenv("AUDIT_REMOTE_URL"), "Optional remote audit sink URL (e.g. http://che-lifecycle-controller:8090/v1/audit)")
		stampSecret     = flag.String("stamp-secret", os.Getenv("POLICY_STAMP_SECRET"), "Shared HMAC secret for anti-spoofing policy stamps (prefer POLICY_STAMP_SECRET or --stamp-secret-file)")
		stampSecretFile = flag.String("stamp-secret-file", os.Getenv("POLICY_STAMP_SECRET_FILE"), "Path to 0600 file containing shared HMAC stamp secret")
		requireCatalog  = flag.Bool("require-catalog-template", envOrDefault("POLICY_REQUIRE_CATALOG_TEMPLATE", "true") != "false", "Deny DevWorkspace CRs missing a registered catalog template annotation/label")
		reloadInterval  = flag.Duration("reload-interval", 30*time.Second, "ConfigMap policy reload interval (0 to disable)")
	)
	flag.Parse()

	resolvedStamp := strings.TrimSpace(*stampSecret)
	if strings.TrimSpace(*stampSecretFile) != "" {
		raw, err := os.ReadFile(strings.TrimSpace(*stampSecretFile))
		if err != nil {
			log.Fatalf("read --stamp-secret-file %q: %v", *stampSecretFile, err)
		}
		resolvedStamp = strings.TrimSpace(string(raw))
	}

	store, err := policy.NewFileConfigStore(*configPath)
	if err != nil {
		log.Fatalf("load policy config %q: %v", *configPath, err)
	}

	auditLogger, err := audit.NewLogger(audit.Config{
		FilePath:     *auditFile,
		MirrorWriter: os.Stdout,
		RemoteURL:    *auditURL,
	})
	if err != nil {
		log.Fatalf("initialize audit logger: %v", err)
	}
	defer func() {
		if err := auditLogger.Close(); err != nil {
			log.Printf("close audit logger: %v", err)
		}
	}()

	var engineOpts []policy.EngineOption
	engineOpts = append(engineOpts, policy.WithAuditRecorder(auditLogger), policy.WithRequireCatalogTemplate(*requireCatalog))
	if resolvedStamp != "" {
		engineOpts = append(engineOpts, policy.WithStampSecret([]byte(resolvedStamp)))
	}

	engine, err := policy.NewEngine(store, engineOpts...)
	if err != nil {
		log.Fatalf("initialize policy engine: %v", err)
	}

	srv := policy.NewServer(engine, auditLogger)
	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *reloadInterval > 0 {
		go func() {
			ticker := time.NewTicker(*reloadInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := store.Reload(); err != nil {
						log.Printf("policy config reload failed: %v", err)
					}
				}
			}
		}()
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			log.Printf("http server shutdown: %v", err)
		}
	}()

	log.Printf("che-policy-webhook listening on %s (config=%s tls=%v)", *addr, *configPath, *tlsCert != "")
	if *tlsCert != "" && *tlsKey != "" {
		err = httpServer.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		err = httpServer.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server failed: %v", err)
	}
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
