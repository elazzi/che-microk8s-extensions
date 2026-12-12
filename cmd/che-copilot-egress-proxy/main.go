// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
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
	"github.com/elazzi/che-microk8s-extensions/pkg/copilotproxy"
)

type proxyCLIConfig struct {
	Addr                 string
	AdminAddr            string
	ConfigPath           string
	EnterpriseDomains    string
	EnterpriseDomainOnly bool
	AllowPublicGitHub    bool
	InternalToken        string
	AdminTokenFile       string
	LifecycleURL         string
	SyncInterval         time.Duration
	AuditFile            string
	AuditURL             string
	ReloadInterval       time.Duration
}

type proxyBoundAddrs struct {
	ProxyAddr string
	AdminAddr string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], nil); err != nil {
		log.Fatalf("che-copilot-egress-proxy: %v", err)
	}
}

func parseConfig(args []string) (proxyCLIConfig, error) {
	fs := flag.NewFlagSet("che-copilot-egress-proxy", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	defaultTok := strings.TrimSpace(os.Getenv("CHE_INTERNAL_API_TOKEN"))
	if defaultTok == "" {
		defaultTok = strings.TrimSpace(os.Getenv("COPILOT_PROXY_ADMIN_TOKEN"))
	}

	var cfg proxyCLIConfig
	fs.StringVar(&cfg.Addr, "addr", envOrDefault("PROXY_LISTEN_ADDR", ":3128"), "HTTP/HTTPS CONNECT proxy listen address")
	fs.StringVar(&cfg.AdminAddr, "admin-addr", os.Getenv("COPILOT_PROXY_ADMIN_ADDR"), "Optional separate internal admin listen address for /v1/pods, /v1/audit, /v1/policy, and /metrics")
	fs.StringVar(&cfg.ConfigPath, "config", os.Getenv("COPILOT_PROXY_CONFIG"), "Optional path to YAML egress policy config")
	fs.StringVar(&cfg.EnterpriseDomains, "enterprise-domains", os.Getenv("COPILOT_ENTERPRISE_DOMAINS"), "Comma-separated GHE Data Residency domains (e.g. contoso.ghe.com)")
	fs.BoolVar(&cfg.EnterpriseDomainOnly, "enterprise-domain-only", envBool("COPILOT_ENTERPRISE_DOMAIN_ONLY", true), "Block personal github.com and permit only GitHub Copilot Enterprise hosts")
	fs.BoolVar(&cfg.AllowPublicGitHub, "allow-public-github", envBool("COPILOT_ALLOW_PUBLIC_GITHUB", false), "Allow github.com/api.github.com (ignored when enterprise-domain-only=true)")
	fs.StringVar(&cfg.InternalToken, "internal-api-token", defaultTok, "Optional X-Che-Internal-Token for admin API and control-plane policy sync")
	fs.StringVar(&cfg.AdminTokenFile, "internal-api-token-file", os.Getenv("CHE_INTERNAL_API_TOKEN_FILE"), "Optional path to 0600 file containing CHE_INTERNAL_API_TOKEN")
	fs.StringVar(&cfg.LifecycleURL, "lifecycle-url", os.Getenv("CHE_LIFECYCLE_URL"), "Optional che-lifecycle-controller base URL for hot-syncing /v1/internal/runtime-policy")
	fs.DurationVar(&cfg.SyncInterval, "sync-interval", 15*time.Second, "Control-plane runtime-policy hot-sync interval when --lifecycle-url is set")
	fs.StringVar(&cfg.AuditFile, "audit-file", os.Getenv("AUDIT_LOG_FILE"), "Path to append-only JSONL audit file")
	fs.StringVar(&cfg.AuditURL, "audit-url", os.Getenv("AUDIT_REMOTE_URL"), "Optional remote audit collector URL")
	fs.DurationVar(&cfg.ReloadInterval, "reload-interval", 30*time.Second, "Config reload interval when --config is set (0 to disable)")

	if err := fs.Parse(args); err != nil {
		return proxyCLIConfig{}, err
	}
	return cfg, nil
}

func resolveAdminToken(rawTok, tokFile string) string {
	tok := strings.TrimSpace(rawTok)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("CHE_INTERNAL_API_TOKEN"))
	}
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("COPILOT_PROXY_ADMIN_TOKEN"))
	}
	if p := strings.TrimSpace(tokFile); p != "" {
		if raw, err := os.ReadFile(p); err == nil {
			tok = strings.TrimSpace(string(raw))
		}
	}
	return tok
}

func run(ctx context.Context, args []string, ready chan<- proxyBoundAddrs) error {
	cfg, err := parseConfig(args)
	if err != nil {
		return err
	}
	return runServer(ctx, cfg, ready)
}

func runServer(ctx context.Context, cfg proxyCLIConfig, ready chan<- proxyBoundAddrs) error {
	policyCfg, err := loadInitialConfig(cfg.ConfigPath, cfg.EnterpriseDomains, cfg.EnterpriseDomainOnly, cfg.AllowPublicGitHub)
	if err != nil {
		return fmt.Errorf("load copilot proxy config: %w", err)
	}

	adminTok := resolveAdminToken(cfg.InternalToken, cfg.AdminTokenFile)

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

	podDir := copilotproxy.NewMemoryPodDirectory()
	proxy := copilotproxy.NewProxy(
		copilotproxy.NewPolicy(policyCfg),
		copilotproxy.WithPodDirectory(podDir),
		copilotproxy.WithAuditRecorder(auditLogger),
		copilotproxy.WithAdminToken(adminTok),
	)

	proxyLn, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return fmt.Errorf("listen proxy %s: %w", cfg.Addr, err)
	}

	httpServer := &http.Server{
		Addr:              proxyLn.Addr().String(),
		Handler:           proxy,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	var adminLn net.Listener
	var adminServer *http.Server
	var boundAdminAddr string
	if strings.TrimSpace(cfg.AdminAddr) != "" {
		adminLn, err = net.Listen("tcp", strings.TrimSpace(cfg.AdminAddr))
		if err != nil {
			_ = proxyLn.Close()
			return fmt.Errorf("listen admin %s: %w", cfg.AdminAddr, err)
		}
		boundAdminAddr = adminLn.Addr().String()
		adminServer = &http.Server{
			Addr:              boundAdminAddr,
			Handler:           proxy.AdminHandler(),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    64 << 10,
		}
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	if strings.TrimSpace(cfg.LifecycleURL) != "" {
		proxy.StartControlPlaneSync(runCtx, cfg.LifecycleURL, adminTok, cfg.SyncInterval)
	}

	var wg sync.WaitGroup
	if cfg.ConfigPath != "" && cfg.ReloadInterval > 0 {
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
					reloaded, rErr := copilotproxy.LoadConfigFile(cfg.ConfigPath)
					if rErr != nil {
						log.Printf("reload proxy config %q failed: %v", cfg.ConfigPath, rErr)
						continue
					}
					proxy.SetPolicy(copilotproxy.NewPolicy(reloaded))
				}
			}
		}()
	}

	if adminServer != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			log.Printf("che-copilot-egress-proxy admin API listening on %s", adminServer.Addr)
			if aErr := adminServer.Serve(adminLn); aErr != nil && !errors.Is(aErr, http.ErrServerClosed) {
				log.Printf("admin server error: %v", aErr)
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		<-runCtx.Done()
		shutdownCtx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer scancel()
		if adminServer != nil {
			_ = adminServer.Shutdown(shutdownCtx)
		}
		if sErr := httpServer.Shutdown(shutdownCtx); sErr != nil {
			log.Printf("shutdown proxy server: %v", sErr)
		}
	}()

	if ready != nil {
		ready <- proxyBoundAddrs{ProxyAddr: proxyLn.Addr().String(), AdminAddr: boundAdminAddr}
	}

	log.Printf("che-copilot-egress-proxy listening on %s (enterpriseDomainOnly=%v lifecycle=%s)", proxyLn.Addr().String(), cfg.EnterpriseDomainOnly, strings.TrimSpace(cfg.LifecycleURL))
	err = httpServer.Serve(proxyLn)
	cancel()
	wg.Wait()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("proxy server error: %w", err)
	}
	return nil
}

func loadInitialConfig(configPath, domainsCSV string, enterpriseOnly, allowPublicGH bool) (copilotproxy.Config, error) {
	if configPath != "" {
		return copilotproxy.LoadConfigFile(configPath)
	}
	var domains []string
	for _, d := range strings.Split(domainsCSV, ",") {
		if trimmed := strings.TrimSpace(d); trimmed != "" {
			domains = append(domains, trimmed)
		}
	}
	return copilotproxy.Config{
		EnterpriseDomains:    domains,
		EnterpriseDomainOnly: enterpriseOnly,
		AllowPublicGitHubCom: allowPublicGH,
	}, nil
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	switch v {
	case "true", "1", "yes":
		return true
	case "false", "0", "no":
		return false
	default:
		return fallback
	}
}
