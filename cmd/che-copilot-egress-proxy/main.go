// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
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
	"github.com/elazzi/che-microk8s-extensions/pkg/copilotproxy"
)

func main() {
	var (
		addr                 = flag.String("addr", envOrDefault("PROXY_LISTEN_ADDR", ":3128"), "HTTP/HTTPS CONNECT proxy listen address")
		configPath           = flag.String("config", os.Getenv("COPILOT_PROXY_CONFIG"), "Optional path to YAML egress policy config")
		enterpriseDomains    = flag.String("enterprise-domains", os.Getenv("COPILOT_ENTERPRISE_DOMAINS"), "Comma-separated GHE Data Residency domains (e.g. contoso.ghe.com)")
		enterpriseDomainOnly = flag.Bool("enterprise-domain-only", envBool("COPILOT_ENTERPRISE_DOMAIN_ONLY", true), "Block personal github.com and permit only GitHub Copilot Enterprise hosts")
		allowPublicGitHub    = flag.Bool("allow-public-github", envBool("COPILOT_ALLOW_PUBLIC_GITHUB", false), "Allow github.com/api.github.com (ignored when enterprise-domain-only=true)")
		auditFile            = flag.String("audit-file", os.Getenv("AUDIT_LOG_FILE"), "Path to append-only JSONL audit file")
		auditURL             = flag.String("audit-url", os.Getenv("AUDIT_REMOTE_URL"), "Optional remote audit collector URL")
		reloadInterval       = flag.Duration("reload-interval", 30*time.Second, "Config reload interval when --config is set (0 to disable)")
	)
	flag.Parse()

	cfg, err := loadInitialConfig(*configPath, *enterpriseDomains, *enterpriseDomainOnly, *allowPublicGitHub)
	if err != nil {
		log.Fatalf("load copilot proxy config: %v", err)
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

	podDir := copilotproxy.NewMemoryPodDirectory()
	proxy := copilotproxy.NewProxy(
		copilotproxy.NewPolicy(cfg),
		copilotproxy.WithPodDirectory(podDir),
		copilotproxy.WithAuditRecorder(auditLogger),
	)

	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           proxy,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *configPath != "" && *reloadInterval > 0 {
		go func() {
			ticker := time.NewTicker(*reloadInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					reloaded, err := copilotproxy.LoadConfigFile(*configPath)
					if err != nil {
						log.Printf("reload proxy config %q failed: %v", *configPath, err)
						continue
					}
					proxy.SetPolicy(copilotproxy.NewPolicy(reloaded))
				}
			}
		}()
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			log.Printf("shutdown proxy server: %v", err)
		}
	}()

	log.Printf("che-copilot-egress-proxy listening on %s (enterpriseDomainOnly=%v)", *addr, *enterpriseDomainOnly)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("proxy server error: %v", err)
	}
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
