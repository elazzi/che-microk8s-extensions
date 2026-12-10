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
	"syscall"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
	"github.com/elazzi/che-microk8s-extensions/pkg/lifecycle"
	"github.com/elazzi/che-microk8s-extensions/pkg/prebuild"
)

func main() {
	var (
		addr               = flag.String("addr", envFirstOrDefault([]string{"LIFECYCLE_ADDR", "LIFECYCLE_LISTEN_ADDR"}, ":8090"), "HTTP listen address for activity heartbeats and audit API")
		defaultIdleTTL     = flag.Duration("default-idle-ttl", envFirstDuration([]string{"LIFECYCLE_DEFAULT_IDLE_TTL", "LIFECYCLE_IDLE_TTL"}, lifecycle.DefaultIdleTTL), "Default inactivity timeout before autostopping workspaces")
		defaultMaxLifetime = flag.Duration("default-max-lifetime", envFirstDuration([]string{"LIFECYCLE_MAX_DEADLINE", "LIFECYCLE_MAX_LIFETIME"}, lifecycle.DefaultMaxLifetime), "Default hard compliance deadline for running workspaces")
		checkInterval      = flag.Duration("check-interval", envFirstDuration([]string{"LIFECYCLE_SWEEP_INTERVAL", "LIFECYCLE_CHECK_INTERVAL"}, lifecycle.DefaultCheckInterval), "Sweep interval for autostop and cron autostart evaluation")
		auditFile          = flag.String("audit-file", os.Getenv("AUDIT_LOG_FILE"), "Path to append-only JSONL SIEM audit log file")
		schedulesFile      = flag.String("schedules-file", os.Getenv("LIFECYCLE_SCHEDULES_FILE"), "Optional YAML file defining cron autostart schedules")
		kubeAPIURL         = flag.String("kube-api-url", os.Getenv("KUBE_API_URL"), "Optional explicit Kubernetes API server URL (defaults to in-cluster ServiceAccount config)")
		kubeBearerToken    = flag.String("kube-token", os.Getenv("KUBE_BEARER_TOKEN"), "Optional bearer token when --kube-api-url is specified")
		dryRun             = flag.Bool("dry-run", envBool("LIFECYCLE_DRY_RUN", false), "Log DevWorkspace stop/start actions without patching Kubernetes")
	)
	flag.Parse()

	auditLogger, err := audit.NewLogger(audit.Config{
		FilePath:     *auditFile,
		MirrorWriter: os.Stdout,
	})
	if err != nil {
		log.Fatalf("initialize audit logger: %v", err)
	}
	defer func() {
		if err := auditLogger.Close(); err != nil {
			log.Printf("close audit logger: %v", err)
		}
	}()

	var patcher lifecycle.WorkspacePatcher
	switch {
	case *dryRun:
		patcher = &lifecycle.DryRunPatcher{}
	case *kubeAPIURL != "":
		p, err := lifecycle.NewK8sWorkspacePatcher(*kubeAPIURL, *kubeBearerToken, nil)
		if err != nil {
			log.Fatalf("initialize explicit K8s patcher: %v", err)
		}
		patcher = p
	default:
		p, err := lifecycle.NewInClusterK8sPatcher()
		if err != nil {
			log.Fatalf("initialize in-cluster K8s patcher (use --dry-run or --kube-api-url outside MicroK8s): %v", err)
		}
		patcher = p
	}

	ctrl, err := lifecycle.NewController(lifecycle.Config{
		DefaultIdleTTL:     *defaultIdleTTL,
		DefaultMaxLifetime: *defaultMaxLifetime,
		DebounceFraction:   lifecycle.DefaultDebounceFraction,
		CheckInterval:      *checkInterval,
		Patcher:            patcher,
		Audit:              auditLogger,
	})
	if err != nil {
		log.Fatalf("initialize lifecycle controller: %v", err)
	}

	if *schedulesFile != "" {
		if err := ctrl.LoadSchedulesFile(*schedulesFile); err != nil {
			log.Fatalf("load schedules file %q: %v", *schedulesFile, err)
		}
	}

	prebuildPool := prebuild.NewPool(auditLogger, nil)
	rootMux := http.NewServeMux()
	rootMux.Handle("/v1/prebuilds", prebuildPool.HTTPHandler())
	rootMux.Handle("/v1/prebuilds/", prebuildPool.HTTPHandler())
	rootMux.Handle("/", ctrl.HTTPHandler())

	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           rootMux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go ctrl.Run(ctx)

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			log.Printf("shutdown lifecycle server: %v", err)
		}
	}()

	log.Printf("che-lifecycle-controller listening on %s (idleTTL=%s maxLifetime=%s checkInterval=%s dryRun=%v)",
		*addr, *defaultIdleTTL, *defaultMaxLifetime, *checkInterval, *dryRun)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("lifecycle server error: %v", err)
	}
}

func envFirstOrDefault(keys []string, fallback string) string {
	for _, key := range keys {
		if v := os.Getenv(key); v != "" {
			return v
		}
	}
	return fallback
}

func envFirstDuration(keys []string, fallback time.Duration) time.Duration {
	for _, key := range keys {
		if raw := os.Getenv(key); raw != "" {
			if d, err := time.ParseDuration(raw); err == nil {
				return d
			}
		}
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	switch os.Getenv(key) {
	case "true", "TRUE", "1":
		return true
	case "false", "FALSE", "0":
		return false
	default:
		return fallback
	}
}
