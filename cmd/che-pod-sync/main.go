// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/podsync"
)

type internalTokenTransport struct {
	base  http.RoundTripper
	token string
}

func (t *internalTokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt := t.base
	if rt == nil {
		rt = http.DefaultTransport
	}
	if t.token == "" {
		return rt.RoundTrip(req)
	}
	r2 := req.Clone(req.Context())
	r2.Header.Set("X-Che-Internal-Token", t.token)
	return rt.RoundTrip(r2)
}

func main() {
	logger := log.New(os.Stdout, "che-pod-sync ", log.LstdFlags|log.LUTC)

	var (
		cluster podsync.ClusterClient
		err     error
	)
	if apiURL := strings.TrimSpace(os.Getenv("KUBE_API_URL")); apiURL != "" {
		cluster, err = podsync.NewK8sRESTClient(apiURL, os.Getenv("KUBE_BEARER_TOKEN"), nil)
	} else {
		cluster, err = podsync.NewInClusterK8sClient()
	}
	if err != nil {
		logger.Fatalf("failed to initialize Kubernetes client: %v", err)
	}

	sshPort := 2222
	if raw := strings.TrimSpace(os.Getenv("SSH_PORT")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			sshPort = parsed
		}
	}

	interval := 10 * time.Second
	if raw := strings.TrimSpace(os.Getenv("SYNC_INTERVAL")); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil && parsed > 0 {
			interval = parsed
		}
	}

	internalTok := strings.TrimSpace(os.Getenv("CHE_INTERNAL_API_TOKEN"))
	if tokFile := strings.TrimSpace(os.Getenv("CHE_INTERNAL_API_TOKEN_FILE")); tokFile != "" {
		if raw, rErr := os.ReadFile(tokFile); rErr == nil {
			internalTok = strings.TrimSpace(string(raw))
		}
	}
	syncHTTPClient := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &internalTokenTransport{base: http.DefaultTransport, token: internalTok},
	}

	syncer, err := podsync.NewSyncer(podsync.Config{
		Cluster:         cluster,
		CopilotProxyURL: os.Getenv("COPILOT_PROXY_URL"),
		HTTPClient:      syncHTTPClient,
		SSHDomain:       os.Getenv("SSH_DOMAIN"),
		SSHPort:         sshPort,
		SSHUser:         envOrDefault("SSH_USER", "dev"),
		MultusNetwork:   os.Getenv("MULTUS_NETWORK"),
		DNSNamespace:    envOrDefault("COREDNS_CONFIGMAP_NAMESPACE", "che-extensions"),
		DNSConfigMap:    envOrDefault("COREDNS_CONFIGMAP_NAME", "che-ws-dns-hosts"),
		SyncInterval:    interval,
		Logger:          logger,
	})
	if err != nil {
		logger.Fatalf("failed to initialize pod syncer: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go syncer.Run(ctx)

	listenAddr := envOrDefault("LISTEN_ADDR", ":8095")
	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           syncer.HTTPHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	logger.Printf("listening on %s (ssh_domain=%q multus=%q proxy=%q interval=%s)",
		listenAddr, os.Getenv("SSH_DOMAIN"), os.Getenv("MULTUS_NETWORK"), os.Getenv("COPILOT_PROXY_URL"), interval)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Fatalf("http server error: %v", err)
	}
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}
