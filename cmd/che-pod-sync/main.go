// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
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

type podSyncConfig struct {
	KubeAPIURL      string
	KubeBearerToken string
	CopilotProxyURL string
	SSHDomain       string
	SSHPort         int
	SSHUser         string
	MultusNetwork   string
	DNSNamespace    string
	DNSConfigMap    string
	SyncInterval    time.Duration
	InternalToken   string
	ListenAddr      string
}

func main() {
	logger := log.New(os.Stdout, "che-pod-sync ", log.LstdFlags|log.LUTC)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, loadConfigFromEnv(), nil, logger, nil); err != nil {
		logger.Fatalf("%v", err)
	}
}

func loadConfigFromEnv() podSyncConfig {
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

	return podSyncConfig{
		KubeAPIURL:      strings.TrimSpace(os.Getenv("KUBE_API_URL")),
		KubeBearerToken: os.Getenv("KUBE_BEARER_TOKEN"),
		CopilotProxyURL: os.Getenv("COPILOT_PROXY_URL"),
		SSHDomain:       os.Getenv("SSH_DOMAIN"),
		SSHPort:         sshPort,
		SSHUser:         envOrDefault("SSH_USER", "dev"),
		MultusNetwork:   os.Getenv("MULTUS_NETWORK"),
		DNSNamespace:    envOrDefault("COREDNS_CONFIGMAP_NAMESPACE", "che-extensions"),
		DNSConfigMap:    envOrDefault("COREDNS_CONFIGMAP_NAME", "che-ws-dns-hosts"),
		SyncInterval:    interval,
		InternalToken:   internalTok,
		ListenAddr:      envOrDefault("LISTEN_ADDR", ":8095"),
	}
}

func buildSyncer(cfg podSyncConfig, cluster podsync.ClusterClient, logger *log.Logger) (*podsync.Syncer, error) {
	if logger == nil {
		logger = log.Default()
	}
	var err error
	if cluster == nil {
		if cfg.KubeAPIURL != "" {
			cluster, err = podsync.NewK8sRESTClient(cfg.KubeAPIURL, cfg.KubeBearerToken, nil)
		} else {
			cluster, err = podsync.NewInClusterK8sClient()
		}
		if err != nil {
			return nil, fmt.Errorf("failed to initialize Kubernetes client: %w", err)
		}
	}

	syncHTTPClient := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &internalTokenTransport{base: http.DefaultTransport, token: cfg.InternalToken},
	}

	syncer, err := podsync.NewSyncer(podsync.Config{
		Cluster:         cluster,
		CopilotProxyURL: cfg.CopilotProxyURL,
		HTTPClient:      syncHTTPClient,
		SSHDomain:       cfg.SSHDomain,
		SSHPort:         cfg.SSHPort,
		SSHUser:         cfg.SSHUser,
		MultusNetwork:   cfg.MultusNetwork,
		DNSNamespace:    cfg.DNSNamespace,
		DNSConfigMap:    cfg.DNSConfigMap,
		SyncInterval:    cfg.SyncInterval,
		Logger:          logger,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to initialize pod syncer: %w", err)
	}
	return syncer, nil
}

func run(ctx context.Context, cfg podSyncConfig, cluster podsync.ClusterClient, logger *log.Logger, ready chan<- string) error {
	if logger == nil {
		logger = log.Default()
	}
	syncer, err := buildSyncer(cfg, cluster, logger)
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.ListenAddr, err)
	}

	srv := &http.Server{
		Addr:              ln.Addr().String(),
		Handler:           syncer.HTTPHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		syncer.Run(ctx)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	if ready != nil {
		ready <- ln.Addr().String()
	}

	logger.Printf("listening on %s (ssh_domain=%q multus=%q proxy=%q interval=%s)",
		ln.Addr().String(), cfg.SSHDomain, cfg.MultusNetwork, cfg.CopilotProxyURL, cfg.SyncInterval)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("http server error: %w", err)
	}
	wg.Wait()
	return nil
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}
