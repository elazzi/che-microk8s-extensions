// SPDX-License-Identifier: EPL-2.0

// Command che-ssh-relay provides a stateless, horizontally scalable (3+ replicas)
// HTTP 101 Upgrade SSH relay gateway for off-VPN / NAT-traversed workspace access,
// dynamically resolving <workspace> -> <PodIP>:<SSHPort> from che-lifecycle-controller
// (/v1/ws/<ws>) with a short-lived cache so high-bandwidth VS Code Remote-SSH traffic
// never bottlenecks control-plane pods at 300-user scale, while reporting live
// per-instance transport metrics and completed session records back to the control plane.
package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/autotls"
	"github.com/elazzi/che-microk8s-extensions/pkg/sshrelay"
)

type cachedEndpoint struct {
	ep        sshrelay.Endpoint
	found     bool
	expiresAt time.Time
}

type relayConfig struct {
	Addr              string
	LifecycleURL      string
	RelayToken        string
	RelayTokenFile    string
	InternalToken     string
	InternalTokenFile string
	InstanceID        string
	ReportInterval    time.Duration
	SyncInterval      time.Duration
	DevAllowUnauth    bool
	TLSCert           string
	TLSKey            string
	AutoTLS           bool
	AutoTLSDir        string
}

func envOr(k, fb string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fb
}

func envDurationOr(k string, fb time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return fb
}

func readSecretValue(rawFlag, fileFlag, fileEnv string) string {
	if p := strings.TrimSpace(fileFlag); p != "" {
		if b, err := os.ReadFile(p); err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	if p := strings.TrimSpace(os.Getenv(fileEnv)); p != "" {
		if b, err := os.ReadFile(p); err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	return strings.TrimSpace(rawFlag)
}

func defaultRelayInstanceID(listenAddr string) string {
	host, _ := os.Hostname()
	host = strings.TrimSpace(host)
	addr := strings.TrimSpace(listenAddr)
	if host != "" && addr != "" {
		return host + "@" + addr
	}
	if host != "" {
		return host
	}
	if addr != "" {
		return "che-ssh-relay@" + addr
	}
	return "che-ssh-relay"
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], nil); err != nil {
		log.Fatalf("che-ssh-relay error: %v", err)
	}
}

func parseConfig(args []string) (relayConfig, error) {
	fs := flag.NewFlagSet("che-ssh-relay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var cfg relayConfig
	fs.StringVar(&cfg.Addr, "addr", envOr("CHE_SSH_RELAY_ADDR", ":8092"), "HTTP listen address for stateless SSH relay gateway")
	fs.StringVar(&cfg.LifecycleURL, "lifecycle-url", envOr("CHE_LIFECYCLE_URL", "http://127.0.0.1:8090"), "che-lifecycle-controller base URL for dynamic workspace PodIP resolution and telemetry reporting")
	fs.StringVar(&cfg.RelayToken, "relay-token", os.Getenv("CHE_SSH_RELAY_TOKEN"), "Bearer token required at /v1/ssh-relay/<ws> HTTP Upgrade edge (prefer CHE_SSH_RELAY_TOKEN or --relay-token-file)")
	fs.StringVar(&cfg.RelayTokenFile, "relay-token-file", os.Getenv("CHE_SSH_RELAY_TOKEN_FILE"), "Path to 0600 file containing CHE_SSH_RELAY_TOKEN")
	fs.StringVar(&cfg.InternalToken, "internal-api-token", os.Getenv("CHE_INTERNAL_API_TOKEN"), "Internal control-plane token sent as X-Che-Internal-Token to che-lifecycle-controller")
	fs.StringVar(&cfg.InternalTokenFile, "internal-api-token-file", os.Getenv("CHE_INTERNAL_API_TOKEN_FILE"), "Optional path to 0600 file containing CHE_INTERNAL_API_TOKEN")
	fs.StringVar(&cfg.InstanceID, "instance-id", os.Getenv("CHE_SSH_RELAY_INSTANCE_ID"), "Unique relay replica identifier reported to /v1/ssh-relay/report (defaults to hostname@addr)")
	fs.DurationVar(&cfg.ReportInterval, "report-interval", envDurationOr("CHE_SSH_RELAY_REPORT_INTERVAL", 10*time.Second), "Telemetry reporting interval to che-lifecycle-controller")
	fs.DurationVar(&cfg.SyncInterval, "sync-interval", envDurationOr("CHE_SSH_RELAY_SYNC_INTERVAL", 15*time.Second), "Control-plane runtime-policy hot-sync interval when --lifecycle-url is set")
	fs.BoolVar(&cfg.DevAllowUnauth, "dev-allow-unauthenticated", false, "Allow unauthenticated relay requests ONLY in isolated local dev tests")
	fs.StringVar(&cfg.TLSCert, "tls-cert", os.Getenv("CHE_SSH_RELAY_TLS_CERT"), "Optional TLS 1.3 certificate PEM file")
	fs.StringVar(&cfg.TLSKey, "tls-key", os.Getenv("CHE_SSH_RELAY_TLS_KEY"), "Optional TLS 1.3 private key PEM file")
	fs.BoolVar(&cfg.AutoTLS, "auto-tls", strings.EqualFold(envOr("CHE_SSH_RELAY_AUTO_TLS", "false"), "true"), "Auto-generate a self-signed ECDSA P-256 TLS 1.3 certificate when --tls-cert/--tls-key are unset")
	fs.StringVar(&cfg.AutoTLSDir, "auto-tls-dir", os.Getenv("CHE_SSH_RELAY_AUTO_TLS_DIR"), "Directory to persist auto-generated TLS 1.3 cert/key")

	if err := fs.Parse(args); err != nil {
		return relayConfig{}, err
	}
	return cfg, nil
}

func buildHandler(cfg relayConfig) (*sshrelay.Relay, http.Handler, string, string) {
	resolvedRelayToken := readSecretValue(cfg.RelayToken, cfg.RelayTokenFile, "CHE_SSH_RELAY_TOKEN_FILE")
	internalToken := readSecretValue(cfg.InternalToken, cfg.InternalTokenFile, "CHE_INTERNAL_API_TOKEN_FILE")

	lcBase := strings.TrimRight(strings.TrimSpace(cfg.LifecycleURL), "/")
	httpClient := &http.Client{Timeout: 2 * time.Second}
	var cache sync.Map

	doLifecycleGet := func(path string) (*http.Response, error) {
		req, err := http.NewRequest(http.MethodGet, lcBase+path, nil)
		if err != nil {
			return nil, err
		}
		if internalToken != "" {
			req.Header.Set("X-Che-Internal-Token", internalToken)
		}
		req.Header.Set("X-Che-Role", "admin")
		return httpClient.Do(req)
	}

	relay := sshrelay.NewRelay()
	if resolvedRelayToken != "" {
		relay.SetTokenValidator(func(candidate string) bool {
			return subtle.ConstantTimeCompare([]byte(candidate), []byte(resolvedRelayToken)) == 1
		})
	} else if !cfg.DevAllowUnauth {
		log.Printf("WARNING: CHE_SSH_RELAY_TOKEN is empty; che-ssh-relay will fail closed (401) until configured")
		relay.SetTokenValidator(func(string) bool { return false })
	}

	// Gate POST /v1/ssh-endpoints strictly on CHE_INTERNAL_API_TOKEN (failing closed if unset).
	relay.SetInternalTokenValidator(func(candidate string) bool {
		if internalToken == "" || candidate == "" {
			return false
		}
		return subtle.ConstantTimeCompare([]byte(candidate), []byte(internalToken)) == 1
	})

	relay.SetDynamicResolver(func(ws string) (sshrelay.Endpoint, bool) {
		key := strings.ToLower(strings.TrimSpace(ws))
		if key == "" || lcBase == "" {
			return sshrelay.Endpoint{}, false
		}
		now := time.Now()
		if v, ok := cache.Load(key); ok {
			entry := v.(cachedEndpoint)
			if now.Before(entry.expiresAt) {
				return entry.ep, entry.found
			}
		}

		// 1. Check /v1/ssh-endpoints/<ws> first
		if resp, err := doLifecycleGet("/v1/ssh-endpoints/" + url.PathEscape(key)); err == nil {
			if resp.StatusCode == http.StatusOK {
				var ep sshrelay.Endpoint
				if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&ep) == nil && ep.Host != "" && ep.Port > 0 && sshrelay.ValidateTargetHost(ep.Host) == nil {
					_ = resp.Body.Close()
					cache.Store(key, cachedEndpoint{ep: ep, found: true, expiresAt: now.Add(5 * time.Second)})
					return ep, true
				}
			}
			_ = resp.Body.Close()
		}

		// 2. Fallback to /v1/ws/<ws> PodIP:SSHPort
		if resp, err := doLifecycleGet("/v1/ws/" + url.PathEscape(key)); err == nil {
			if resp.StatusCode == http.StatusOK {
				var doc struct {
					Name      string `json:"name"`
					OwnerUPN  string `json:"owner_upn"`
					AgentMode string `json:"agent_mode"`
					PodIP     string `json:"pod_ip"`
					SSHPort   int    `json:"ssh_port"`
				}
				if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&doc) == nil && doc.Name != "" {
					host := strings.TrimSpace(doc.PodIP)
					if host == "" {
						// Fail closed for in-pod workspaces: NEVER fall back to host 127.0.0.1!
						if strings.EqualFold(strings.TrimSpace(doc.AgentMode), "in-pod") {
							_ = resp.Body.Close()
							cache.Store(key, cachedEndpoint{found: false, expiresAt: now.Add(500 * time.Millisecond)})
							return sshrelay.Endpoint{}, false
						}
						host = "127.0.0.1"
					}
					port := doc.SSHPort
					if port <= 0 {
						port = 2222
					}
					if sshrelay.ValidateTargetHost(host) == nil {
						ep := sshrelay.Endpoint{Workspace: doc.Name, Host: host, Port: port, OwnerUPN: doc.OwnerUPN}
						_ = resp.Body.Close()
						cache.Store(key, cachedEndpoint{ep: ep, found: true, expiresAt: now.Add(5 * time.Second)})
						return ep, true
					}
				}
			}
			_ = resp.Body.Close()
		}

		// 3. Fallback to /v1/workspaces (standalone heartbeat-registered che-agent such as lab-default on 127.0.0.1:2222)
		if resp, err := doLifecycleGet("/v1/workspaces"); err == nil {
			if resp.StatusCode == http.StatusOK {
				var envelope struct {
					Workspaces []struct {
						Workspace string `json:"workspace"`
						Actor     string `json:"actor"`
						Stopped   bool   `json:"stopped"`
					} `json:"workspaces"`
				}
				if json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&envelope) == nil {
					for _, item := range envelope.Workspaces {
						if !item.Stopped && strings.EqualFold(strings.TrimSpace(item.Workspace), key) {
							ep := sshrelay.Endpoint{Workspace: item.Workspace, Host: "127.0.0.1", Port: 2222, OwnerUPN: item.Actor}
							_ = resp.Body.Close()
							cache.Store(key, cachedEndpoint{ep: ep, found: true, expiresAt: now.Add(5 * time.Second)})
							return ep, true
						}
					}
				}
			}
			_ = resp.Body.Close()
		}

		cache.Store(key, cachedEndpoint{found: false, expiresAt: now.Add(1500 * time.Millisecond)})
		return sshrelay.Endpoint{}, false
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","component":"che-ssh-relay"}`))
	})
	mux.Handle("/", relay.HTTPHandler())

	return relay, mux, lcBase, internalToken
}

func run(ctx context.Context, args []string, ready chan<- string) error {
	cfg, err := parseConfig(args)
	if err != nil {
		return err
	}
	return runServer(ctx, cfg, ready)
}

func runServer(ctx context.Context, cfg relayConfig, ready chan<- string) error {
	relay, mux, lcBase, internalToken := buildHandler(cfg)

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.Addr, err)
	}

	instanceID := strings.TrimSpace(cfg.InstanceID)
	if instanceID == "" {
		instanceID = defaultRelayInstanceID(ln.Addr().String())
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	if lcBase != "" {
		relay.StartTelemetryReporter(runCtx, lcBase, internalToken, instanceID, cfg.ReportInterval)
		startRuntimePolicySync(runCtx, lcBase, internalToken, cfg.SyncInterval, relay)
	}

	srv := &http.Server{
		Addr:              ln.Addr().String(),
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		<-runCtx.Done()
		sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer scancel()
		_ = srv.Shutdown(sctx)
	}()

	if ready != nil {
		ready <- ln.Addr().String()
	}

	if cfg.TLSCert == "" && cfg.TLSKey == "" && cfg.AutoTLS {
		certPath, keyPath, tlsErr := autotls.EnsureSelfSignedCert(strings.TrimSpace(cfg.AutoTLSDir), "Eclipse Che SSH Relay (Auto-TLS)")
		if tlsErr != nil {
			return fmt.Errorf("auto-tls setup: %w", tlsErr)
		}
		cfg.TLSCert, cfg.TLSKey = certPath, keyPath
	}
	log.Printf("che-ssh-relay stateless gateway listening on %s (instance=%s lifecycle=%s tls=%v)", ln.Addr().String(), instanceID, lcBase, cfg.TLSCert != "")
	if cfg.TLSCert != "" && cfg.TLSKey != "" {
		err = srv.ServeTLS(ln, cfg.TLSCert, cfg.TLSKey)
	} else {
		err = srv.Serve(ln)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-done
	return nil
}

func syncRuntimePolicyOnce(ctx context.Context, client *http.Client, lifecycleURL, internalToken string, relay *sshrelay.Relay) error {
	base := strings.TrimRight(strings.TrimSpace(lifecycleURL), "/")
	if base == "" || relay == nil {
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
		RoutableIPv4CIDR   string `json:"routable_ipv4_cidr"`
		DeploymentSettings *struct {
			RoutableIPv4CIDR string `json:"routable_ipv4_cidr"`
		} `json:"deployment_settings"`
	}
	if err := json.Unmarshal(body, &snap); err != nil {
		return err
	}
	cidr := strings.TrimSpace(snap.RoutableIPv4CIDR)
	if cidr == "" && snap.DeploymentSettings != nil {
		cidr = strings.TrimSpace(snap.DeploymentSettings.RoutableIPv4CIDR)
	}
	return relay.SetAllowedTargetCIDR(cidr)
}

func startRuntimePolicySync(ctx context.Context, lifecycleURL, internalToken string, interval time.Duration, relay *sshrelay.Relay) {
	base := strings.TrimRight(strings.TrimSpace(lifecycleURL), "/")
	if base == "" || relay == nil {
		return
	}
	if interval <= 0 {
		interval = 15 * time.Second
	}
	client := &http.Client{Timeout: 5 * time.Second}
	go func() {
		_ = syncRuntimePolicyOnce(ctx, client, base, internalToken, relay)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = syncRuntimePolicyOnce(ctx, client, base, internalToken, relay)
			}
		}
	}()
}
