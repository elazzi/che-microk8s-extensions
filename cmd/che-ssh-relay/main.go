// SPDX-License-Identifier: EPL-2.0

// Command che-ssh-relay provides a stateless, horizontally scalable (3+ replicas)
// HTTP 101 Upgrade SSH relay gateway for off-VPN / NAT-traversed workspace access,
// dynamically resolving <workspace> -> <PodIP>:<SSHPort> from che-lifecycle-controller
// (/v1/ws/<ws>) with a short-lived cache so high-bandwidth VS Code Remote-SSH traffic
// never bottlenecks control-plane pods at 300-user scale.
package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/sshrelay"
)

type cachedEndpoint struct {
	ep        sshrelay.Endpoint
	found     bool
	expiresAt time.Time
}

func envOr(k, fb string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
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

func main() {
	var (
		addr                  = flag.String("addr", envOr("CHE_SSH_RELAY_ADDR", ":8092"), "HTTP listen address for stateless SSH relay gateway")
		lifecycleURL          = flag.String("lifecycle-url", envOr("CHE_LIFECYCLE_URL", "http://127.0.0.1:8090"), "che-lifecycle-controller base URL for dynamic workspace PodIP resolution")
		relayToken            = flag.String("relay-token", os.Getenv("CHE_SSH_RELAY_TOKEN"), "Bearer token required at /v1/ssh-relay/<ws> HTTP Upgrade edge (prefer CHE_SSH_RELAY_TOKEN or --relay-token-file)")
		relayTokenFile        = flag.String("relay-token-file", os.Getenv("CHE_SSH_RELAY_TOKEN_FILE"), "Path to 0600 file containing CHE_SSH_RELAY_TOKEN")
		internalTokenFile     = flag.String("internal-api-token-file", os.Getenv("CHE_INTERNAL_API_TOKEN_FILE"), "Optional path to 0600 file containing CHE_INTERNAL_API_TOKEN")
		devAllowUnauth        = flag.Bool("dev-allow-unauthenticated", false, "Allow unauthenticated relay requests ONLY in isolated local dev tests")
		tlsCert               = flag.String("tls-cert", os.Getenv("CHE_SSH_RELAY_TLS_CERT"), "Optional TLS 1.3 certificate PEM file")
		tlsKey                = flag.String("tls-key", os.Getenv("CHE_SSH_RELAY_TLS_KEY"), "Optional TLS 1.3 private key PEM file")
	)
	flag.Parse()

	resolvedRelayToken := readSecretValue(*relayToken, *relayTokenFile, "CHE_SSH_RELAY_TOKEN_FILE")
	internalToken := readSecretValue(os.Getenv("CHE_INTERNAL_API_TOKEN"), *internalTokenFile, "CHE_INTERNAL_API_TOKEN_FILE")

	lcBase := strings.TrimRight(strings.TrimSpace(*lifecycleURL), "/")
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
	} else if !*devAllowUnauth {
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
					Name     string `json:"name"`
					OwnerUPN string `json:"owner_upn"`
					PodIP    string `json:"pod_ip"`
					SSHPort  int    `json:"ssh_port"`
				}
				if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&doc) == nil && doc.Name != "" {
					host := strings.TrimSpace(doc.PodIP)
					if host == "" {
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
		cache.Store(key, cachedEndpoint{found: false, expiresAt: now.Add(1500 * time.Millisecond)})
		return sshrelay.Endpoint{}, false
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","component":"che-ssh-relay"}`))
	})
	mux.Handle("/", relay.HTTPHandler())

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	log.Printf("che-ssh-relay stateless gateway listening on %s (lifecycle=%s tls=%v)", *addr, lcBase, *tlsCert != "")
	var err error
	if *tlsCert != "" && *tlsKey != "" {
		err = srv.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		err = srv.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("che-ssh-relay error: %v", err)
	}
}
