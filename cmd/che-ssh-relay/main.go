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

func main() {
	var (
		addr         = flag.String("addr", envOr("CHE_SSH_RELAY_ADDR", ":8092"), "HTTP listen address for stateless SSH relay gateway")
		lifecycleURL = flag.String("lifecycle-url", envOr("CHE_LIFECYCLE_URL", "http://127.0.0.1:8090"), "che-lifecycle-controller base URL for dynamic workspace PodIP resolution")
		relayToken   = flag.String("relay-token", os.Getenv("CHE_SSH_RELAY_TOKEN"), "Optional bearer token required at /v1/ssh-relay/<ws> HTTP Upgrade edge")
		tlsCert      = flag.String("tls-cert", os.Getenv("CHE_SSH_RELAY_TLS_CERT"), "Optional TLS 1.3 certificate PEM file")
		tlsKey       = flag.String("tls-key", os.Getenv("CHE_SSH_RELAY_TLS_KEY"), "Optional TLS 1.3 private key PEM file")
	)
	flag.Parse()

	lcBase := strings.TrimRight(strings.TrimSpace(*lifecycleURL), "/")
	httpClient := &http.Client{Timeout: 2 * time.Second}
	var cache sync.Map

	relay := sshrelay.NewRelay()
	if tok := strings.TrimSpace(*relayToken); tok != "" {
		relay.SetTokenValidator(func(candidate string) bool {
			return subtle.ConstantTimeCompare([]byte(candidate), []byte(tok)) == 1
		})
	}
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
		if resp, err := httpClient.Get(lcBase + "/v1/ssh-endpoints/" + url.PathEscape(key)); err == nil {
			if resp.StatusCode == http.StatusOK {
				var ep sshrelay.Endpoint
				if json.NewDecoder(resp.Body).Decode(&ep) == nil && ep.Host != "" && ep.Port > 0 {
					_ = resp.Body.Close()
					cache.Store(key, cachedEndpoint{ep: ep, found: true, expiresAt: now.Add(5 * time.Second)})
					return ep, true
				}
			}
			_ = resp.Body.Close()
		}

		// 2. Fallback to /v1/ws/<ws> PodIP:SSHPort
		if resp, err := httpClient.Get(lcBase + "/v1/ws/" + url.PathEscape(key)); err == nil {
			if resp.StatusCode == http.StatusOK {
				var doc struct {
					Name     string `json:"name"`
					OwnerUPN string `json:"owner_upn"`
					PodIP    string `json:"pod_ip"`
					SSHPort  int    `json:"ssh_port"`
				}
				if json.NewDecoder(resp.Body).Decode(&doc) == nil && doc.Name != "" {
					host := strings.TrimSpace(doc.PodIP)
					if host == "" {
						host = "127.0.0.1"
					}
					port := doc.SSHPort
					if port <= 0 {
						port = 2222
					}
					ep := sshrelay.Endpoint{Workspace: doc.Name, Host: host, Port: port, OwnerUPN: doc.OwnerUPN}
					_ = resp.Body.Close()
					cache.Store(key, cachedEndpoint{ep: ep, found: true, expiresAt: now.Add(5 * time.Second)})
					return ep, true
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
