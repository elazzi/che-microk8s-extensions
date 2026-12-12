// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func consoleReplicaID() string {
	if v := strings.TrimSpace(os.Getenv("CHE_CONSOLE_REPLICA_ID")); v != "" {
		return v
	}
	if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
		return strings.TrimSpace(h)
	}
	return "che-console-0"
}

func parseLifecycleUpstreams(raw string) []*url.URL {
	var out []*url.URL
	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimRight(strings.TrimSpace(part), "/")
		if trimmed == "" {
			continue
		}
		if u, err := url.Parse(trimmed); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			out = append(out, u)
		}
	}
	return out
}

func primaryLifecycleURL(raw string) string {
	ups := parseLifecycleUpstreams(raw)
	if len(ups) == 0 {
		return ""
	}
	return strings.TrimRight(ups[0].String(), "/")
}

var globalRR atomic.Uint64

// doLifecycleRequest executes an internal control-plane HTTP request against a comma-separated
// pool of che-lifecycle-controller replicas, automatically failing over to the next replica on
// connection error or 502/503/504 gateway status.
func doLifecycleRequest(client *http.Client, rawUpstreams, method, relPath string, body []byte, headers map[string]string) (*http.Response, error) {
	ups := parseLifecycleUpstreams(rawUpstreams)
	if len(ups) == 0 {
		return nil, errors.New("no lifecycle upstream configured")
	}
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Second}
	}
	if !strings.HasPrefix(relPath, "/") {
		relPath = "/" + relPath
	}
	start := int(globalRR.Add(1) - 1)
	var lastErr error
	for attempt := 0; attempt < len(ups); attempt++ {
		target := ups[(start+attempt)%len(ups)]
		targetURL := strings.TrimRight(target.String(), "/") + relPath
		var bodyReader io.Reader
		if len(body) > 0 {
			bodyReader = bytes.NewReader(body)
		}
		req, err := http.NewRequest(method, targetURL, bodyReader)
		if err != nil {
			lastErr = err
			continue
		}
		for k, v := range headers {
			if v != "" {
				req.Header.Set(k, v)
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if len(ups) > 1 && (resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusGatewayTimeout) && attempt < len(ups)-1 {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("upstream %s returned HTTP %d", target.Host, resp.StatusCode)
			continue
		}
		return resp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("all lifecycle upstreams failed")
	}
	return nil, lastErr
}

type haUpstreamNode struct {
	base           *url.URL
	streamProxy    *httputil.ReverseProxy
	mu             sync.RWMutex
	unhealthyUntil time.Time
}

func (n *haUpstreamNode) isHealthy(now time.Time) bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return !now.Before(n.unhealthyUntil)
}

func (n *haUpstreamNode) markUnhealthy(d time.Duration) {
	n.mu.Lock()
	n.unhealthyUntil = time.Now().Add(d)
	n.mu.Unlock()
}

func (n *haUpstreamNode) markHealthy() {
	n.mu.Lock()
	n.unhealthyUntil = time.Time{}
	n.mu.Unlock()
}

// newHALifecycleReverseProxy builds an active-active round-robin reverse proxy across one or
// more che-lifecycle-controller replicas with instant (<10ms) failover when a replica terminates.
func newHALifecycleReverseProxy(rawUpstreams string) http.Handler {
	return newHAReverseProxy(rawUpstreams, true, false)
}

// newHAPassthroughReverseProxy builds a zero-dependency L7 HTTP/SSE/WebSocket/HTTP-101
// round-robin load balancer (preserving Host and upstream replica headers) for air-gapped HA edges.
func newHAPassthroughReverseProxy(rawUpstreams string) http.Handler {
	return newHAReverseProxy(rawUpstreams, false, true)
}

func newHAReverseProxy(rawUpstreams string, injectInternal, preserveHost bool) http.Handler {
	ups := parseLifecycleUpstreams(rawUpstreams)
	if len(ups) == 0 {
		return http.NotFoundHandler()
	}

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   800 * time.Millisecond,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   2 * time.Second,
		ExpectContinueTimeout: 500 * time.Millisecond,
	}
	apiClient := &http.Client{
		Transport: transport,
		Timeout:   25 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	nodes := make([]*haUpstreamNode, 0, len(ups))
	for _, u := range ups {
		target := u
		sp := httputil.NewSingleHostReverseProxy(target)
		sp.FlushInterval = -1
		origDir := sp.Director
		sp.Director = func(req *http.Request) {
			inHost := req.Host
			origDir(req)
			if preserveHost && inHost != "" {
				req.Host = inHost
			}
			if injectInternal {
				injectInternalLifecycleHeaders(req)
			}
		}
		nodes = append(nodes, &haUpstreamNode{
			base:        target,
			streamProxy: sp,
		})
	}

	var rr atomic.Uint64

	pickOrderedNodes := func() []*haUpstreamNode {
		now := time.Now()
		start := int(rr.Add(1) - 1)
		healthy := make([]*haUpstreamNode, 0, len(nodes))
		fallback := make([]*haUpstreamNode, 0, len(nodes))
		for i := 0; i < len(nodes); i++ {
			n := nodes[(start+i)%len(nodes)]
			if n.isHealthy(now) {
				healthy = append(healthy, n)
			} else {
				fallback = append(fallback, n)
			}
		}
		return append(healthy, fallback...)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if injectInternal {
			w.Header().Set("X-Che-Console-Replica", consoleReplicaID())
		}
		ordered := pickOrderedNodes()

		isStream := r.Header.Get("Upgrade") != "" ||
			strings.HasPrefix(r.URL.Path, "/v1/events/stream") ||
			strings.HasPrefix(r.URL.Path, "/v1/builds/stream") ||
			strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream")

		if isStream {
			chosen := ordered[0]
			if len(ordered) > 1 {
				for _, cand := range ordered {
					conn, err := net.DialTimeout("tcp", cand.base.Host, 250*time.Millisecond)
					if err == nil {
						_ = conn.Close()
						cand.markHealthy()
						chosen = cand
						break
					}
					cand.markUnhealthy(3 * time.Second)
				}
			}
			chosen.streamProxy.ServeHTTP(w, r)
			return
		}

		const maxBuf = 4 << 20
		var bodyBytes []byte
		if r.Body != nil {
			var err error
			bodyBytes, err = io.ReadAll(io.LimitReader(r.Body, maxBuf+1))
			if err != nil {
				http.Error(w, "read request body failed", http.StatusBadRequest)
				return
			}
			if len(bodyBytes) > maxBuf {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
		}

		var lastErr error
		for idx, cand := range ordered {
			outURL := *cand.base
			outURL.Path = strings.TrimRight(cand.base.Path, "/") + r.URL.Path
			outURL.RawQuery = r.URL.RawQuery

			ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
			outReq, err := http.NewRequestWithContext(ctx, r.Method, outURL.String(), bytes.NewReader(bodyBytes))
			if err != nil {
				cancel()
				lastErr = err
				continue
			}
			for k, vv := range r.Header {
				for _, v := range vv {
					outReq.Header.Add(k, v)
				}
			}
			if preserveHost && r.Host != "" {
				outReq.Host = r.Host
			}
			if injectInternal {
				injectInternalLifecycleHeaders(outReq)
			}

			resp, err := apiClient.Do(outReq)
			if err != nil {
				cancel()
				cand.markUnhealthy(3 * time.Second)
				lastErr = err
				continue
			}
			if len(ordered) > 1 && idx < len(ordered)-1 &&
				(resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusGatewayTimeout) {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				cancel()
				cand.markUnhealthy(3 * time.Second)
				lastErr = fmt.Errorf("upstream %s HTTP %d", cand.base.Host, resp.StatusCode)
				continue
			}

			cand.markHealthy()
			for k, vv := range resp.Header {
				if strings.EqualFold(k, "Transfer-Encoding") || strings.EqualFold(k, "Connection") {
					continue
				}
				for _, v := range vv {
					w.Header().Add(k, v)
				}
			}
			if injectInternal {
				w.Header().Set("X-Che-Console-Replica", consoleReplicaID())
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
			_ = resp.Body.Close()
			cancel()
			return
		}

		if lastErr != nil {
			http.Error(w, "lifecycle control-plane unavailable", http.StatusBadGateway)
			return
		}
		http.Error(w, "lifecycle control-plane unavailable", http.StatusBadGateway)
	})
}

func injectInternalLifecycleHeaders(req *http.Request) {
	if extractServiceAccountBearer(req) != "" {
		// External Service Account bearer requests must be authenticated strictly via
		// che_sa_* in che-lifecycle-controller without injecting X-Che-Internal-Token.
		req.Header.Del("X-Che-Internal-Token")
		return
	}
	envInternalTok := strings.TrimSpace(os.Getenv("CHE_INTERNAL_API_TOKEN"))
	scimTok := strings.TrimSpace(os.Getenv("SCIM_BEARER_TOKEN"))
	if req.Header.Get("X-Che-Internal-Token") == "" && envInternalTok != "" {
		req.Header.Set("X-Che-Internal-Token", envInternalTok)
	}
	if scimTok != "" && strings.HasPrefix(req.URL.Path, "/scim/v2/") && req.Header.Get("Authorization") == "" {
		req.Header.Set("Authorization", "Bearer "+scimTok)
	}
}
