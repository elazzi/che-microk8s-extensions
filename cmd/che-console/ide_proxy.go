// SPDX-License-Identifier: EPL-2.0

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"
)

const ideWorkspaceCookieName = "che_ide_ws"

// isOpenVSCodeAssetOrUpgrade returns true for root-relative static asset, webview,
// remote-resource, and WebSocket reconnection requests emitted by OpenVSCode Server
// after its entry HTML is loaded from /ide/<workspace>/.
func isOpenVSCodeAssetOrUpgrade(r *http.Request) bool {
	p := r.URL.Path
	if strings.HasPrefix(p, "/stable-") ||
		strings.HasPrefix(p, "/oss-") ||
		strings.HasPrefix(p, "/vscode-remote-resource") ||
		strings.HasPrefix(p, "/webview/") {
		return true
	}
	if r.URL.Query().Get("reconnectionToken") != "" {
		return true
	}
	if p == "/" && strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return true
	}
	return false
}

type cachedWSRoute struct {
	ownerUPN  string
	podIP     string
	idePort   int
	agentMode string
	found     bool
	expiresAt time.Time
}

// newAuthenticatedIDEProxy creates an HTTP + WebSocket reverse proxy mounted at /ide/
// that enforces O(1) cached workspace owner / Platform Admin authorization and routes
// either dynamically to each workspace Pod's in-pod IDE (<PodIP>:<IDEPort> with
// --server-base-path /ide/<ws>) across a multi-node 300-user cluster or to the local
// loopback OpenVSCode Server fallback (127.0.0.1:13100).
func newAuthenticatedIDEProxy(vscodeUpstream, lifecycleURL string) http.Handler {
	fallbackTarget, err := url.Parse(strings.TrimRight(strings.TrimSpace(vscodeUpstream), "/"))
	if err != nil || fallbackTarget.Host == "" {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "browser IDE upstream not configured", http.StatusBadGateway)
		})
	}

	lcBase := strings.TrimRight(strings.TrimSpace(lifecycleURL), "/")
	httpClient := &http.Client{Timeout: 2 * time.Second}
	var routeCache sync.Map // lower(wsName) -> cachedWSRoute

	lookupWorkspace := func(wsName string) cachedWSRoute {
		key := strings.ToLower(strings.TrimSpace(wsName))
		if key == "" || lcBase == "" {
			return cachedWSRoute{}
		}
		now := time.Now()
		if v, ok := routeCache.Load(key); ok {
			entry := v.(cachedWSRoute)
			if now.Before(entry.expiresAt) {
				return entry
			}
		}

		var entry cachedWSRoute
		// 1. Prefer O(1) single-workspace lookup GET /v1/ws/<name>
		if resp, err := httpClient.Get(lcBase + "/v1/ws/" + url.PathEscape(key)); err == nil {
			if resp.StatusCode == http.StatusOK {
				var doc struct {
					Name      string `json:"name"`
					OwnerUPN  string `json:"owner_upn"`
					PodIP     string `json:"pod_ip"`
					IDEPort   int    `json:"ide_port"`
					AgentMode string `json:"agent_mode"`
				}
				if json.NewDecoder(resp.Body).Decode(&doc) == nil && doc.Name != "" {
					entry = cachedWSRoute{
						ownerUPN:  doc.OwnerUPN,
						podIP:     strings.TrimSpace(doc.PodIP),
						idePort:   doc.IDEPort,
						agentMode: strings.TrimSpace(doc.AgentMode),
						found:     true,
						expiresAt: now.Add(5 * time.Second),
					}
					_ = resp.Body.Close()
					routeCache.Store(key, entry)
					return entry
				}
			}
			_ = resp.Body.Close()
		}

		// 2. Backward-compatible fallback to GET /v1/ws
		if resp, err := httpClient.Get(lcBase + "/v1/ws"); err == nil {
			var list []struct {
				Name      string `json:"name"`
				OwnerUPN  string `json:"owner_upn"`
				PodIP     string `json:"pod_ip"`
				IDEPort   int    `json:"ide_port"`
				AgentMode string `json:"agent_mode"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&list)
			_ = resp.Body.Close()
			for _, item := range list {
				if strings.EqualFold(item.Name, key) {
					entry = cachedWSRoute{
						ownerUPN:  item.OwnerUPN,
						podIP:     strings.TrimSpace(item.PodIP),
						idePort:   item.IDEPort,
						agentMode: strings.TrimSpace(item.AgentMode),
						found:     true,
						expiresAt: now.Add(5 * time.Second),
					}
					routeCache.Store(key, entry)
					return entry
				}
			}
		}
		entry.expiresAt = now.Add(2 * time.Second)
		routeCache.Store(key, entry)
		return entry
	}

	var proxyPool sync.Map // targetHost -> *httputil.ReverseProxy
	proxyFor := func(target *url.URL) *httputil.ReverseProxy {
		if v, ok := proxyPool.Load(target.Host); ok {
			return v.(*httputil.ReverseProxy)
		}
		rp := httputil.NewSingleHostReverseProxy(target)
		origDirector := rp.Director
		rp.Director = func(req *http.Request) {
			origHost := req.Host
			origDirector(req)
			if origHost != "" {
				req.Host = origHost
			}
		}
		actual, _ := proxyPool.LoadOrStore(target.Host, rp)
		return actual.(*httputil.ReverseProxy)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Email")))
		role := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Che-Role")))
		if actor == "" {
			http.Error(w, `{"error":"authentication required for browser IDE"}`, http.StatusUnauthorized)
			return
		}

		target := fallbackTarget
		r2 := r.Clone(r.Context())

		if strings.HasPrefix(r.URL.Path, "/ide/") {
			trimmed := strings.TrimPrefix(r.URL.Path, "/ide/")
			wsName, rest, hasSlash := strings.Cut(trimmed, "/")
			wsName = strings.TrimSpace(wsName)
			route := lookupWorkspace(wsName)
			if route.found && role != "admin" && route.ownerUPN != "" && !strings.EqualFold(route.ownerUPN, actor) {
				http.Error(w, fmt.Sprintf("forbidden: workspace %q is owned by %q", wsName, route.ownerUPN), http.StatusForbidden)
				return
			}
			if wsName != "" {
				http.SetCookie(w, &http.Cookie{
					Name:     ideWorkspaceCookieName,
					Value:    wsName,
					Path:     "/",
					HttpOnly: true,
					Secure:   isHTTPS(r),
					SameSite: http.SameSiteLaxMode,
					MaxAge:   8 * 3600,
				})
			}
			if route.agentMode == "in-pod" && route.podIP != "" {
				port := route.idePort
				if port <= 0 {
					port = 3100
				}
				target = &url.URL{Scheme: "http", Host: fmt.Sprintf("%s:%d", route.podIP, port)}
				// In-pod OpenVSCode runs with --server-base-path /ide/<ws>, so preserve /ide/<ws>/... path!
			} else {
				if hasSlash {
					r2.URL.Path = "/" + rest
				} else {
					r2.URL.Path = "/"
				}
				r2.URL.RawPath = ""
			}
		} else {
			if c, err := r.Cookie(ideWorkspaceCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
				route := lookupWorkspace(strings.TrimSpace(c.Value))
				if strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
					if route.found && role != "admin" && route.ownerUPN != "" && !strings.EqualFold(route.ownerUPN, actor) {
						http.Error(w, fmt.Sprintf("forbidden: workspace %q is owned by %q", c.Value, route.ownerUPN), http.StatusForbidden)
						return
					}
				}
				if route.agentMode == "in-pod" && route.podIP != "" {
					port := route.idePort
					if port <= 0 {
						port = 3100
					}
					target = &url.URL{Scheme: "http", Host: fmt.Sprintf("%s:%d", route.podIP, port)}
				}
			}
		}

		proxyFor(target).ServeHTTP(w, r2)
	})
}
