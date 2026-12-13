// SPDX-License-Identifier: EPL-2.0

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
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
	ownerUPN      string
	podIP         string
	idePort       int
	agentMode     string
	templateName  string
	copilotPolicy string
	found         bool
	expiresAt     time.Time
}

// newAuthenticatedIDEProxy creates an HTTP + WebSocket reverse proxy mounted at /ide/
// that unconditionally enforces workspace owner / Platform Admin authorization across
// ALL HTTP and WebSocket requests (including root-relative /vscode-remote-resource,
// /webview/*, and /stable-* assets), returning 403/404 instead of falling back to
// 127.0.0.1:13100 when unauthorized or missing.
func newAuthenticatedIDEProxy(vscodeUpstream, lifecycleURL string) http.Handler {
	fallbackTarget, err := url.Parse(strings.TrimRight(strings.TrimSpace(vscodeUpstream), "/"))
	if err != nil || fallbackTarget.Host == "" {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "browser IDE upstream not configured", http.StatusBadGateway)
		})
	}

	lcBase := strings.TrimRight(strings.TrimSpace(lifecycleURL), "/")
	pooledTransport := &http.Transport{
		MaxIdleConns:        512,
		MaxIdleConnsPerHost: 128,
		IdleConnTimeout:     90 * time.Second,
	}
	httpClient := &http.Client{Timeout: 2 * time.Second, Transport: pooledTransport}
	insightClient := &http.Client{Timeout: 600 * time.Millisecond, Transport: pooledTransport}
	var routeCache sync.Map    // lower(wsName) -> cachedWSRoute
	var insightsDedup sync.Map // lower(actor)+"|"+lower(wsName) -> nextRecordAt (time.Time)

	recordIDEInsight := func(actor, wsName string, route cachedWSRoute, internalTok string) {
		if lcBase == "" || actor == "" || wsName == "" {
			return
		}
		dedupKey := strings.ToLower(strings.TrimSpace(actor)) + "|" + strings.ToLower(strings.TrimSpace(wsName))
		now := time.Now()
		if v, ok := insightsDedup.Load(dedupKey); ok {
			if nextAt, valid := v.(time.Time); valid && now.Before(nextAt) {
				return
			}
		}
		insightsDedup.Store(dedupKey, now.Add(5*time.Minute))

		if internalTok == "" {
			internalTok = strings.TrimSpace(os.Getenv("CHE_INTERNAL_API_TOKEN"))
		}
		hdrs := map[string]string{
			"Content-Type":      "application/json",
			"X-Che-Role":        "admin",
			"X-Forwarded-Email": "system:che-console",
		}
		if internalTok != "" {
			hdrs["X-Che-Internal-Token"] = internalTok
		}
		tpl := route.templateName
		if tpl == "" {
			tpl = "local-dev-copilot"
		}
		payload, err := json.Marshal(map[string]any{
			"user_upn":        actor,
			"workspace":       wsName,
			"template_name":   tpl,
			"ide":             "browser-che-code",
			"ide_type":        "che-code",
			"copilot_enabled": !strings.EqualFold(route.copilotPolicy, "denied"),
			"active_minutes":  5.0,
		})
		if err != nil {
			return
		}
		if resp, err := doLifecycleRequest(insightClient, lcBase, http.MethodPost, "/v1/insights/record", payload, hdrs); err == nil {
			_ = resp.Body.Close()
		}
	}

	doInternalLifecycleGet := func(relPath, internalTok string) (*http.Response, error) {
		if internalTok == "" {
			internalTok = strings.TrimSpace(os.Getenv("CHE_INTERNAL_API_TOKEN"))
		}
		hdrs := map[string]string{
			"X-Che-Role":        "admin",
			"X-Forwarded-Email": "system:che-console",
		}
		if internalTok != "" {
			hdrs["X-Che-Internal-Token"] = internalTok
		}
		return doLifecycleRequest(httpClient, lcBase, http.MethodGet, relPath, nil, hdrs)
	}

	lookupWorkspace := func(wsName, internalTok string) cachedWSRoute {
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
		if resp, err := doInternalLifecycleGet("/v1/ws/"+url.PathEscape(key), internalTok); err == nil {
			if resp.StatusCode == http.StatusOK {
				var doc struct {
					Name          string `json:"name"`
					OwnerUPN      string `json:"owner_upn"`
					PodIP         string `json:"pod_ip"`
					IDEPort       int    `json:"ide_port"`
					AgentMode     string `json:"agent_mode"`
					TemplateName  string `json:"template_name"`
					CopilotPolicy string `json:"copilot_policy"`
				}
				if json.NewDecoder(resp.Body).Decode(&doc) == nil && doc.Name != "" {
					entry = cachedWSRoute{
						ownerUPN:      strings.TrimSpace(doc.OwnerUPN),
						podIP:         strings.TrimSpace(doc.PodIP),
						idePort:       doc.IDEPort,
						agentMode:     strings.TrimSpace(doc.AgentMode),
						templateName:  strings.TrimSpace(doc.TemplateName),
						copilotPolicy: strings.TrimSpace(doc.CopilotPolicy),
						found:         true,
						expiresAt:     now.Add(5 * time.Second),
					}
					_ = resp.Body.Close()
					routeCache.Store(key, entry)
					return entry
				}
			}
			_ = resp.Body.Close()
		}

		// 2. Backward-compatible fallback to GET /v1/ws
		if resp, err := doInternalLifecycleGet("/v1/ws", internalTok); err == nil {
			if resp.StatusCode == http.StatusOK {
				var list []struct {
					Name          string `json:"name"`
					OwnerUPN      string `json:"owner_upn"`
					PodIP         string `json:"pod_ip"`
					IDEPort       int    `json:"ide_port"`
					AgentMode     string `json:"agent_mode"`
					TemplateName  string `json:"template_name"`
					CopilotPolicy string `json:"copilot_policy"`
				}
				_ = json.NewDecoder(resp.Body).Decode(&list)
				for _, item := range list {
					if strings.EqualFold(item.Name, key) {
						entry = cachedWSRoute{
							ownerUPN:      strings.TrimSpace(item.OwnerUPN),
							podIP:         strings.TrimSpace(item.PodIP),
							idePort:       item.IDEPort,
							agentMode:     strings.TrimSpace(item.AgentMode),
							templateName:  strings.TrimSpace(item.TemplateName),
							copilotPolicy: strings.TrimSpace(item.CopilotPolicy),
							found:         true,
							expiresAt:     now.Add(5 * time.Second),
						}
						_ = resp.Body.Close()
						routeCache.Store(key, entry)
						return entry
					}
				}
			}
			_ = resp.Body.Close()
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
		rp.Transport = pooledTransport
		origDirector := rp.Director
		rp.Director = func(req *http.Request) {
			origHost := req.Host
			origDirector(req)
			if origHost != "" {
				req.Host = origHost
			}
			req.Header.Del("X-Che-Internal-Token")
		}
		actual, _ := proxyPool.LoadOrStore(target.Host, rp)
		return actual.(*httputil.ReverseProxy)
	}

	isAuthorizedForRoute := func(route cachedWSRoute, actor, role string) bool {
		if !route.found {
			return false
		}
		if role == "admin" {
			return true
		}
		return route.ownerUPN != "" && strings.EqualFold(route.ownerUPN, actor)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Email")))
		role := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Che-Role")))
		internalTok := strings.TrimSpace(r.Header.Get("X-Che-Internal-Token"))
		if actor == "" {
			http.Error(w, `{"error":"authentication required for browser IDE"}`, http.StatusUnauthorized)
			return
		}

		target := fallbackTarget
		r2 := r.Clone(r.Context())
		r2.Header.Del("X-Che-Internal-Token")

		if strings.HasPrefix(r.URL.Path, "/ide/") {
			trimmed := strings.TrimPrefix(r.URL.Path, "/ide/")
			wsName, rest, hasSlash := strings.Cut(trimmed, "/")
			wsName = strings.TrimSpace(wsName)
			if wsName == "" {
				http.Error(w, "workspace name required", http.StatusNotFound)
				return
			}
			route := lookupWorkspace(wsName, internalTok)
			if !route.found {
				http.Error(w, fmt.Sprintf("workspace %q not found", wsName), http.StatusNotFound)
				return
			}
			if !isAuthorizedForRoute(route, actor, role) {
				http.Error(w, fmt.Sprintf("forbidden: workspace %q is owned by %q", wsName, route.ownerUPN), http.StatusForbidden)
				return
			}
			recordIDEInsight(actor, wsName, route, internalTok)
			http.SetCookie(w, &http.Cookie{
				Name:     ideWorkspaceCookieName,
				Value:    wsName,
				Path:     "/",
				HttpOnly: true,
				Secure:   isHTTPS(r),
				SameSite: http.SameSiteLaxMode,
				MaxAge:   8 * 3600,
			})
			if route.agentMode == "in-pod" && route.podIP != "" {
				port := route.idePort
				if port <= 0 {
					port = 3100
				}
				target = &url.URL{Scheme: "http", Host: fmt.Sprintf("%s:%d", route.podIP, port)}
				if hasSlash && rest == "" {
					r2.URL.Path = "/ide/" + wsName
					r2.URL.RawPath = ""
				}
			} else {
				if hasSlash {
					r2.URL.Path = "/" + rest
				} else {
					r2.URL.Path = "/"
				}
				r2.URL.RawPath = ""
			}
		} else {
			c, err := r.Cookie(ideWorkspaceCookieName)
			if err != nil || strings.TrimSpace(c.Value) == "" {
				http.Error(w, "forbidden: missing browser IDE workspace cookie", http.StatusForbidden)
				return
			}
			wsName := strings.TrimSpace(c.Value)
			route := lookupWorkspace(wsName, internalTok)
			if !route.found {
				http.Error(w, fmt.Sprintf("workspace %q not found", wsName), http.StatusNotFound)
				return
			}
			// Enforce workspace owner / admin check unconditionally on BOTH HTTP and WebSocket requests!
			if !isAuthorizedForRoute(route, actor, role) {
				http.Error(w, fmt.Sprintf("forbidden: workspace %q is owned by %q", wsName, route.ownerUPN), http.StatusForbidden)
				return
			}
			if route.agentMode == "in-pod" && route.podIP != "" {
				port := route.idePort
				if port <= 0 {
					port = 3100
				}
				target = &url.URL{Scheme: "http", Host: fmt.Sprintf("%s:%d", route.podIP, port)}
			}
		}

		proxyFor(target).ServeHTTP(w, r2)
	})
}
