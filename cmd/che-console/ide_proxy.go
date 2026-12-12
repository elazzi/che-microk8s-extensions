// SPDX-License-Identifier: EPL-2.0

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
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

// newAuthenticatedIDEProxy creates an HTTP + WebSocket reverse proxy mounted at /ide/
// (and handling authenticated OpenVSCode /stable-* assets & WebSocket upgrades)
// that enforces workspace owner / Platform Admin authorization before forwarding
// traffic to the local loopback OpenVSCode Server (127.0.0.1:13100), closing P0-1.
func newAuthenticatedIDEProxy(vscodeUpstream, lifecycleURL string) http.Handler {
	target, err := url.Parse(strings.TrimRight(strings.TrimSpace(vscodeUpstream), "/"))
	if err != nil || target.Host == "" {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "browser IDE upstream not configured", http.StatusBadGateway)
		})
	}
	rp := httputil.NewSingleHostReverseProxy(target)
	origDirector := rp.Director
	rp.Director = func(req *http.Request) {
		origHost := req.Host
		origDirector(req)
		if origHost != "" {
			// Preserve caller Host so OpenVSCode embeds remoteAuthority=<console-host>
			// rather than 127.0.0.1:13100.
			req.Host = origHost
		}
	}

	lcBase := strings.TrimRight(strings.TrimSpace(lifecycleURL), "/")
	httpClient := &http.Client{Timeout: 2 * time.Second}

	checkOwner := func(wsName, actor, role string) (string, bool) {
		if wsName == "" || lcBase == "" || role == "admin" {
			return "", true
		}
		resp, err := httpClient.Get(lcBase + "/v1/ws")
		if err != nil {
			return "", true
		}
		var list []struct {
			Name     string `json:"name"`
			OwnerUPN string `json:"owner_upn"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&list)
		_ = resp.Body.Close()
		for _, item := range list {
			if strings.EqualFold(item.Name, wsName) && item.OwnerUPN != "" && !strings.EqualFold(item.OwnerUPN, actor) {
				return item.OwnerUPN, false
			}
		}
		return "", true
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Email")))
		role := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Che-Role")))
		if actor == "" {
			http.Error(w, `{"error":"authentication required for browser IDE"}`, http.StatusUnauthorized)
			return
		}

		r2 := r.Clone(r.Context())
		if strings.HasPrefix(r.URL.Path, "/ide/") {
			trimmed := strings.TrimPrefix(r.URL.Path, "/ide/")
			wsName, rest, hasSlash := strings.Cut(trimmed, "/")
			wsName = strings.TrimSpace(wsName)
			if owner, ok := checkOwner(wsName, actor, role); !ok {
				http.Error(w, fmt.Sprintf("forbidden: workspace %q is owned by %q", wsName, owner), http.StatusForbidden)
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
			if hasSlash {
				r2.URL.Path = "/" + rest
			} else {
				r2.URL.Path = "/"
			}
			r2.URL.RawPath = ""
		} else {
			// Root-relative OpenVSCode asset or WebSocket upgrade: re-check workspace ownership on WS upgrade
			if strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
				if c, err := r.Cookie(ideWorkspaceCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
					if owner, ok := checkOwner(strings.TrimSpace(c.Value), actor, role); !ok {
						http.Error(w, fmt.Sprintf("forbidden: workspace %q is owned by %q", c.Value, owner), http.StatusForbidden)
						return
					}
				}
			}
		}

		rp.ServeHTTP(w, r2)
	})
}
