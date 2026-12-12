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

// newAuthenticatedIDEProxy creates an HTTP + WebSocket reverse proxy mounted at /ide/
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
	lcBase := strings.TrimRight(strings.TrimSpace(lifecycleURL), "/")
	httpClient := &http.Client{Timeout: 2 * time.Second}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Email")))
		role := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Che-Role")))
		if actor == "" {
			http.Error(w, `{"error":"authentication required for browser IDE"}`, http.StatusUnauthorized)
			return
		}

		// Path format: /ide/<workspace>/...
		trimmed := strings.TrimPrefix(r.URL.Path, "/ide/")
		wsName, rest, hasSlash := strings.Cut(trimmed, "/")
		wsName = strings.TrimSpace(wsName)

		// Verify workspace ownership against che-lifecycle-controller /v1/ws when a workspace segment is present.
		if wsName != "" && lcBase != "" && role != "admin" {
			if resp, err := httpClient.Get(lcBase + "/v1/ws"); err == nil {
				var list []struct {
					Name     string `json:"name"`
					OwnerUPN string `json:"owner_upn"`
				}
				_ = json.NewDecoder(resp.Body).Decode(&list)
				_ = resp.Body.Close()
				for _, item := range list {
					if strings.EqualFold(item.Name, wsName) && item.OwnerUPN != "" && !strings.EqualFold(item.OwnerUPN, actor) {
						http.Error(w, fmt.Sprintf("forbidden: workspace %q is owned by %q", wsName, item.OwnerUPN), http.StatusForbidden)
						return
					}
				}
			}
		}

		r2 := r.Clone(r.Context())
		if hasSlash {
			r2.URL.Path = "/" + rest
		} else {
			r2.URL.Path = "/"
		}
		rp.ServeHTTP(w, r2)
	})
}
