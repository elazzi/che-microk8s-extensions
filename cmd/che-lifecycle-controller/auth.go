// SPDX-License-Identifier: EPL-2.0

package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/elazzi/che-microk8s-extensions/pkg/enterprise"
)

// internalOnlyPrefix guards control-plane endpoints reserved for first-party daemons
// (che-console, che-ssh-relay, che-policy-webhook, che-copilot-egress-proxy). They accept
// ONLY the shared X-Che-Internal-Token and always reject che_sa_* Service Account tokens.
const internalOnlyPrefix = "/v1/internal/"

// isInternalOnlyPath reports whether p is an internal-token-only route.
func isInternalOnlyPath(method, p string) bool {
	if strings.HasPrefix(p, internalOnlyPrefix) {
		return true
	}
	// Standalone che-ssh-relay replicas push live transport telemetry here.
	return method == http.MethodPost && p == "/v1/ssh-relay/report"
}

// newLifecycleAuthMiddleware enforces X-Che-Internal-Token (constant-time) or verified
// che_sa_* service-account bearer tokens across all control-plane endpoints except
// /healthz, /readyz, /scim/v2/* (fail-closed SCIM bearer token), /v1/ssh-relay/<ws>
// (relay upgrade token), and POST /v1/activity (accepts internal token OR dedicated
// least-privilege agent heartbeat token). Routes under /v1/internal/* and
// POST /v1/ssh-relay/report require the internal token exclusively (fail-closed when
// no internal token is configured, and never satisfiable by Service Account tokens).
func newLifecycleAuthMiddleware(internalToken, heartbeatToken string, entStore *enterprise.Store, next http.Handler) http.Handler {
	internalToken = strings.TrimSpace(internalToken)
	heartbeatToken = strings.TrimSpace(heartbeatToken)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "/healthz" || p == "/readyz" {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(p, "/scim/v2/") {
			next.ServeHTTP(w, r)
			return
		}

		gotInternal := strings.TrimSpace(r.Header.Get("X-Che-Internal-Token"))
		gotAgent := strings.TrimSpace(r.Header.Get("X-Che-Agent-Token"))
		gotBearer := extractBearer(r.Header.Get("Authorization"))

		if isInternalOnlyPath(r.Method, p) {
			if firstSAToken(gotBearer, gotInternal) != "" {
				writeAuthError(w, http.StatusForbidden, "forbidden: internal control-plane endpoints do not accept service account tokens")
				return
			}
			if internalToken == "" {
				writeAuthError(w, http.StatusServiceUnavailable, "internal control-plane API disabled: CHE_INTERNAL_API_TOKEN is not configured")
				return
			}
			if !constTimeTokenMatch(gotInternal, internalToken) && !constTimeTokenMatch(gotBearer, internalToken) {
				writeAuthError(w, http.StatusUnauthorized, "unauthorized: X-Che-Internal-Token required")
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		if strings.HasPrefix(p, "/v1/ssh-relay/") && p != "/v1/ssh-relay/stats" {
			next.ServeHTTP(w, r)
			return
		}

		if r.Method == http.MethodPost && p == "/v1/activity" {
			if heartbeatToken != "" && (constTimeTokenMatch(gotAgent, heartbeatToken) || constTimeTokenMatch(gotInternal, heartbeatToken) || constTimeTokenMatch(gotBearer, heartbeatToken)) {
				r2 := stripForwardedIdentityHeaders(r)
				next.ServeHTTP(w, r2)
				return
			}
			if internalToken != "" && (constTimeTokenMatch(gotInternal, internalToken) || constTimeTokenMatch(gotBearer, internalToken)) {
				next.ServeHTTP(w, r)
				return
			}
			if saTok := firstSAToken(gotBearer, gotInternal); saTok != "" && entStore != nil {
				if sa, ok := entStore.VerifyServiceAccountToken(saTok); ok {
					if allowed, _ := entStore.AuthorizeServiceAccountRequest(sa, r.Method, p); allowed {
						r2 := stripForwardedIdentityHeaders(r)
						r2.Header.Set("X-Forwarded-Email", "sa:"+sa.Name)
						next.ServeHTTP(w, r2)
						return
					}
					writeAuthError(w, http.StatusForbidden, "forbidden: service account lacks permission")
					return
				}
				writeAuthError(w, http.StatusUnauthorized, "unauthorized: invalid or revoked service account token")
				return
			}
			if internalToken == "" && heartbeatToken == "" {
				next.ServeHTTP(w, r)
				return
			}
			writeAuthError(w, http.StatusUnauthorized, "unauthorized: valid internal or agent heartbeat token required")
			return
		}

		// Service account bearer authentication (always strips client-supplied X-Forwarded-* and X-Che-Role!).
		if saTok := firstSAToken(gotBearer, gotInternal); saTok != "" {
			if entStore == nil {
				writeAuthError(w, http.StatusUnauthorized, "unauthorized: service accounts unavailable")
				return
			}
			sa, ok := entStore.VerifyServiceAccountToken(saTok)
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "unauthorized: invalid, expired, or revoked service account token")
				return
			}
			allowed, isAdmin := entStore.AuthorizeServiceAccountRequest(sa, r.Method, p)
			if !allowed {
				writeAuthError(w, http.StatusForbidden, fmt.Sprintf("forbidden: service account role %q cannot access %s %s", sa.Role, r.Method, p))
				return
			}
			r2 := stripForwardedIdentityHeaders(r)
			r2.Header.Set("X-Forwarded-Email", "sa:"+sa.Name)
			if isAdmin {
				r2.Header.Set("X-Che-Role", "admin")
			} else {
				r2.Header.Set("X-Che-Role", "service-account")
			}
			next.ServeHTTP(w, r2)
			return
		}

		if internalToken != "" {
			if !constTimeTokenMatch(gotInternal, internalToken) && !constTimeTokenMatch(gotBearer, internalToken) {
				writeAuthError(w, http.StatusUnauthorized, "unauthorized: X-Che-Internal-Token required")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func constTimeTokenMatch(got, expected string) bool {
	if expected == "" {
		return false
	}
	hGot := sha256.Sum256([]byte(got))
	hExp := sha256.Sum256([]byte(expected))
	hashEq := subtle.ConstantTimeCompare(hGot[:], hExp[:])
	lenEq := subtle.ConstantTimeEq(int32(len(got)), int32(len(expected)))
	return (hashEq & lenEq) == 1
}

func extractBearer(authHeader string) string {
	trimmed := strings.TrimSpace(authHeader)
	if len(trimmed) < 7 || !strings.EqualFold(trimmed[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(trimmed[7:])
}

func firstSAToken(candidates ...string) string {
	for _, c := range candidates {
		if strings.HasPrefix(c, "che_sa_") {
			return c
		}
	}
	return ""
}

func stripForwardedIdentityHeaders(r *http.Request) *http.Request {
	r2 := r.Clone(r.Context())
	r2.Header.Del("X-Forwarded-Email")
	r2.Header.Del("X-Forwarded-User")
	r2.Header.Del("X-Forwarded-Groups")
	r2.Header.Del("X-Che-Role")
	return r2
}

func writeAuthError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
