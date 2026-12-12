// SPDX-License-Identifier: EPL-2.0

package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/samlsp"
)

const sessionCookieName = "che_console_session"

type sessionUser struct {
	Email  string   `json:"email"`
	Groups []string `json:"groups"`
	Role   string   `json:"role"` // admin | user
	Exp    int64    `json:"exp"`
}

type localAccount struct {
	Email    string   `json:"email"`
	Password string   `json:"password,omitempty"`
	Groups   []string `json:"groups"`
	Active   bool     `json:"active"`
}

type authConfig struct {
	mu            sync.RWMutex
	Enabled       bool
	SigningSecret []byte
	Accounts      map[string]localAccount // lowercase email -> account
	UsersFile     string
	OIDCFile      string
	OIDC          OIDCConfig
	SAMLFile      string
	SAML          samlsp.Config
	SAMLService   *samlsp.Service
	HTTPClient    *http.Client
	AdminGroups   []string
	OIDCIssuer    string
	OIDCClientID  string
	RedirectURL   string
	// LifecycleURL is the che-lifecycle-controller base URL used to fetch the
	// live white-label Appearance (org title + banner) for the /login page.
	LifecycleURL string
	revokedUsers map[string]bool
	revokedSync  time.Time
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

// isUserRevoked checks explicit session revocations, local Active=false status, and
// live SCIM 2.0 deactivated/deleted users from <LifecycleURL>/v1/scim/revoked (closing P1-2).
func (a *authConfig) isUserRevoked(email string) bool {
	key := strings.ToLower(strings.TrimSpace(email))
	if key == "" {
		return true
	}
	a.mu.RLock()
	if acc, exists := a.Accounts[key]; exists && !acc.Active {
		a.mu.RUnlock()
		return true
	}
	if a.revokedUsers[key] {
		a.mu.RUnlock()
		return true
	}
	needSync := strings.TrimSpace(a.LifecycleURL) != "" && time.Since(a.revokedSync) > time.Second
	lcBase := strings.TrimRight(strings.TrimSpace(a.LifecycleURL), "/")
	a.mu.RUnlock()

	if needSync && lcBase != "" {
		client := a.HTTPClient
		if client == nil {
			client = &http.Client{Timeout: 1500 * time.Millisecond}
		}
		if resp, err := client.Get(lcBase + "/v1/scim/revoked"); err == nil {
			var doc struct {
				Revoked []string `json:"revoked"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&doc)
			_ = resp.Body.Close()
			a.mu.Lock()
			if a.revokedUsers == nil {
				a.revokedUsers = make(map[string]bool)
			}
			for _, u := range doc.Revoked {
				if k := strings.ToLower(strings.TrimSpace(u)); k != "" {
					a.revokedUsers[k] = true
				}
			}
			a.revokedSync = time.Now()
			rev := a.revokedUsers[key]
			a.mu.Unlock()
			return rev
		}
	}
	return false
}

func (a *authConfig) revokeUserNow(email string) {
	key := strings.ToLower(strings.TrimSpace(email))
	if key == "" {
		return
	}
	a.mu.Lock()
	if a.revokedUsers == nil {
		a.revokedUsers = make(map[string]bool)
	}
	a.revokedUsers[key] = true
	a.mu.Unlock()
}

const defaultOrgTitle = "Eclipse Che Enterprise"

// loginBranding fetches the live Appearance settings from
// <LifecycleURL>/v1/appearance, falling back to the default org title.
func (a *authConfig) loginBranding() (orgTitle, banner string) {
	orgTitle = defaultOrgTitle
	base := strings.TrimRight(strings.TrimSpace(a.LifecycleURL), "/")
	if base == "" {
		return orgTitle, ""
	}
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := client.Get(base + "/v1/appearance")
	if err != nil {
		return orgTitle, ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return orgTitle, ""
	}
	var ap struct {
		OrgName    string `json:"org_name"`
		BannerText string `json:"banner_text"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&ap); err != nil {
		return orgTitle, ""
	}
	if t := strings.TrimSpace(ap.OrgName); t != "" {
		orgTitle = t
	}
	return orgTitle, strings.TrimSpace(ap.BannerText)
}

// renderLoginPage renders the white-labelled /login card.
func (a *authConfig) renderLoginPage(errMsg string) string {
	org, banner := a.loginBranding()
	ssoBlock := ""
	var ssoBtns []string
	if a.getOIDC().Enabled {
		ssoBtns = append(ssoBtns, `<a class="sso" href="/auth/oidc/login">`+microsoftIconSVG+`<span>Sign in with Microsoft Entra ID</span></a>`)
	}
	if a.getSAML().Enabled {
		ssoBtns = append(ssoBtns, `<a class="sso" href="/auth/saml/login" style="margin-top:8px"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg><span>Sign in with SAML 2.0 SSO</span></a>`)
	}
	if len(ssoBtns) > 0 {
		ssoBlock = strings.Join(ssoBtns, "\n    ") + "\n    <div class=\"divider\"><span>or sign in with local credentials</span></div>"
	}
	errBlock := ""
	if errMsg != "" {
		errBlock = `<div class="err" role="alert">` + html.EscapeString(errMsg) + `</div>`
	}
	bannerBlock := ""
	if banner != "" {
		bannerBlock = `<div class="notice">` + html.EscapeString(banner) + `</div>`
	}
	initial := "C"
	if r := []rune(org); len(r) > 0 {
		initial = strings.ToUpper(string(r[0]))
	}
	page := strings.NewReplacer(
		"__ORG_TITLE__", html.EscapeString(org),
		"__ORG_INITIAL__", html.EscapeString(initial),
		"__LOGIN_ERROR__", errBlock,
		"__LOGIN_BANNER__", bannerBlock,
		"__ENTRA_SSO_BUTTON__", ssoBlock,
		"__CONSOLE_VERSION__", consoleVersion,
	).Replace(loginPageHTML)
	return page
}

func (a *authConfig) loadUsersFile() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if strings.TrimSpace(a.UsersFile) == "" {
		return nil
	}
	raw, err := os.ReadFile(a.UsersFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var loaded map[string]localAccount
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return err
	}
	if len(loaded) > 0 {
		a.Accounts = loaded
	}
	return nil
}

func (a *authConfig) persistUsersLocked() {
	if strings.TrimSpace(a.UsersFile) == "" {
		return
	}
	if dir := filepath.Dir(a.UsersFile); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o750)
	}
	raw, err := json.MarshalIndent(a.Accounts, "", "  ")
	if err != nil {
		return
	}
	tmp := a.UsersFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, a.UsersFile)
	}
}

func (a *authConfig) roleForGroups(groups []string) string {
	admins := a.AdminGroups
	if len(admins) == 0 {
		admins = []string{"che-admins"}
	}
	for _, g := range groups {
		for _, adm := range admins {
			if strings.EqualFold(strings.TrimSpace(g), strings.TrimSpace(adm)) {
				return "admin"
			}
		}
	}
	return "user"
}

func isAdminAPIRequest(method, path string) bool {
	if method == http.MethodGet && (path == "/api/lifecycle/v1/quotas/usage" ||
		path == "/api/lifecycle/v1/bootstrap" ||
		path == "/api/lifecycle/v1/events/stream") {
		return false
	}
	if strings.HasPrefix(path, "/api/lifecycle/v1/audit") ||
		strings.HasPrefix(path, "/api/lifecycle/v1/quotas") ||
		strings.HasPrefix(path, "/api/lifecycle/v1/notifications/") ||
		strings.HasPrefix(path, "/api/lifecycle/v1/insights/") ||
		strings.HasPrefix(path, "/api/lifecycle/scim/v2/") ||
		strings.HasPrefix(path, "/api/lifecycle/v1/roles") ||
		strings.HasPrefix(path, "/api/lifecycle/v1/role-assignments") ||
		strings.HasPrefix(path, "/api/lifecycle/v1/service-accounts") ||
		strings.HasPrefix(path, "/api/lifecycle/v1/connections") ||
		strings.HasPrefix(path, "/api/lifecycle/v1/groups") ||
		strings.HasPrefix(path, "/api/lifecycle/v1/deployment-settings") {
		return true
	}
	if method != http.MethodGet && strings.HasPrefix(path, "/api/lifecycle/v1/appearance") {
		return true
	}
	if method != http.MethodGet && strings.HasPrefix(path, "/api/lifecycle/v1/templates/") {
		return true
	}
	if method != http.MethodGet && strings.HasPrefix(path, "/api/lifecycle/v1/prebuilds") {
		return true
	}
	return false
}

func parseAccounts(spec string) map[string]localAccount {
	out := make(map[string]localAccount)
	// Format: email:password:grp1,grp2;email2:password2:grp3
	for _, entry := range strings.Split(spec, ";") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		parts := strings.SplitN(entry, ":", 3)
		if len(parts) < 2 {
			continue
		}
		email := strings.TrimSpace(parts[0])
		pass := parts[1]
		var groups []string
		if len(parts) == 3 {
			for _, g := range strings.Split(parts[2], ",") {
				if t := strings.TrimSpace(g); t != "" {
					groups = append(groups, t)
				}
			}
		}
		out[strings.ToLower(email)] = localAccount{Email: email, Password: pass, Groups: groups, Active: true}
	}
	return out
}

func (a *authConfig) ensureSecret() {
	if len(a.SigningSecret) > 0 {
		return
	}
	var keyPath string
	if strings.TrimSpace(a.OIDCFile) != "" {
		keyPath = filepath.Join(filepath.Dir(a.OIDCFile), ".signing.key")
	} else if strings.TrimSpace(a.UsersFile) != "" {
		keyPath = filepath.Join(filepath.Dir(a.UsersFile), ".signing.key")
	}
	if keyPath != "" {
		if raw, err := os.ReadFile(keyPath); err == nil && len(raw) >= 32 {
			a.SigningSecret = raw[:32]
			return
		}
	}
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	a.SigningSecret = buf
	if keyPath != "" {
		_ = os.MkdirAll(filepath.Dir(keyPath), 0o750)
		_ = os.WriteFile(keyPath, buf, 0o600)
	}
}

func (a *authConfig) signSession(u sessionUser) string {
	raw, _ := json.Marshal(u)
	payload := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, a.SigningSecret)
	_, _ = mac.Write([]byte(payload))
	sig := hex.EncodeToString(mac.Sum(nil))
	return payload + "." + sig
}

func (a *authConfig) verifySession(cookieVal string) (sessionUser, bool) {
	payload, sigHex, ok := strings.Cut(strings.TrimSpace(cookieVal), ".")
	if !ok || payload == "" || sigHex == "" {
		return sessionUser{}, false
	}
	mac := hmac.New(sha256.New, a.SigningSecret)
	_, _ = mac.Write([]byte(payload))
	expected := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(sigHex), []byte(expected)) != 1 {
		return sessionUser{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return sessionUser{}, false
	}
	var u sessionUser
	if err := json.Unmarshal(raw, &u); err != nil || u.Email == "" || time.Now().Unix() > u.Exp {
		return sessionUser{}, false
	}
	return u, true
}

func (a *authConfig) resolveAccount(input string) (localAccount, bool) {
	key := strings.ToLower(strings.TrimSpace(input))
	if key == "" {
		return localAccount{}, false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if acc, ok := a.Accounts[key]; ok {
		return acc, true
	}
	// Allow convenient short username (e.g. "admin" -> "admin@corp.internal") when unambiguous.
	if !strings.Contains(key, "@") {
		prefix := key + "@"
		var matched localAccount
		hits := 0
		for k, acc := range a.Accounts {
			if strings.HasPrefix(k, prefix) {
				matched = acc
				hits++
			}
		}
		if hits == 1 {
			return matched, true
		}
	}
	return localAccount{}, false
}

func (a *authConfig) currentUser(r *http.Request) (sessionUser, bool) {
	// 1. Trust oauth2-proxy / Entra ID ingress headers when present
	if email := strings.TrimSpace(r.Header.Get("X-Forwarded-Email")); email != "" {
		var groups []string
		for _, g := range strings.Split(r.Header.Get("X-Forwarded-Groups"), ",") {
			if t := strings.TrimSpace(g); t != "" {
				groups = append(groups, t)
			}
		}
		return sessionUser{Email: email, Groups: groups, Role: a.roleForGroups(groups), Exp: time.Now().Add(time.Hour).Unix()}, true
	}
	// 2. Signed HttpOnly session cookie, or signed X-Che-Session / _cs fallback for embedded IDE webviews where cross-site HTTP cookies are blocked
	var rawTok string
	if c, err := r.Cookie(sessionCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		rawTok = strings.TrimSpace(c.Value)
	} else if h := strings.TrimSpace(r.Header.Get("X-Che-Session")); h != "" {
		rawTok = h
	} else if authz := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		rawTok = strings.TrimSpace(authz[7:])
	} else if (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.TrimSpace(r.URL.Query().Get("_cs")) != "" {
		rawTok = strings.TrimSpace(r.URL.Query().Get("_cs"))
	}
	if rawTok == "" {
		return sessionUser{}, false
	}
	u, ok := a.verifySession(rawTok)
	if !ok || a.isUserRevoked(u.Email) {
		return sessionUser{}, false
	}
	if u.Role == "" {
		u.Role = a.roleForGroups(u.Groups)
	}
	return u, true
}

func (a *authConfig) wrap(next http.Handler) http.Handler {
	a.ensureSecret()
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":        "ok",
			"component":     "che-console",
			"version":       consoleVersion,
			"auth_required": a.Enabled,
		})
	})

	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			emailInput := r.FormValue("email")
			pass := r.FormValue("password")
			acc, ok := a.resolveAccount(emailInput)
			passMatch := ok && (subtle.ConstantTimeCompare([]byte(pass), []byte(acc.Password)) == 1 ||
				subtle.ConstantTimeCompare([]byte(strings.TrimSpace(pass)), []byte(acc.Password)) == 1)
			if !ok || !acc.Active || !passMatch || a.isUserRevoked(acc.Email) {
				log.Printf("che-console: login denied input=%q resolved_ok=%v pass_len=%d remote=%s ua=%q", strings.TrimSpace(emailInput), ok, len(pass), r.RemoteAddr, r.UserAgent())
				if strings.Contains(r.Header.Get("Accept"), "application/json") {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusUnauthorized)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": "Invalid or disabled corporate credentials. Please try again."})
					return
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, a.renderLoginPage("Invalid or disabled corporate credentials. Please try again."))
				return
			}
			role := a.roleForGroups(acc.Groups)
			log.Printf("che-console: login ok email=%q role=%s accept=%q dest=%q remote=%s", acc.Email, role, r.Header.Get("Accept"), r.Header.Get("Sec-Fetch-Dest"), r.RemoteAddr)
			tok := a.signSession(sessionUser{
				Email:  acc.Email,
				Groups: acc.Groups,
				Role:   role,
				Exp:    time.Now().Add(8 * time.Hour).Unix(),
			})
			http.SetCookie(w, &http.Cookie{
				Name:     sessionCookieName,
				Value:    tok,
				Path:     "/",
				HttpOnly: true,
				Secure:   isHTTPS(r),
				SameSite: http.SameSiteLaxMode,
				MaxAge:   8 * 3600,
			})
			if strings.Contains(r.Header.Get("Accept"), "application/json") {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"status":        "ok",
					"email":         acc.Email,
					"role":          role,
					"session_token": tok,
				})
				return
			}
			target := "/"
			if strings.EqualFold(r.Header.Get("Sec-Fetch-Dest"), "iframe") || strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
				target = "/?_cs=" + url.QueryEscape(tok)
			}
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
		if r.URL.Query().Get("provider") == "entra" {
			http.Redirect(w, r, "/auth/oidc/login", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, a.renderLoginPage(""))
	})

	a.registerOIDCRoutes(mux)
	a.registerSAMLRoutes(mux)

	mux.HandleFunc("/admin/revoke-user", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		u, ok := a.currentUser(r)
		if !ok || u.Role != "admin" {
			http.Error(w, `{"error":"forbidden: admin role required"}`, http.StatusForbidden)
			return
		}
		var req struct {
			Email string `json:"email"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Email) == "" {
			http.Error(w, "valid email required", http.StatusBadRequest)
			return
		}
		a.revokeUserNow(req.Email)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "revoked", "email": strings.ToLower(strings.TrimSpace(req.Email))})
	})

	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookieName,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			MaxAge:   -1,
		})
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	})

	mux.HandleFunc("/admin/users", func(w http.ResponseWriter, r *http.Request) {
		u, ok := a.currentUser(r)
		if !ok {
			http.Error(w, `{"error":"authentication required"}`, http.StatusUnauthorized)
			return
		}
		if u.Role != "admin" {
			http.Error(w, `{"error":"forbidden: admin role required"}`, http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			a.mu.RLock()
			list := make([]map[string]any, 0, len(a.Accounts))
			for _, acc := range a.Accounts {
				list = append(list, map[string]any{
					"email":  acc.Email,
					"groups": acc.Groups,
					"role":   a.roleForGroups(acc.Groups),
					"active": acc.Active,
				})
			}
			a.mu.RUnlock()
			sort.Slice(list, func(i, j int) bool { return list[i]["email"].(string) < list[j]["email"].(string) })
			_ = json.NewEncoder(w).Encode(list)
		case http.MethodPost:
			var req struct {
				Email    string   `json:"email"`
				Password string   `json:"password"`
				Groups   []string `json:"groups"`
				Active   *bool    `json:"active"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Email) == "" {
				http.Error(w, "valid email required", http.StatusBadRequest)
				return
			}
			key := strings.ToLower(strings.TrimSpace(req.Email))
			a.mu.Lock()
			existing, exists := a.Accounts[key]
			pass := req.Password
			if pass == "" && exists {
				pass = existing.Password
			}
			if pass == "" {
				a.mu.Unlock()
				http.Error(w, "password required for new user", http.StatusBadRequest)
				return
			}
			active := true
			if req.Active != nil {
				active = *req.Active
			}
			a.Accounts[key] = localAccount{Email: strings.TrimSpace(req.Email), Password: pass, Groups: req.Groups, Active: active}
			a.persistUsersLocked()
			a.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"email": strings.TrimSpace(req.Email), "groups": req.Groups, "role": a.roleForGroups(req.Groups), "active": active})
		case http.MethodDelete:
			email := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("email")))
			if email == "" || email == strings.ToLower(u.Email) {
				http.Error(w, "cannot delete empty or currently signed-in admin", http.StatusBadRequest)
				return
			}
			a.mu.Lock()
			delete(a.Accounts, email)
			a.persistUsersLocked()
			a.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "deleted", "email": email})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/auth/me", func(w http.ResponseWriter, r *http.Request) {
		u, ok := a.currentUser(r)
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			sessionUser
			Version string `json:"version"`
		}{u, consoleVersion})
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !a.Enabled {
			next.ServeHTTP(w, r)
			return
		}
		u, ok := a.currentUser(r)
		if !ok {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				http.Error(w, `{"error":"authentication required"}`, http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		if u.Role != "admin" && isAdminAPIRequest(r.Method, r.URL.Path) {
			http.Error(w, `{"error":"forbidden: platform admin role (che-admins) required"}`, http.StatusForbidden)
			return
		}
		// Propagate verified user identity & Entra groups downstream to che-lifecycle-controller / port-share proxy
		r2 := r.Clone(r.Context())
		r2.Header.Set("X-Forwarded-Email", u.Email)
		r2.Header.Set("X-Forwarded-Groups", strings.Join(u.Groups, ","))
		r2.Header.Set("X-Che-Role", u.Role)
		next.ServeHTTP(w, r2)
	})

	return mux
}

// microsoftIconSVG is a simple four-square glyph used on the Entra ID SSO button.
const microsoftIconSVG = `<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><rect x="0" y="0" width="7.5" height="7.5" fill="#f25022"/><rect x="8.5" y="0" width="7.5" height="7.5" fill="#7fba00"/><rect x="0" y="8.5" width="7.5" height="7.5" fill="#00a4ef"/><rect x="8.5" y="8.5" width="7.5" height="7.5" fill="#ffb900"/></svg>`

const loginPageHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Sign in — __ORG_TITLE__</title>
<style>
  * { box-sizing:border-box; }
  body { margin:0; min-height:100vh; display:grid; place-items:center; color:#e2e8f0; font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; -webkit-font-smoothing:antialiased;
         background:radial-gradient(1200px 600px at 50% -10%, rgba(59,130,246,0.10), transparent 60%), #0a0e17; }
  .wrap { width:400px; max-width:92vw; }
  .box { background:#0f1522; border:1px solid rgba(148,163,184,0.14); border-radius:14px; padding:32px 30px 26px; box-shadow:0 1px 0 rgba(255,255,255,0.03) inset, 0 24px 60px rgba(0,0,0,0.55); }
  .brand { display:flex; align-items:center; gap:12px; margin-bottom:22px; }
  .logo { width:38px; height:38px; flex-shrink:0; border-radius:10px; background:linear-gradient(135deg,#3b82f6,#6366f1); display:grid; place-items:center; font-weight:700; font-size:17px; color:#fff; box-shadow:0 6px 18px rgba(59,130,246,0.35); }
  h1 { margin:0; font-size:18px; font-weight:650; letter-spacing:-0.01em; line-height:1.25; }
  .tag { font-size:12px; color:#64748b; margin-top:2px; }
  p.lead { margin:0 0 20px; font-size:13px; line-height:1.55; color:#94a3b8; }
  .notice { margin:0 0 16px; padding:9px 12px; border-radius:8px; font-size:12px; color:#93c5fd; background:rgba(59,130,246,0.08); border:1px solid rgba(59,130,246,0.25); }
  .err { margin:0 0 16px; padding:9px 12px; border-radius:8px; font-size:12px; color:#fca5a5; background:rgba(239,68,68,0.08); border:1px solid rgba(239,68,68,0.3); }
  .sso { display:flex; align-items:center; justify-content:center; gap:10px; width:100%; padding:10px 12px; border-radius:8px; background:#151c2c; border:1px solid rgba(148,163,184,0.22); color:#f1f5f9; text-decoration:none; font-size:14px; font-weight:600; white-space:nowrap; transition:background .15s,border-color .15s; }
  .sso:hover { background:#1b2436; border-color:rgba(148,163,184,0.36); }
  .sso:focus-visible, input:focus-visible, button:focus-visible { outline:none; box-shadow:0 0 0 3px rgba(59,130,246,0.35); border-color:#3b82f6; }
  .divider { display:flex; align-items:center; gap:12px; margin:20px 0 4px; font-size:11px; color:#64748b; white-space:nowrap; }
  .divider::before, .divider::after { content:""; flex:1; height:1px; background:rgba(148,163,184,0.14); }
  label { display:block; font-size:12px; font-weight:500; color:#94a3b8; margin:14px 0 6px; }
  input { width:100%; padding:10px 12px; border-radius:8px; border:1px solid rgba(148,163,184,0.18); background:#0a0e17; color:#e2e8f0; font-size:14px; transition:border-color .15s; }
  input::placeholder { color:#475569; }
  button { width:100%; margin-top:20px; padding:10px; border:1px solid #3b82f6; border-radius:8px; background:#3b82f6; color:#fff; font-size:14px; font-weight:600; cursor:pointer; white-space:nowrap; transition:background .15s; }
  button:hover { background:#2563eb; }
  .foot { display:flex; justify-content:space-between; align-items:center; gap:10px; margin-top:16px; padding:0 4px; font-size:11px; color:#475569; }
  .ver { padding:2px 8px; border-radius:99px; border:1px solid rgba(148,163,184,0.18); color:#94a3b8; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
</style>
</head>
<body>
  <div class="wrap">
    <div class="box">
      <div class="brand">
        <div class="logo">__ORG_INITIAL__</div>
        <div><h1>__ORG_TITLE__</h1><div class="tag">Cloud Development Environments</div></div>
      </div>
      <p class="lead">Sign in to access your workspaces, templates and GitHub Copilot Enterprise.</p>
      __LOGIN_BANNER__
      __LOGIN_ERROR__
      <div id="js-err" class="err" role="alert" style="display:none"></div>
      __ENTRA_SSO_BUTTON__
      <form id="login-form" method="POST" action="/login">
        <label for="email">Corporate email (UPN) or username</label>
        <input id="email" name="email" type="text" required autofocus autocomplete="username" placeholder="admin@corp.internal"/>
        <label for="password">Password</label>
        <input id="password" name="password" type="password" required autocomplete="current-password" placeholder="••••••••••••"/>
        <button id="login-btn" type="submit">Sign in</button>
      </form>
    </div>
    <div class="foot"><span>Secured by Entra ID OIDC &amp; signed HttpOnly sessions</span><span class="ver">__CONSOLE_VERSION__</span></div>
  </div>
  <script>
  document.getElementById('login-form').addEventListener('submit', async function(ev) {
    ev.preventDefault();
    const errEl = document.getElementById('js-err');
    const btn = document.getElementById('login-btn');
    errEl.style.display = 'none';
    btn.disabled = true; btn.textContent = 'Signing in…';
    try {
      const body = new URLSearchParams({
        email: document.getElementById('email').value,
        password: document.getElementById('password').value
      });
      const res = await fetch('/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json' },
        body,
        credentials: 'include'
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.session_token) {
        errEl.textContent = data.error || 'Invalid or disabled corporate credentials. Please try again.';
        errEl.style.display = 'block';
        btn.disabled = false; btn.textContent = 'Sign in';
        return;
      }
      try { sessionStorage.setItem('che_session_token', data.session_token); } catch {}
      const chk = await fetch('/auth/me', { credentials: 'include' }).catch(() => ({ ok: false }));
      const target = (chk && chk.ok) ? '/#/workspaces' : ('/?_cs=' + encodeURIComponent(data.session_token) + '#/workspaces');
      try { window.location.assign(target); } catch {}
      setTimeout(async function() {
        if (window.location.pathname.indexOf('/login') === 0) {
          try {
            const htmlRes = await fetch('/', {
              headers: { 'X-Che-Session': data.session_token },
              credentials: 'include'
            });
            if (htmlRes.ok) {
              const html = await htmlRes.text();
              try { history.replaceState(null, '', target); } catch {}
              document.open();
              document.write(html);
              document.close();
            }
          } catch {}
        }
      }, 250);
    } catch (e) {
      this.submit();
    }
  });
  </script>
</body>
</html>`
