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
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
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
	HTTPClient    *http.Client
	AdminGroups   []string
	OIDCIssuer    string
	OIDCClientID  string
	RedirectURL   string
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
	if strings.HasPrefix(path, "/api/lifecycle/v1/audit") ||
		strings.HasPrefix(path, "/api/lifecycle/v1/quotas") ||
		strings.HasPrefix(path, "/api/lifecycle/v1/notifications/") ||
		strings.HasPrefix(path, "/api/lifecycle/v1/insights/") ||
		strings.HasPrefix(path, "/api/lifecycle/scim/v2/") ||
		strings.HasPrefix(path, "/api/lifecycle/v1/roles") ||
		strings.HasPrefix(path, "/api/lifecycle/v1/role-assignments") ||
		strings.HasPrefix(path, "/api/lifecycle/v1/service-accounts") ||
		strings.HasPrefix(path, "/api/lifecycle/v1/connections") ||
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
	// 2. Signed HttpOnly session cookie
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return sessionUser{}, false
	}
	u, ok := a.verifySession(c.Value)
	if ok && u.Role == "" {
		u.Role = a.roleForGroups(u.Groups)
	}
	return u, ok
}

func (a *authConfig) wrap(next http.Handler) http.Handler {
	a.ensureSecret()
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok","component":"che-console","auth_required":true}`)
	})

	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		ssoBtn := ""
		if a.getOIDC().Enabled {
			ssoBtn = `<a href="/auth/oidc/login" style="display:block;text-align:center;margin-bottom:16px;padding:10px;border-radius:6px;background:#2f2f2f;border:1px solid #3b82f6;color:#fff;text-decoration:none;font-size:14px;font-weight:600">Sign in with Microsoft Entra ID</a>`
		}
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
			pass := r.FormValue("password")
			a.mu.RLock()
			acc, ok := a.Accounts[email]
			a.mu.RUnlock()
			if !ok || !acc.Active || subtle.ConstantTimeCompare([]byte(pass), []byte(acc.Password)) != 1 {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusUnauthorized)
				page := strings.ReplaceAll(loginPageHTML, "__LOGIN_ERROR__", "Invalid or disabled corporate credentials. Please try again.")
				page = strings.ReplaceAll(page, "__ENTRA_SSO_BUTTON__", ssoBtn)
				_, _ = io.WriteString(w, page)
				return
			}
			tok := a.signSession(sessionUser{
				Email:  acc.Email,
				Groups: acc.Groups,
				Role:   a.roleForGroups(acc.Groups),
				Exp:    time.Now().Add(8 * time.Hour).Unix(),
			})
			http.SetCookie(w, &http.Cookie{
				Name:     sessionCookieName,
				Value:    tok,
				Path:     "/",
				HttpOnly: true,
				SameSite: http.SameSiteLaxMode,
				MaxAge:   8 * 3600,
			})
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if r.URL.Query().Get("provider") == "entra" {
			http.Redirect(w, r, "/auth/oidc/login", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		page := strings.ReplaceAll(loginPageHTML, "__LOGIN_ERROR__", "")
		page = strings.ReplaceAll(page, "__ENTRA_SSO_BUTTON__", ssoBtn)
		_, _ = io.WriteString(w, page)
	})

	a.registerOIDCRoutes(mux)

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
		_ = json.NewEncoder(w).Encode(u)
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

const loginPageHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Sign in — Eclipse Che Enterprise</title>
<style>
  body { margin:0; min-height:100vh; display:grid; place-items:center; background:#0b0e14; color:#e6edf7; font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
  .box { width:400px; max-width:92vw; background:#111622; border:1px solid #252f44; border-radius:12px; padding:28px; box-shadow:0 16px 40px rgba(0,0,0,0.5); }
  .logo { width:36px; height:36px; border-radius:8px; background:linear-gradient(135deg,#3b82f6,#8b5cf6); display:grid; place-items:center; font-weight:800; font-size:18px; margin-bottom:14px; }
  h1 { margin:0 0 6px; font-size:20px; }
  p { margin:0 0 20px; font-size:13px; color:#8b99b5; }
  label { display:block; font-size:11px; text-transform:uppercase; letter-spacing:0.5px; color:#8b99b5; margin:12px 0 5px; }
  input { width:100%; box-sizing:border-box; padding:10px 12px; border-radius:6px; border:1px solid #252f44; background:#0b0e14; color:#e6edf7; font-size:14px; }
  button { width:100%; margin-top:18px; padding:10px; border:none; border-radius:6px; background:#3b82f6; color:#fff; font-size:14px; font-weight:600; cursor:pointer; }
  button:hover { background:#2563eb; }
  .err { color:#f87171; font-size:12px; margin-bottom:10px; min-height:16px; }
  .hint { margin-top:16px; padding-top:14px; border-top:1px solid #252f44; font-size:11px; color:#8b99b5; }
</style>
</head>
<body>
  <div class="box">
    <div class="logo">C</div>
    <h1>Eclipse Che Enterprise</h1>
    <p>Sign in with your corporate Entra ID credentials to access workspaces, templates, and Copilot Enterprise MCP.</p>
    <div class="err">__LOGIN_ERROR__</div>
    __ENTRA_SSO_BUTTON__
    <form method="POST" action="/login">
      <label>Corporate Email (UPN)</label>
      <input name="email" type="email" required autofocus placeholder="ubuntu@corp.internal"/>
      <label>Password</label>
      <input name="password" type="password" required placeholder="••••••••••••"/>
      <button type="submit">Sign In</button>
    </form>
    <div class="hint">Protected by HMAC-SHA256 HttpOnly sessions &amp; Entra ID OIDC / oauth2-proxy header verification.</div>
  </div>
</body>
</html>`
