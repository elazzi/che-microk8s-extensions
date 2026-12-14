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
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/elazzi/che-microk8s-extensions/pkg/samlsp"
)

const (
	sessionCookieName      = "che_console_session"
	localAccountBcryptCost = bcrypt.DefaultCost
	loginRateLimitMaxFails = 10
	loginRateLimitWindow   = time.Minute
	maxAdminBodyBytes      = 64 << 10 // 64 KiB
	consoleCSPHeader       = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'self'; base-uri 'self'; form-action 'self'; object-src 'none'"
)

var (
	dummyBcryptHash     []byte
	defaultLoopbackCIDR = parseTrustedCIDRs("127.0.0.1/32,::1/128")
)

func init() {
	h, err := bcrypt.GenerateFromPassword([]byte("che-console-constant-time-dummy-password"), bcrypt.DefaultCost)
	if err == nil {
		dummyBcryptHash = h
	}
}

type sessionUser struct {
	Email          string   `json:"email"`
	Groups         []string `json:"groups"`
	LeaderGroups   []string `json:"leader_groups,omitempty"`
	Role           string   `json:"role"` // admin | user
	EffectiveRole  string   `json:"effective_role,omitempty"`
	CopilotEnabled *bool    `json:"copilot_enabled,omitempty"`
	Exp            int64    `json:"exp"`
	JTI            string   `json:"jti,omitempty"`
}

type localAccount struct {
	Email        string   `json:"email"`
	Password     string   `json:"password,omitempty"`
	PasswordHash string   `json:"password_hash,omitempty"`
	Groups       []string `json:"groups"`
	Active       bool     `json:"active"`
}

type loginRateLimiter struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
}

func (l *loginRateLimiter) pruneAndCountLocked(key string, now time.Time) int {
	if key == "" {
		return 0
	}
	cutoff := now.Add(-loginRateLimitWindow)
	list := l.attempts[key]
	kept := list[:0]
	for _, ts := range list {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(l.attempts, key)
		return 0
	}
	l.attempts[key] = kept
	return len(kept)
}

func (l *loginRateLimiter) allow(ip, account string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.attempts == nil {
		l.attempts = make(map[string][]time.Time)
	}
	if len(l.attempts) > 4096 {
		cutoff := now.Add(-loginRateLimitWindow)
		for k, list := range l.attempts {
			if len(list) == 0 || !list[len(list)-1].After(cutoff) {
				delete(l.attempts, k)
			}
		}
	}
	if ip != "" && l.pruneAndCountLocked("ip:"+ip, now) >= loginRateLimitMaxFails {
		return false
	}
	if account != "" && l.pruneAndCountLocked("acct:"+account, now) >= loginRateLimitMaxFails {
		return false
	}
	return true
}

func (l *loginRateLimiter) recordFailure(ip, account string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.attempts == nil {
		l.attempts = make(map[string][]time.Time)
	}
	if ip != "" {
		_ = l.pruneAndCountLocked("ip:"+ip, now)
		l.attempts["ip:"+ip] = append(l.attempts["ip:"+ip], now)
	}
	if account != "" {
		_ = l.pruneAndCountLocked("acct:"+account, now)
		l.attempts["acct:"+account] = append(l.attempts["acct:"+account], now)
	}
}

func (l *loginRateLimiter) resetAccount(account string) {
	if account == "" {
		return
	}
	l.mu.Lock()
	delete(l.attempts, "acct:"+account)
	l.mu.Unlock()
}

type authConfig struct {
	mu                    sync.RWMutex
	Enabled               bool
	SigningSecret         []byte
	Accounts              map[string]localAccount // lowercase email -> account
	UsersFile             string
	OIDCFile              string
	OIDC                  OIDCConfig
	SAMLFile              string
	SAML                  samlsp.Config
	SAMLService           *samlsp.Service
	HTTPClient            *http.Client
	AllowLoopbackOIDC     bool
	AdminGroups           []string
	OIDCIssuer            string
	OIDCClientID          string
	RedirectURL           string
	PublicBaseURL         string
	InternalAPIToken      string
	TrustForwardedHeaders bool
	TrustedProxyCIDRs     []*net.IPNet
	// LifecycleURL is the che-lifecycle-controller base URL used to fetch the
	// live white-label Appearance (org title + banner) and SCIM revocation list.
	LifecycleURL        string
	revokedUsers        map[string]bool
	revokedSync         time.Time
	revokedJTIs         map[string]int64
	usersStateSync      time.Time
	usersStateSeeded    bool
	oidcStateSync       time.Time
	oidcStateSeeded     bool
	samlCfgStateSync    time.Time
	samlCfgStateSeeded  bool
	revokedJTIStateSync time.Time
	limiterOnce         sync.Once
	limiter             *loginRateLimiter
}

func extractServiceAccountBearer(r *http.Request) string {
	if r == nil {
		return ""
	}
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(raw) < 7 || !strings.EqualFold(raw[:7], "Bearer ") {
		return ""
	}
	tok := strings.TrimSpace(raw[7:])
	if strings.HasPrefix(tok, "che_sa_") && len(tok) > len("che_sa_") {
		return tok
	}
	return ""
}

func hasSessionCookie(r *http.Request) bool {
	if r == nil {
		return false
	}
	c, err := r.Cookie(sessionCookieName)
	return err == nil && strings.TrimSpace(c.Value) != ""
}

func isServiceAccountPassthroughRequest(r *http.Request) bool {
	if r == nil || hasSessionCookie(r) {
		return false
	}
	p := r.URL.Path
	if !strings.HasPrefix(p, "/api/lifecycle/") || strings.HasPrefix(p, "/api/lifecycle/v1/internal/") {
		return false
	}
	return extractServiceAccountBearer(r) != ""
}

func stripAllClientIdentityHeaders(h http.Header) {
	for k := range h {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-forwarded-") {
			h.Del(k)
		}
	}
	h.Del("X-Che-Role")
	h.Del("X-Che-Internal-Token")
}

func (a *authConfig) rateLimiter() *loginRateLimiter {
	a.limiterOnce.Do(func() {
		a.limiter = &loginRateLimiter{attempts: make(map[string][]time.Time)}
	})
	return a.limiter
}

func (a *authConfig) internalToken() string {
	a.mu.RLock()
	tok := strings.TrimSpace(a.InternalAPIToken)
	a.mu.RUnlock()
	if tok != "" {
		return tok
	}
	return strings.TrimSpace(os.Getenv("CHE_INTERNAL_API_TOKEN"))
}

func parseTrustedCIDRs(spec string) []*net.IPNet {
	var out []*net.IPNet
	for _, raw := range strings.Split(spec, ",") {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		if !strings.Contains(t, "/") {
			if ip := net.ParseIP(t); ip != nil {
				if ip.To4() != nil {
					t += "/32"
				} else {
					t += "/128"
				}
			}
		}
		if _, cidr, err := net.ParseCIDR(t); err == nil && cidr != nil {
			out = append(out, cidr)
		}
	}
	return out
}

func remoteClientIP(r *http.Request) net.IP {
	raw := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.TrimPrefix(strings.TrimSuffix(raw, "]"), "[")
	return net.ParseIP(raw)
}

func (a *authConfig) isTrustedProxy(r *http.Request) bool {
	ip := remoteClientIP(r)
	if ip == nil {
		return false
	}
	cidrs := a.TrustedProxyCIDRs
	if len(cidrs) == 0 {
		cidrs = defaultLoopbackCIDR
	}
	for _, c := range cidrs {
		if c.Contains(ip) {
			return true
		}
	}
	return false
}

func (a *authConfig) isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if a.isTrustedProxy(r) && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		return true
	}
	return false
}

func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	ip := remoteClientIP(r)
	if ip != nil && ip.IsLoopback() && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		return true
	}
	return false
}

func (a *authConfig) resolvePublicBaseURL(r *http.Request) (string, error) {
	a.mu.RLock()
	pub := strings.TrimRight(strings.TrimSpace(a.PublicBaseURL), "/")
	a.mu.RUnlock()
	if pub != "" {
		return pub, nil
	}
	host := strings.TrimSpace(r.Host)
	if host == "" || strings.ContainsAny(host, "/\\@\r\n\t ") {
		return "", errors.New("invalid or untrusted Host header; configure --public-base-url")
	}
	scheme := "http"
	if a.isHTTPS(r) {
		scheme = "https"
	}
	return scheme + "://" + host, nil
}

// isUserRevoked checks explicit session revocations, local Active=false status, and
// live SCIM 2.0 deactivated/deleted users from <LifecycleURL>/v1/scim/revoked.
func (a *authConfig) isUserRevoked(email string) bool {
	key := strings.ToLower(strings.TrimSpace(email))
	if key == "" {
		return true
	}
	a.syncUsersStateFromLifecycle(false)
	a.syncRevocationsFromLifecycle(false)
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
		hdrs := map[string]string{}
		if tok := a.internalToken(); tok != "" {
			hdrs["X-Che-Internal-Token"] = tok
		}
		if resp, err := doLifecycleRequest(client, lcBase, http.MethodGet, "/v1/scim/revoked", nil, hdrs); err == nil {
			var doc struct {
				Revoked []string `json:"revoked"`
			}
			if resp.StatusCode == http.StatusOK {
				_ = json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&doc)
			}
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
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
	a.pushRevocationsToLifecycle()
}

func (a *authConfig) revokeJTI(jti string, exp int64) {
	jti = strings.TrimSpace(jti)
	if jti == "" {
		return
	}
	now := time.Now().Unix()
	if exp <= now {
		exp = now + 8*3600
	}
	a.mu.Lock()
	if a.revokedJTIs == nil {
		a.revokedJTIs = make(map[string]int64)
	}
	for k, v := range a.revokedJTIs {
		if now > v {
			delete(a.revokedJTIs, k)
		}
	}
	a.revokedJTIs[jti] = exp
	a.mu.Unlock()
	a.pushRevocationsToLifecycle()
}

func (a *authConfig) isJTIRevoked(jti string) bool {
	if jti == "" {
		return false
	}
	a.syncRevocationsFromLifecycle(false)
	now := time.Now().Unix()
	a.mu.RLock()
	exp, exists := a.revokedJTIs[jti]
	a.mu.RUnlock()
	return exists && now <= exp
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
	hdrs := map[string]string{}
	if tok := a.internalToken(); tok != "" {
		hdrs["X-Che-Internal-Token"] = tok
	}
	resp, err := doLifecycleRequest(client, base, http.MethodGet, "/v1/appearance", nil, hdrs)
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
	a.syncOIDCStateFromLifecycle(false)
	a.syncSAMLStateFromLifecycle(false)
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
		"__CONSOLE_VERSION__", html.EscapeString(consoleVersion),
	).Replace(loginPageHTML)
	return page
}

func isBcryptHash(s string) bool {
	return strings.HasPrefix(s, "$2a$") || strings.HasPrefix(s, "$2b$") || strings.HasPrefix(s, "$2y$")
}

func hashAccountPassword(raw string) (string, error) {
	if isBcryptHash(raw) {
		return raw, nil
	}
	hashed, err := bcrypt.GenerateFromPassword([]byte(raw), localAccountBcryptCost)
	if err != nil {
		return "", err
	}
	return string(hashed), nil
}

func normalizeAccountHashes(accounts map[string]localAccount) (map[string]localAccount, bool) {
	upgraded := false
	for k, acc := range accounts {
		if acc.PasswordHash == "" && acc.Password != "" {
			if isBcryptHash(acc.Password) {
				acc.PasswordHash = acc.Password
				acc.Password = ""
				accounts[k] = acc
				upgraded = true
			} else if h, err := hashAccountPassword(acc.Password); err == nil {
				acc.PasswordHash = h
				acc.Password = ""
				accounts[k] = acc
				upgraded = true
			}
		} else if acc.PasswordHash != "" && acc.Password != "" {
			acc.Password = ""
			accounts[k] = acc
			upgraded = true
		}
	}
	return accounts, upgraded
}

func verifyAccountPassword(acc localAccount, exists bool, inputPass string) bool {
	if !exists {
		if len(dummyBcryptHash) > 0 {
			_ = bcrypt.CompareHashAndPassword(dummyBcryptHash, []byte(inputPass))
		}
		return false
	}
	hashStr := acc.PasswordHash
	if hashStr == "" && isBcryptHash(acc.Password) {
		hashStr = acc.Password
	}
	if hashStr != "" {
		if bcrypt.CompareHashAndPassword([]byte(hashStr), []byte(inputPass)) == nil {
			return true
		}
		trimmed := strings.TrimSpace(inputPass)
		if trimmed != inputPass && bcrypt.CompareHashAndPassword([]byte(hashStr), []byte(trimmed)) == nil {
			return true
		}
		return false
	}
	// In-memory account initialized via parseAccounts: run dummy bcrypt for timing parity
	// and compare fixed-width SHA-256 digests so cleartext length is never leaked.
	if len(dummyBcryptHash) > 0 {
		_ = bcrypt.CompareHashAndPassword(dummyBcryptHash, []byte(inputPass))
	}
	if acc.Password == "" {
		return false
	}
	wantSum := sha256.Sum256([]byte(acc.Password))
	gotSum := sha256.Sum256([]byte(inputPass))
	trimSum := sha256.Sum256([]byte(strings.TrimSpace(inputPass)))
	return subtle.ConstantTimeCompare(gotSum[:], wantSum[:]) == 1 ||
		subtle.ConstantTimeCompare(trimSum[:], wantSum[:]) == 1
}

func (a *authConfig) ensureBootstrapAdmin(explicitSecretFile string) (string, error) {
	rnd := make([]byte, 24)
	if _, err := rand.Read(rnd); err != nil {
		return "", err
	}
	bootstrapPass := base64.RawURLEncoding.EncodeToString(rnd)
	hashed, err := hashAccountPassword(bootstrapPass)
	if err != nil {
		return "", err
	}
	secretPath := strings.TrimSpace(explicitSecretFile)
	if secretPath == "" {
		if strings.TrimSpace(a.UsersFile) != "" {
			secretPath = filepath.Join(filepath.Dir(a.UsersFile), "bootstrap-admin.secret")
		} else if strings.TrimSpace(a.OIDCFile) != "" {
			secretPath = filepath.Join(filepath.Dir(a.OIDCFile), "bootstrap-admin.secret")
		} else {
			secretPath = filepath.Join(os.TempDir(), "che-console-bootstrap-admin.secret")
		}
	}
	if dir := filepath.Dir(secretPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
	}
	content := fmt.Sprintf("email=admin@corp.internal\npassword=%s\n", bootstrapPass)
	if err := os.WriteFile(secretPath, []byte(content), 0o600); err != nil {
		return "", err
	}

	a.mu.Lock()
	if a.Accounts == nil {
		a.Accounts = make(map[string]localAccount)
	}
	admGroups := a.AdminGroups
	if len(admGroups) == 0 {
		admGroups = []string{"che-admins"}
	}
	a.Accounts["admin@corp.internal"] = localAccount{
		Email:        "admin@corp.internal",
		PasswordHash: hashed,
		Groups:       append([]string(nil), admGroups...),
		Active:       true,
	}
	a.persistUsersFileOnlyLocked()
	a.mu.Unlock()
	a.pushUsersStateToLifecycle()
	return secretPath, nil
}

func (a *authConfig) loadUsersFile() error {
	a.mu.Lock()
	if strings.TrimSpace(a.UsersFile) != "" {
		raw, err := os.ReadFile(a.UsersFile)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				a.mu.Unlock()
				return err
			}
		} else {
			var loaded map[string]localAccount
			if err := json.Unmarshal(raw, &loaded); err != nil {
				a.mu.Unlock()
				return err
			}
			if len(loaded) > 0 {
				normalized, upgraded := normalizeAccountHashes(loaded)
				a.Accounts = normalized
				if upgraded {
					a.persistUsersFileOnlyLocked()
				}
			}
		}
	}
	a.mu.Unlock()
	a.syncUsersStateFromLifecycle(true)
	return nil
}

func (a *authConfig) persistUsersFileOnlyLocked() {
	if strings.TrimSpace(a.UsersFile) == "" {
		return
	}
	if dir := filepath.Dir(a.UsersFile); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	a.Accounts, _ = normalizeAccountHashes(a.Accounts)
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

// isDeveloperAllowedAPIRequest implements a strict default-deny allowlist of /api/* routes
// accessible to standard non-admin developers (plus fine-grained auditor & template-admin
// group role scopes). Every unapproved route requires platform admin role.
func isDeveloperAllowedAPIRequest(method, path string, effectiveRole ...string) bool {
	effRole := ""
	if len(effectiveRole) > 0 {
		effRole = strings.ToLower(strings.TrimSpace(effectiveRole[0]))
	}
	if effRole == "auditor" && method == http.MethodGet {
		switch path {
		case "/api/lifecycle/v1/audit",
			"/api/lifecycle/v1/connections",
			"/api/lifecycle/v1/ssh-relay/stats":
			return true
		}
	}
	if effRole == "template-admin" {
		if method == http.MethodPost && path == "/api/lifecycle/v1/templates/publish" {
			return true
		}
		if method == http.MethodDelete && path == "/api/lifecycle/v1/templates" {
			return true
		}
	}

	switch method {
	case http.MethodGet:
		switch path {
		case "/api/lifecycle/v1/bootstrap",
			"/api/lifecycle/v1/events/stream",
			"/api/lifecycle/v1/workspaces",
			"/api/lifecycle/v1/templates",
			"/api/lifecycle/v1/appearance",
			"/api/lifecycle/v1/quotas/usage",
			"/api/lifecycle/v1/builds/logs",
			"/api/lifecycle/v1/builds/stream",
			"/api/lifecycle/v1/extauth/git-credential",
			"/api/lifecycle/v1/ws",
			"/api/lifecycle/v1/shares",
			"/api/lifecycle/v1/groups":
			return true
		}
		if strings.HasPrefix(path, "/api/lifecycle/v1/ws/") ||
			strings.HasPrefix(path, "/api/lifecycle/share/") ||
			strings.HasPrefix(path, "/api/lifecycle/v1/groups/") {
			return true
		}
	case http.MethodPost:
		switch path {
		case "/api/lifecycle/v1/ws",
			"/api/lifecycle/v1/ws/batch",
			"/api/lifecycle/v1/shares",
			"/api/lifecycle/v1/extauth/tokens",
			"/api/lifecycle/mcp":
			return true
		}
		if strings.HasPrefix(path, "/api/lifecycle/v1/ws/") ||
			strings.HasPrefix(path, "/api/lifecycle/share/") ||
			isGroupMemberMutationPath(path) {
			return true
		}
	case http.MethodPatch:
		if strings.HasPrefix(path, "/api/lifecycle/v1/ws/") || strings.HasPrefix(path, "/api/lifecycle/share/") {
			return true
		}
	case http.MethodPut:
		if strings.HasPrefix(path, "/api/lifecycle/v1/ws/") || strings.HasPrefix(path, "/api/lifecycle/share/") || isGroupMemberMutationPath(path) {
			return true
		}
	case http.MethodDelete:
		if path == "/api/lifecycle/v1/shares" ||
			strings.HasPrefix(path, "/api/lifecycle/v1/ws/") ||
			strings.HasPrefix(path, "/api/lifecycle/share/") ||
			isGroupMemberMutationPath(path) {
			return true
		}
	default:
		if strings.HasPrefix(path, "/api/lifecycle/share/") {
			return true
		}
	}
	return false
}

func isAdminAPIRequest(method, path string, effectiveRole ...string) bool {
	if strings.HasPrefix(path, "/admin/") {
		return true
	}
	if strings.HasPrefix(path, "/api/") {
		return !isDeveloperAllowedAPIRequest(method, path, effectiveRole...)
	}
	return false
}

func parseAccounts(spec string) map[string]localAccount {
	out := make(map[string]localAccount)
	// Format: email:password_or_bcrypt:grp1,grp2;email2:password2:grp3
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
		acc := localAccount{Email: email, Groups: groups, Active: true}
		if isBcryptHash(pass) {
			acc.PasswordHash = pass
		} else {
			acc.Password = pass
		}
		out[strings.ToLower(email)] = acc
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
	} else if strings.TrimSpace(a.SAMLFile) != "" {
		keyPath = filepath.Join(filepath.Dir(a.SAMLFile), ".signing.key")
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
		_ = os.MkdirAll(filepath.Dir(keyPath), 0o700)
		_ = os.WriteFile(keyPath, buf, 0o600)
	}
}

func (a *authConfig) signSession(u sessionUser) string {
	if u.JTI == "" {
		jtiBytes := make([]byte, 16)
		_, _ = rand.Read(jtiBytes)
		u.JTI = hex.EncodeToString(jtiBytes)
	}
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
	if u.JTI != "" && a.isJTIRevoked(u.JTI) {
		return sessionUser{}, false
	}
	return u, true
}

func (a *authConfig) resolveAccountLocked(key string) (localAccount, bool) {
	if acc, ok := a.Accounts[key]; ok {
		return acc, true
	}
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

func (a *authConfig) resolveAccount(input string) (localAccount, bool) {
	key := strings.ToLower(strings.TrimSpace(input))
	if key == "" {
		return localAccount{}, false
	}
	a.syncUsersStateFromLifecycle(false)
	a.mu.RLock()
	acc, ok := a.resolveAccountLocked(key)
	a.mu.RUnlock()
	if ok {
		return acc, true
	}
	// On cache miss, force a sync from che-lifecycle-controller so newly created
	// accounts on sibling che-console replicas resolve immediately without 400ms lag.
	a.syncUsersStateFromLifecycle(true)
	a.mu.RLock()
	acc, ok = a.resolveAccountLocked(key)
	a.mu.RUnlock()
	return acc, ok
}

func (a *authConfig) currentUser(r *http.Request) (sessionUser, bool) {
	// 1. Trust oauth2-proxy / Entra ID ingress headers ONLY when explicitly enabled AND remote IP is in TrustedProxyCIDRs!
	if a.TrustForwardedHeaders && a.isTrustedProxy(r) {
		if email := strings.TrimSpace(r.Header.Get("X-Forwarded-Email")); email != "" {
			if a.isUserRevoked(email) {
				return sessionUser{}, false
			}
			var groups []string
			for _, g := range strings.Split(r.Header.Get("X-Forwarded-Groups"), ",") {
				if t := strings.TrimSpace(g); t != "" {
					groups = append(groups, t)
				}
			}
			u := sessionUser{
				Email:  email,
				Groups: groups,
				Role:   a.roleForGroups(groups),
				Exp:    time.Now().Add(time.Hour).Unix(),
			}
			a.enrichSessionUser(&u)
			if u.Role == "" {
				u.Role = a.roleForGroups(u.Groups)
			}
			return u, true
		}
	}
	// 2. Signed HttpOnly session cookie only (no ?_cs= query token or X-Che-Session header).
	c, err := r.Cookie(sessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return sessionUser{}, false
	}
	u, ok := a.verifySession(c.Value)
	if !ok || a.isUserRevoked(u.Email) {
		return sessionUser{}, false
	}
	a.enrichSessionUser(&u)
	if u.Role == "" {
		u.Role = a.roleForGroups(u.Groups)
	}
	return u, true
}

func (a *authConfig) checkCSRFAndCSWSH(r *http.Request) error {
	// SAML 2.0 HTTP-POST ACS receives cross-origin POSTs from the corporate IdP and
	// enforces XMLDSig + InResponseTo + Recipient + Assertion ID replay protection.
	if r.Method == http.MethodPost && r.URL.Path == "/auth/saml/acs" {
		return nil
	}
	// Cookie-less Service Account Bearer requests (Authorization: Bearer che_sa_...) are
	// never sent ambiently by browsers, so Sec-Fetch-Site/Origin CSRF checks do not apply.
	if isServiceAccountPassthroughRequest(r) {
		return nil
	}
	// Cookie-less CLI SSH bootstrap exchange authenticates strictly via HMAC ticket in body.
	if r.Method == http.MethodPost && r.URL.Path == "/api/ssh/bootstrap-exchange" {
		return nil
	}
	isWS := strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
	isMutating := r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete
	if !isMutating && !isWS {
		return nil
	}

	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		if sfs != "same-origin" && sfs != "none" {
			return fmt.Errorf("CSRF check failed: Sec-Fetch-Site=%q denied", sfs)
		}
	}

	expectedHost := strings.ToLower(strings.TrimSpace(r.Host))
	expectedScheme := ""
	a.mu.RLock()
	pub := strings.TrimSpace(a.PublicBaseURL)
	a.mu.RUnlock()
	if pub != "" {
		if u, err := url.Parse(pub); err == nil && u.Host != "" {
			expectedHost = strings.ToLower(u.Host)
			expectedScheme = strings.ToLower(u.Scheme)
		}
	}

	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if strings.EqualFold(origin, "null") {
			return errors.New("CSRF check failed: null Origin denied")
		}
		ou, err := url.Parse(origin)
		if err != nil || ou.Host == "" {
			return errors.New("CSRF check failed: malformed Origin header")
		}
		if expectedHost == "" || !strings.EqualFold(ou.Host, expectedHost) {
			return fmt.Errorf("CSRF check failed: cross-origin %q denied", origin)
		}
		if expectedScheme != "" && !strings.EqualFold(ou.Scheme, expectedScheme) {
			return fmt.Errorf("CSRF check failed: Origin scheme mismatch %q", origin)
		}
		return nil
	}

	if referer := strings.TrimSpace(r.Header.Get("Referer")); referer != "" {
		ru, err := url.Parse(referer)
		if err != nil || ru.Host == "" || expectedHost == "" || !strings.EqualFold(ru.Host, expectedHost) {
			return errors.New("CSRF check failed: cross-origin Referer denied")
		}
	}
	return nil
}

func (a *authConfig) setSecurityHeaders(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	if a.isHTTPS(r) {
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
	}
	if !strings.HasPrefix(r.URL.Path, "/ide/") && !strings.HasPrefix(r.URL.Path, "/share/") && !isOpenVSCodeAssetOrUpgrade(r) {
		h.Set("Content-Security-Policy", consoleCSPHeader)
	}
}

func (a *authConfig) wrap(next http.Handler) http.Handler {
	a.ensureSecret()
	go a.seedLocalAccountsIntoLifecycleGroups()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/directory/users", a.handleDirectoryUsers)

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
			r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
			if err := r.ParseForm(); err != nil {
				http.Error(w, `{"error":"invalid login form payload"}`, http.StatusBadRequest)
				return
			}
			emailInput := r.FormValue("email")
			pass := r.FormValue("password")
			ipKey := ""
			if ip := remoteClientIP(r); ip != nil {
				ipKey = ip.String()
			} else {
				ipKey = r.RemoteAddr
			}
			acctKey := strings.ToLower(strings.TrimSpace(emailInput))
			now := time.Now()
			if !a.rateLimiter().allow(ipKey, acctKey, now) {
				a.emitAuditEvent(r, "auth.login.failed", acctKey, nil, "denied", "rate_limited")
				w.Header().Set("Retry-After", "60")
				if strings.Contains(r.Header.Get("Accept"), "application/json") {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusTooManyRequests)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": "Too many failed sign-in attempts. Please wait 60 seconds and try again."})
					return
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, a.renderLoginPage("Too many failed sign-in attempts. Please wait 60 seconds and try again."))
				return
			}

			acc, ok := a.resolveAccount(emailInput)
			if ok {
				acctKey = strings.ToLower(strings.TrimSpace(acc.Email))
				if !a.rateLimiter().allow("", acctKey, now) {
					a.emitAuditEvent(r, "auth.login.failed", acctKey, nil, "denied", "rate_limited")
					w.Header().Set("Retry-After", "60")
					http.Error(w, `{"error":"Too many failed sign-in attempts. Please wait 60 seconds."}`, http.StatusTooManyRequests)
					return
				}
			}
			passMatch := verifyAccountPassword(acc, ok, pass)
			if ok && !passMatch {
				// Force refresh once in case password was just rotated on a sibling che-console replica.
				a.syncUsersStateFromLifecycle(true)
				a.mu.RLock()
				refreshed, stillOK := a.resolveAccountLocked(acctKey)
				a.mu.RUnlock()
				if stillOK && refreshed.PasswordHash != acc.PasswordHash {
					acc = refreshed
					ok = true
					passMatch = verifyAccountPassword(acc, ok, pass)
				}
			}
			if !ok || !acc.Active || !passMatch || a.isUserRevoked(acc.Email) {
				a.rateLimiter().recordFailure(ipKey, acctKey, now)
				a.emitAuditEvent(r, "auth.login.failed", strings.TrimSpace(emailInput), nil, "denied", "invalid_credentials")
				log.Printf("che-console: login denied input=%q resolved_ok=%v remote=%s", strings.TrimSpace(emailInput), ok, r.RemoteAddr)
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
			a.rateLimiter().resetAccount(acctKey)
			role := a.roleForGroups(acc.Groups)
			a.emitAuditEvent(r, "auth.login.success", acc.Email, acc.Groups, "allowed", "local_bcrypt")
			log.Printf("che-console: login ok email=%q role=%s remote=%s", acc.Email, role, r.RemoteAddr)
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
				Secure:   a.isHTTPS(r),
				SameSite: http.SameSiteLaxMode,
				MaxAge:   8 * 3600,
			})
			if strings.Contains(r.Header.Get("Accept"), "application/json") {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"status": "ok",
					"email":  acc.Email,
					"role":   role,
				})
				return
			}
			http.Redirect(w, r, "/", http.StatusSeeOther)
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

	mux.HandleFunc("/api/ssh/powershell-fix", a.handleSSHPowerShellFix)
	mux.HandleFunc("/api/ssh/bootstrap-exchange", a.handleSSHBootstrapExchange)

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
		r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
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
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "POST required for /logout", http.StatusMethodNotAllowed)
			return
		}
		var logoutEmail string
		var logoutGroups []string
		if c, err := r.Cookie(sessionCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
			if u, ok := a.verifySession(c.Value); ok {
				logoutEmail = u.Email
				logoutGroups = u.Groups
				if u.JTI != "" {
					a.revokeJTI(u.JTI, u.Exp)
				}
			}
		}
		a.emitAuditEvent(r, "auth.logout", logoutEmail, logoutGroups, "recorded", "session_logout")
		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookieName,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			Secure:   a.isHTTPS(r),
			SameSite: http.SameSiteLaxMode,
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
			a.syncUsersStateFromLifecycle(true)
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
			r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
			var req struct {
				Email       string                `json:"email"`
				Password    string                `json:"password"`
				Groups      []string              `json:"groups"`
				Memberships []userMembershipInput `json:"memberships"`
				Active      *bool                 `json:"active"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Email) == "" {
				http.Error(w, "valid email required", http.StatusBadRequest)
				return
			}
			if len(req.Groups) == 0 && len(req.Memberships) > 0 {
				for _, m := range req.Memberships {
					if g := strings.TrimSpace(m.GroupID); g != "" {
						req.Groups = append(req.Groups, g)
					}
				}
			}
			var passwordHash string
			if req.Password != "" {
				var err error
				passwordHash, err = hashAccountPassword(req.Password)
				if err != nil {
					http.Error(w, "failed to hash password", http.StatusInternalServerError)
					return
				}
			}
			a.syncUsersStateFromLifecycle(true)
			key := strings.ToLower(strings.TrimSpace(req.Email))
			a.mu.Lock()
			existing, exists := a.Accounts[key]
			if passwordHash == "" && exists {
				passwordHash = existing.PasswordHash
				if passwordHash == "" && existing.Password != "" {
					passwordHash, _ = hashAccountPassword(existing.Password)
				}
			}
			if passwordHash == "" {
				a.mu.Unlock()
				http.Error(w, "password required for new user", http.StatusBadRequest)
				return
			}
			active := true
			if req.Active != nil {
				active = *req.Active
			}
			if a.Accounts == nil {
				a.Accounts = make(map[string]localAccount)
			}
			a.Accounts[key] = localAccount{
				Email:        strings.TrimSpace(req.Email),
				PasswordHash: passwordHash,
				Groups:       req.Groups,
				Active:       active,
			}
			a.persistUsersFileOnlyLocked()
			a.mu.Unlock()
			a.pushUsersStateToLifecycle()
			a.pushUserMembershipsToLifecycle(strings.TrimSpace(req.Email), req.Groups, req.Memberships)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"email": strings.TrimSpace(req.Email), "groups": req.Groups, "role": a.roleForGroups(req.Groups), "active": active})
		case http.MethodDelete:
			email := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("email")))
			if email == "" || email == strings.ToLower(u.Email) {
				http.Error(w, "cannot delete empty or currently signed-in admin", http.StatusBadRequest)
				return
			}
			a.syncUsersStateFromLifecycle(true)
			a.mu.Lock()
			delete(a.Accounts, email)
			a.persistUsersFileOnlyLocked()
			a.mu.Unlock()
			a.pushUsersStateToLifecycle()
			a.pushUserMembershipsToLifecycle(email, nil, nil)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "deleted", "email": email})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/auth/me", func(w http.ResponseWriter, r *http.Request) {
		a.syncRevocationsFromLifecycle(true)
		u, ok := a.currentUser(r)
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		rep := consoleReplicaID()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Che-Console-Replica", rep)
		_ = json.NewEncoder(w).Encode(struct {
			sessionUser
			Version        string `json:"version"`
			ConsoleReplica string `json:"console_replica"`
		}{u, consoleVersion, rep})
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !a.Enabled {
			r2 := r.Clone(r.Context())
			r2.Header.Del("X-Che-Internal-Token")
			r2.Header.Del("X-Che-Role")
			if tok := a.internalToken(); tok != "" && extractServiceAccountBearer(r2) == "" {
				r2.Header.Set("X-Che-Internal-Token", tok)
			}
			next.ServeHTTP(w, r2)
			return
		}

		// Public self-service CLI installer & allowlisted che-ssh-auth binary downloads (/cli/*):
		// read-only GET/HEAD only, zero embedded secrets, strict filename allowlist in cli_install.go.
		if strings.HasPrefix(r.URL.Path, "/cli/") && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			next.ServeHTTP(w, r)
			return
		}

		// Public / ACL-enforced Port Share proxy (/share/<id>/...):
		// If the caller holds a valid session cookie, inject verified caller headers;
		// if unauthenticated, still proxy with X-Che-Internal-Token and empty caller headers
		// so public shares succeed while authenticated/group/owner shares enforce ACLs in portshare.
		if strings.HasPrefix(r.URL.Path, "/share/") {
			u, ok := a.currentUser(r)
			r2 := r.Clone(r.Context())
			stripAllClientIdentityHeaders(r2.Header)
			r2.Header.Del("Authorization")
			if ok {
				r2.Header.Set("X-Forwarded-Email", u.Email)
				r2.Header.Set("X-Forwarded-Groups", strings.Join(u.Groups, ","))
				r2.Header.Set("X-Che-Role", u.Role)
			}
			if tok := a.internalToken(); tok != "" {
				r2.Header.Set("X-Che-Internal-Token", tok)
			}
			next.ServeHTTP(w, r2)
			return
		}

		// External Service Account Bearer Auth (Authorization: Bearer che_sa_<token>) without session cookie:
		// strip all client-supplied identity/internal headers, do NOT inject X-Che-Internal-Token,
		// and pass Authorization straight through to che-lifecycle-controller.
		if isServiceAccountPassthroughRequest(r) {
			r2 := r.Clone(r.Context())
			stripAllClientIdentityHeaders(r2.Header)
			r2.Header.Del("Cookie")
			next.ServeHTTP(w, r2)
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
		if u.Role != "admin" && isAdminAPIRequest(r.Method, r.URL.Path, u.EffectiveRole) {
			http.Error(w, `{"error":"forbidden: platform admin role (che-admins) required"}`, http.StatusForbidden)
			return
		}
		// Propagate verified user identity, Entra groups & internal API token downstream (stripping client spoofing headers).
		r2 := r.Clone(r.Context())
		r2.Header.Del("X-Forwarded-User")
		r2.Header.Set("X-Forwarded-Email", u.Email)
		r2.Header.Set("X-Forwarded-Groups", strings.Join(u.Groups, ","))
		r2.Header.Set("X-Che-Role", u.Role)
		if tok := a.internalToken(); tok != "" && extractServiceAccountBearer(r2) == "" {
			r2.Header.Set("X-Che-Internal-Token", tok)
		} else {
			r2.Header.Del("X-Che-Internal-Token")
		}
		next.ServeHTTP(w, r2)
		if strings.HasPrefix(r.URL.Path, "/api/lifecycle/v1/groups") && r.Method != http.MethodGet {
			a.pullGroupSnapshotToLocalAccounts()
		}
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.setSecurityHeaders(w, r)
		if err := a.checkCSRFAndCSWSH(r); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		// Never allow untrusted callers to smuggle internal control-plane headers into console routes.
		if isServiceAccountPassthroughRequest(r) {
			r = r.Clone(r.Context())
			stripAllClientIdentityHeaders(r.Header)
		} else if !(a.TrustForwardedHeaders && a.isTrustedProxy(r)) {
			r = r.Clone(r.Context())
			r.Header.Del("X-Forwarded-Email")
			r.Header.Del("X-Forwarded-User")
			r.Header.Del("X-Forwarded-Groups")
			r.Header.Del("X-Che-Role")
			r.Header.Del("X-Che-Internal-Token")
		} else {
			r = r.Clone(r.Context())
			r.Header.Del("X-Che-Role")
			r.Header.Del("X-Che-Internal-Token")
		}
		mux.ServeHTTP(w, r)
	})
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
        credentials: 'same-origin'
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || data.status !== 'ok') {
        errEl.textContent = data.error || 'Invalid or disabled corporate credentials. Please try again.';
        errEl.style.display = 'block';
        btn.disabled = false; btn.textContent = 'Sign in';
        return;
      }
      const target = '/#/workspaces';
      try { window.location.assign(target); } catch {}
      setTimeout(async function() {
        if (window.location.pathname.indexOf('/login') === 0) {
          try {
            const htmlRes = await fetch('/', { credentials: 'same-origin' });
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
