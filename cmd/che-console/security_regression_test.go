// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestConsole_C02_ForwardedHeaderSpoofingBlockedAndTrustedProxyEnforcesRevocation(t *testing.T) {
	lcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/scim/revoked" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"revoked":["revoked-admin@corp.internal"]}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"secret":"admin-audit-data"}`)
	}))
	defer lcSrv.Close()

	base := newConsoleHandler(lcSrv.URL, "", "/ide/", "vscode://test")
	auth := &authConfig{
		Enabled:       true,
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Accounts:      parseAccounts("admin@corp.internal:Admin!2026:che-admins"),
		AdminGroups:   []string{"che-admins"},
		LifecycleURL:  lcSrv.URL,
	}
	srv := httptest.NewServer(auth.wrap(base))
	defer srv.Close()

	// 1. Default (--trust-forwarded-headers=false): spoofed X-Forwarded-Email & X-Forwarded-Groups MUST fail!
	spoofReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/auth/me", nil)
	spoofReq.Header.Set("X-Forwarded-Email", "admin@corp.internal")
	spoofReq.Header.Set("X-Forwarded-Groups", "che-admins")
	spoofReq.Header.Set("X-Che-Role", "admin")
	spoofResp, err := http.DefaultClient.Do(spoofReq)
	if err != nil || spoofResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("CRITICAL C-02: spoofed X-Forwarded-Email should return 401 when TrustForwardedHeaders=false, got %v", spoofResp)
	}
	spoofResp.Body.Close()

	spoofAPI, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/lifecycle/v1/audit", nil)
	spoofAPI.Header.Set("X-Forwarded-Email", "admin@corp.internal")
	spoofAPI.Header.Set("X-Forwarded-Groups", "che-admins")
	spoofAPIResp, _ := http.DefaultClient.Do(spoofAPI)
	spoofAPIResp.Body.Close()
	if spoofAPIResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed /api/lifecycle/v1/audit, got %d", spoofAPIResp.StatusCode)
	}

	// 2. When TrustForwardedHeaders=true, untrusted RemoteAddr outside TrustedProxyCIDRs is STILL rejected!
	trustedAuth := &authConfig{
		Enabled:               true,
		SigningSecret:         []byte("0123456789abcdef0123456789abcdef"),
		TrustForwardedHeaders: true,
		TrustedProxyCIDRs:     parseTrustedCIDRs("10.10.0.0/16"), // does NOT include 127.0.0.1!
		AdminGroups:           []string{"che-admins"},
		LifecycleURL:          lcSrv.URL,
	}
	untrustedProxySrv := httptest.NewServer(trustedAuth.wrap(base))
	defer untrustedProxySrv.Close()

	reqOutsideCIDR, _ := http.NewRequest(http.MethodGet, untrustedProxySrv.URL+"/auth/me", nil)
	reqOutsideCIDR.Header.Set("X-Forwarded-Email", "admin@corp.internal")
	reqOutsideCIDR.Header.Set("X-Forwarded-Groups", "che-admins")
	respOutside, _ := http.DefaultClient.Do(reqOutsideCIDR)
	respOutside.Body.Close()
	if respOutside.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when proxy IP 127.0.0.1 is outside TrustedProxyCIDRs 10.10.0.0/16, got %d", respOutside.StatusCode)
	}

	// 3. When TrustForwardedHeaders=true AND IP is in TrustedProxyCIDRs (127.0.0.1/32),
	//    SCIM-revoked user is STILL denied!
	loopbackProxyAuth := &authConfig{
		Enabled:               true,
		SigningSecret:         []byte("0123456789abcdef0123456789abcdef"),
		TrustForwardedHeaders: true,
		TrustedProxyCIDRs:     parseTrustedCIDRs("127.0.0.1/32,::1/128"),
		AdminGroups:           []string{"che-admins"},
		LifecycleURL:          lcSrv.URL,
	}
	loopProxySrv := httptest.NewServer(loopbackProxyAuth.wrap(base))
	defer loopProxySrv.Close()

	revokedProxyReq, _ := http.NewRequest(http.MethodGet, loopProxySrv.URL+"/auth/me", nil)
	revokedProxyReq.Header.Set("X-Forwarded-Email", "revoked-admin@corp.internal")
	revokedProxyReq.Header.Set("X-Forwarded-Groups", "che-admins")
	revokedProxyResp, _ := http.DefaultClient.Do(revokedProxyReq)
	revokedProxyResp.Body.Close()
	if revokedProxyResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected SCIM-revoked user rejected (401) even via trusted proxy headers, got %d", revokedProxyResp.StatusCode)
	}
}

func TestConsole_C05_IDEProxyBlocksHTTPBypassMissingCookieAndDeveloperAdminRoutes(t *testing.T) {
	var ideHits atomic.Int32
	var leakedInternalTok atomic.Bool
	ideUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ideHits.Add(1)
		if r.Header.Get("X-Che-Internal-Token") != "" {
			leakedInternalTok.Store(true)
		}
		_, _ = io.WriteString(w, "IDE_SECRET_FILE:"+r.URL.Path)
	}))
	defer ideUpstream.Close()

	var gotInternalTokenOnLC atomic.Bool
	lcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Che-Internal-Token") == "internal-console-secret" {
			gotInternalTokenOnLC.Store(true)
		}
		if r.URL.Path == "/v1/ws/ws-alice" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"name":"ws-alice","owner_upn":"alice@corp.internal"}`)
			return
		}
		if r.URL.Path == "/v1/ws" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{"name":"ws-alice","owner_upn":"alice@corp.internal"}]`)
			return
		}
		http.NotFound(w, r)
	}))
	defer lcSrv.Close()

	agentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"agent":"ok"}`)
	}))
	defer agentSrv.Close()

	base := newConsoleHandler(lcSrv.URL, agentSrv.URL, "/ide/", "vscode://test", ideUpstream.URL)
	authCfg := &authConfig{
		Enabled:          true,
		SigningSecret:    []byte("0123456789abcdef0123456789abcdef"),
		InternalAPIToken: "internal-console-secret",
		Accounts: parseAccounts(
			"alice@corp.internal:Alice!2026:local-devs;" +
				"bob@corp.internal:Bob!2026:local-devs",
		),
		AdminGroups:  []string{"che-admins"},
		LifecycleURL: lcSrv.URL,
	}
	consoleSrv := httptest.NewServer(authCfg.wrap(base))
	defer consoleSrv.Close()

	bobJar, _ := cookiejar.New(nil)
	bob := &http.Client{
		Jar:           bobJar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	rLogin, err := bob.PostForm(consoleSrv.URL+"/login", url.Values{"email": {"bob@corp.internal"}, "password": {"Bob!2026"}})
	if err != nil || rLogin.StatusCode != http.StatusSeeOther {
		t.Fatalf("bob login failed: %v", err)
	}
	rLogin.Body.Close()

	// 1. Plain HTTP root-relative OpenVSCode asset/resource requests with forged Cookie: che_ide_ws=ws-alice
	//    MUST be blocked with 403 Forbidden (previously only WebSocket upgrades checked route.ownerUPN!).
	for _, bypassPath := range []string{
		"/vscode-remote-resource?path=/projects/.env",
		"/stable-abc123def/out/vs/workbench/workbench.web.main.js",
		"/webview/index.html",
	} {
		req, _ := http.NewRequest(http.MethodGet, consoleSrv.URL+bypassPath, nil)
		req.AddCookie(&http.Cookie{Name: ideWorkspaceCookieName, Value: "ws-alice"})
		resp, err := bob.Do(req)
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("CRITICAL C-05: expected Bob blocked (403) on HTTP %s with che_ide_ws=ws-alice, got %v", bypassPath, resp)
		}
		resp.Body.Close()
	}

	// 2. Missing che_ide_ws cookie on /vscode-remote-resource -> 403 (no fallback to 127.0.0.1:13100!)
	noCookieResp, _ := bob.Get(consoleSrv.URL + "/vscode-remote-resource?path=/etc/passwd")
	noCookieResp.Body.Close()
	if noCookieResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when che_ide_ws cookie is missing, got %d", noCookieResp.StatusCode)
	}

	// 3. Unknown workspace -> 404 Not Found (no fallback to 127.0.0.1:13100!)
	missingWSResp, _ := bob.Get(consoleSrv.URL + "/ide/ws-does-not-exist/index.html")
	missingWSResp.Body.Close()
	if missingWSResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown workspace /ide/ws-does-not-exist/, got %d", missingWSResp.StatusCode)
	}

	if ideHits.Load() != 0 {
		t.Fatalf("expected 0 hits on OpenVSCode upstream for unauthorized/missing workspace requests, got %d", ideHits.Load())
	}
	if !gotInternalTokenOnLC.Load() {
		t.Fatal("expected ide_proxy internal workspace lookup to send X-Che-Internal-Token")
	}

	// 4. Developer route allowlist blocks non-admin access to ssh-endpoints, schedules, activity, agent, build-log POST!
	for _, blocked := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/lifecycle/v1/ssh-endpoints"},
		{http.MethodPost, "/api/lifecycle/v1/ssh-endpoints"},
		{http.MethodGet, "/api/lifecycle/v1/ssh-relay/stats"},
		{http.MethodGet, "/api/lifecycle/v1/schedules"},
		{http.MethodPost, "/api/lifecycle/v1/schedules"},
		{http.MethodPost, "/api/lifecycle/v1/activity"},
		{http.MethodPost, "/api/lifecycle/v1/builds/log"},
		{http.MethodGet, "/api/agent/telemetry"},
	} {
		req, _ := http.NewRequest(blocked.method, consoleSrv.URL+blocked.path, nil)
		resp, err := bob.Do(req)
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected non-admin blocked (403) on %s %s, got %v", blocked.method, blocked.path, resp)
		}
		resp.Body.Close()
	}

	// 5. Legitimate owner Alice accesses /ide/ws-alice/ and /vscode-remote-resource cleanly, without leaking X-Che-Internal-Token.
	aliceJar, _ := cookiejar.New(nil)
	alice := &http.Client{
		Jar:           aliceJar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ra, _ := alice.PostForm(consoleSrv.URL+"/login", url.Values{"email": {"alice@corp.internal"}, "password": {"Alice!2026"}})
	ra.Body.Close()

	a1, _ := alice.Get(consoleSrv.URL + "/ide/ws-alice/index.html")
	a1.Body.Close()
	a2, _ := alice.Get(consoleSrv.URL + "/vscode-remote-resource?path=/projects/main.go")
	a2.Body.Close()
	if a1.StatusCode != http.StatusOK || a2.StatusCode != http.StatusOK {
		t.Fatalf("expected Alice allowed (200) on /ide/ws-alice/ and /vscode-remote-resource, got %d / %d", a1.StatusCode, a2.StatusCode)
	}
	if leakedInternalTok.Load() {
		t.Fatal("X-Che-Internal-Token must never be forwarded to OpenVSCode upstream")
	}
}

func TestConsole_H01_H02_H03_H04_M02_CSRFHeadersRateLimitBcryptLogoutJTIAndXSSHardening(t *testing.T) {
	usersFile := filepath.Join(t.TempDir(), "users.json")
	base := newConsoleHandler("http://127.0.0.1:18090", "", "javascript:alert(1)", `vscode://test";</script><script>alert(1)</script>`)
	authCfg := &authConfig{
		Enabled:       true,
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		UsersFile:     usersFile,
		Accounts:      parseAccounts("admin@corp.internal:Admin!2026:che-admins"),
		AdminGroups:   []string{"che-admins"},
	}
	srv := httptest.NewServer(authCfg.wrap(base))
	defer srv.Close()

	// 1. M-02 Security headers on /login (including HSTS when X-Forwarded-Proto: https from loopback)
	secReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/login", nil)
	secReq.Header.Set("X-Forwarded-Proto", "https")
	secResp, err := http.DefaultClient.Do(secReq)
	if err != nil {
		t.Fatalf("GET /login: %v", err)
	}
	secResp.Body.Close()
	if secResp.Header.Get("X-Content-Type-Options") != "nosniff" ||
		secResp.Header.Get("Referrer-Policy") != "no-referrer" ||
		secResp.Header.Get("X-Frame-Options") != "SAMEORIGIN" ||
		!strings.Contains(secResp.Header.Get("Strict-Transport-Security"), "max-age=63072000") ||
		!strings.Contains(secResp.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("missing required browser security headers: %+v", secResp.Header)
	}

	// 2. H-02 CSRF & CSWSH guard rejects cross-site Sec-Fetch-Site, cross-origin Origin, and Origin: null!
	for _, tc := range []struct {
		name   string
		method string
		path   string
		hdrs   map[string]string
	}{
		{"cross-site login CSRF", http.MethodPost, "/login", map[string]string{"Sec-Fetch-Site": "cross-site"}},
		{"cross-origin admin mutation", http.MethodPost, "/admin/users", map[string]string{"Origin": "https://evil.example"}},
		{"null-origin API mutation", http.MethodDelete, "/api/lifecycle/v1/ws/ws-1", map[string]string{"Origin": "null"}},
		{"cross-site WebSocket CSWSH", http.MethodGet, "/ide/ws-1/", map[string]string{"Upgrade": "websocket", "Origin": "https://evil.example"}},
	} {
		req, _ := http.NewRequest(tc.method, srv.URL+tc.path, nil)
		for k, v := range tc.hdrs {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected CSRF/CSWSH block (403) for %s, got %v", tc.name, resp)
		}
		resp.Body.Close()
	}

	// Cross-site IdP POST /auth/saml/acs must NOT be blocked by CSRF middleware (returns 403 "SAML 2.0 SSO is not enabled", not CSRF JSON).
	samlCrossReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/auth/saml/acs", strings.NewReader("SAMLResponse=abc"))
	samlCrossReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	samlCrossReq.Header.Set("Origin", "https://login.microsoftonline.com")
	samlCrossReq.Header.Set("Sec-Fetch-Site", "cross-site")
	samlCrossResp, _ := http.DefaultClient.Do(samlCrossReq)
	samlBody := readBody(t, samlCrossResp)
	if strings.Contains(samlBody, "CSRF check failed") {
		t.Fatalf("POST /auth/saml/acs must be exempted from Origin/Sec-Fetch-Site CSRF guard, got: %s", samlBody)
	}

	// 3. H-03 JSON login must NOT return session_token, and ?_cs= / X-Che-Session must be rejected!
	jar, _ := cookiejar.New(nil)
	adminClient := &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	jsonLoginReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/login", strings.NewReader(url.Values{
		"email":    {"admin@corp.internal"},
		"password": {"Admin!2026"},
	}.Encode()))
	jsonLoginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	jsonLoginReq.Header.Set("Accept", "application/json")
	jsonLoginReq.Header.Set("Origin", srv.URL)
	jsonLoginReq.Header.Set("Sec-Fetch-Site", "same-origin")
	jsonLoginResp, err := adminClient.Do(jsonLoginReq)
	if err != nil || jsonLoginResp.StatusCode != http.StatusOK {
		t.Fatalf("same-origin JSON login failed: %v %v", err, jsonLoginResp)
	}
	var loginDoc map[string]any
	_ = json.NewDecoder(jsonLoginResp.Body).Decode(&loginDoc)
	var capturedCookie *http.Cookie
	for _, ck := range jsonLoginResp.Cookies() {
		if ck.Name == sessionCookieName {
			capturedCookie = ck
		}
	}
	jsonLoginResp.Body.Close()
	if _, leaked := loginDoc["session_token"]; leaked {
		t.Fatalf("CRITICAL H-03: /login JSON must not expose session_token: %+v", loginDoc)
	}
	if capturedCookie == nil || !capturedCookie.HttpOnly {
		t.Fatal("expected HttpOnly session cookie from /login")
	}

	// Attempt to authenticate using ?_cs= query token or X-Che-Session header without cookie -> must fail (401)!
	csResp, _ := http.Get(srv.URL + "/auth/me?_cs=" + url.QueryEscape(capturedCookie.Value))
	csResp.Body.Close()
	if csResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected ?_cs= query token rejected (401), got %d", csResp.StatusCode)
	}
	xHdrReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/auth/me", nil)
	xHdrReq.Header.Set("X-Che-Session", capturedCookie.Value)
	xHdrResp, _ := http.DefaultClient.Do(xHdrReq)
	xHdrResp.Body.Close()
	if xHdrResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected X-Che-Session header rejected (401), got %d", xHdrResp.StatusCode)
	}

	// Verify UI HTML has jsArg() on group handlers, sanitized VSCODE_WEB, and escaped </script> in VSCODE_SSH!
	uiResp, _ := adminClient.Get(srv.URL + "/")
	uiHTML := readBody(t, uiResp)
	if strings.Contains(uiHTML, "javascript:alert(1)") || strings.Contains(uiHTML, "</script><script>alert(1)") {
		t.Fatal("CRITICAL H-03: unescaped script template injection or javascript: URL in rendered SPA HTML")
	}
	if strings.Contains(uiHTML, "removeGroupMember('${esc") || strings.Contains(uiHTML, "deleteGroup('${esc") || strings.Contains(uiHTML, "sessionStorage") {
		t.Fatal("CRITICAL H-03: DOM XSS pattern or sessionStorage token still present in ui/index.html")
	}

	// 4. H-04 Create user via POST /admin/users -> verify bcrypt hash persisted in 0600 users.json (no cleartext!)
	createBody, _ := json.Marshal(map[string]any{
		"email":    "newdev@corp.internal",
		"password": "SuperSecretUserPass!99",
		"groups":   []string{"local-devs"},
	})
	createReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/admin/users", bytes.NewReader(createBody))
	createReq.Header.Set("Content-Type", "application/json")
	createResp, err := adminClient.Do(createReq)
	if err != nil || createResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /admin/users failed: %v %v", err, createResp)
	}
	createResp.Body.Close()

	rawUsersBytes, err := os.ReadFile(usersFile)
	if err != nil {
		t.Fatalf("read users.json: %v", err)
	}
	uInfo, _ := os.Stat(usersFile)
	if uInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on users.json, got %o", uInfo.Mode().Perm())
	}
	if bytes.Contains(rawUsersBytes, []byte("SuperSecretUserPass!99")) || !bytes.Contains(rawUsersBytes, []byte(`"$2a$10$`)) {
		t.Fatalf("expected bcrypt hash (and zero cleartext password) in users.json, got:\n%s", string(rawUsersBytes))
	}

	// 5. L-01 / H-02 GET /logout rejected (405); POST /logout revokes JTI so replaying old cookie fails (401)!
	getLogout, _ := adminClient.Get(srv.URL + "/logout")
	getLogout.Body.Close()
	if getLogout.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected GET /logout -> 405 Method Not Allowed, got %d", getLogout.StatusCode)
	}

	postLogout, _ := adminClient.PostForm(srv.URL+"/logout", nil)
	postLogout.Body.Close()
	if postLogout.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected POST /logout -> 303, got %d", postLogout.StatusCode)
	}

	replayReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/auth/me", nil)
	replayReq.AddCookie(capturedCookie)
	replayResp, _ := http.DefaultClient.Do(replayReq)
	replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected replayed pre-logout session cookie rejected (401) via JTI revocation, got %d", replayResp.StatusCode)
	}

	// 6. H-01 Production OIDC test blocks SSRF to Cloud IMDS (169.254.169.254) and non-HTTPS URLs!
	reLogin, _ := adminClient.PostForm(srv.URL+"/login", url.Values{"email": {"admin@corp.internal"}, "password": {"Admin!2026"}})
	reLogin.Body.Close()
	ssrfTestResp, _ := adminClient.Post(srv.URL+"/admin/oidc/test", "application/json", bytes.NewBufferString(`{"issuer_url":"https://169.254.169.254/latest/meta-data"}`))
	ssrfTestResp.Body.Close()
	if ssrfTestResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected OIDC SSRF test to 169.254.169.254 blocked (502), got %d", ssrfTestResp.StatusCode)
	}

	// 7. H-04 /login rate limiter returns 429 after 10 failed login attempts/min!
	for i := 0; i < 10; i++ {
		bad, _ := http.PostForm(srv.URL+"/login", url.Values{"email": {"newdev@corp.internal"}, "password": {"wrong-pass"}})
		bad.Body.Close()
		if bad.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, bad.StatusCode)
		}
	}
	throttled, _ := http.PostForm(srv.URL+"/login", url.Values{"email": {"newdev@corp.internal"}, "password": {"SuperSecretUserPass!99"}})
	throttled.Body.Close()
	if throttled.StatusCode != http.StatusTooManyRequests || throttled.Header.Get("Retry-After") != "60" {
		t.Fatalf("expected 11th login attempt throttled with 429 + Retry-After: 60, got status=%d hdr=%q", throttled.StatusCode, throttled.Header.Get("Retry-After"))
	}
}

func TestConsole_H01_OIDCNonceAndDiscoveryIssuerMismatchRejected(t *testing.T) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	const kid = "k-nonce"
	var idpURL string
	var emitWrongNonce bool

	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/bad-issuer/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 "https://spoofed-issuer.example/v2.0",
				"authorization_endpoint": idpURL + "/authorize",
				"token_endpoint":         idpURL + "/token",
				"jwks_uri":               idpURL + "/keys",
			})
		case "/v2.0/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 idpURL + "/v2.0",
				"authorization_endpoint": idpURL + "/authorize",
				"token_endpoint":         idpURL + "/token",
				"jwks_uri":               idpURL + "/keys",
			})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]string{{
					"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
					"n": base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
				}},
			})
		case "/authorize":
			http.Redirect(w, r, r.URL.Query().Get("redirect_uri")+"?code=c1&state="+url.QueryEscape(r.URL.Query().Get("state")), http.StatusFound)
		case "/token":
			now := time.Now().Unix()
			nonce := "forged-wrong-nonce"
			if !emitWrongNonce {
				nonce = ""
			}
			jwt := signRS256JWT(t, priv, kid, map[string]any{
				"iss":                idpURL + "/v2.0",
				"aud":                "cid",
				"sub":                "u1",
				"preferred_username": "alice@corp.internal",
				"nonce":              nonce,
				"exp":                now + 300,
			})
			_ = json.NewEncoder(w).Encode(map[string]string{"id_token": jwt})
		}
	}))
	defer idp.Close()
	idpURL = idp.URL

	// 1. Mismatched discovery doc.Issuer must be rejected.
	if _, err := fetchOIDCDiscovery(idp.Client(), idpURL+"/bad-issuer", true); err == nil {
		t.Fatal("expected OIDC discovery doc.Issuer mismatch to be rejected")
	}

	// 2. Callback with wrong/missing id_token nonce must be rejected with 401!
	emitWrongNonce = true
	auth := &authConfig{
		Enabled:       true,
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		HTTPClient:    idp.Client(),
		OIDC: OIDCConfig{
			Enabled:   true,
			IssuerURL: idpURL + "/v2.0",
			ClientID:  "cid",
		},
	}
	srv := httptest.NewServer(auth.wrap(http.NotFoundHandler()))
	defer srv.Close()

	jar, _ := cookiejar.New(nil)
	cl := &http.Client{Jar: jar}
	resp, err := cl.Get(srv.URL + "/auth/oidc/login")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when id_token nonce mismatches state cookie nonce, got %v %v", err, resp)
	}
	resp.Body.Close()
}

func TestConsole_H04_BootstrapAdminGenerates0600SecretAndAuthenticates(t *testing.T) {
	secretFile := filepath.Join(t.TempDir(), "bootstrap-admin.secret")
	auth := &authConfig{
		Enabled:       true,
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Accounts:      map[string]localAccount{},
		AdminGroups:   []string{"che-admins"},
	}
	path, err := auth.ensureBootstrapAdmin(secretFile)
	if err != nil || path != secretFile {
		t.Fatalf("ensureBootstrapAdmin: path=%q err=%v", path, err)
	}
	info, err := os.Stat(secretFile)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 bootstrap secret file, got err=%v mode=%v", err, info)
	}
	raw, _ := os.ReadFile(secretFile)
	var genPass string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "password=") {
			genPass = strings.TrimPrefix(line, "password=")
		}
	}
	if len(genPass) < 24 {
		t.Fatalf("expected strong random bootstrap password, got len=%d", len(genPass))
	}
	acc, ok := auth.resolveAccount("admin@corp.internal")
	if !ok || !verifyAccountPassword(acc, ok, genPass) {
		t.Fatal("expected generated bootstrap admin password to verify against bcrypt hash")
	}
}
