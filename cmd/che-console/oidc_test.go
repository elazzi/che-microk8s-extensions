// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func signRS256JWT(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	pay, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("sign RS256: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestConsole_FullEntraOIDCDiscoveryLoginCallbackAndJWKS(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen rsa: %v", err)
	}
	const kid = "entra-key-1"

	// Real RS256 Mock Entra ID Provider
	var idpURL string
	var lastNonce string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/tenant/v2.0/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 idpURL + "/tenant/v2.0",
				"authorization_endpoint": idpURL + "/oauth2/v2.0/authorize",
				"token_endpoint":         idpURL + "/oauth2/v2.0/token",
				"jwks_uri":               idpURL + "/discovery/v2.0/keys",
			})
		case "/discovery/v2.0/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]string{{
					"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
					"n": base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
				}},
			})
		case "/oauth2/v2.0/authorize":
			redir := r.URL.Query().Get("redirect_uri")
			state := r.URL.Query().Get("state")
			lastNonce = r.URL.Query().Get("nonce")
			http.Redirect(w, r, redir+"?code=entra-auth-code-123&state="+url.QueryEscape(state), http.StatusFound)
		case "/oauth2/v2.0/token":
			_ = r.ParseForm()
			if r.FormValue("code") != "entra-auth-code-123" || r.FormValue("client_secret") != "entra-secret-xyz" {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			now := time.Now().Unix()
			jwt := signRS256JWT(t, priv, kid, map[string]any{
				"iss":                idpURL + "/tenant/v2.0",
				"aud":                "che-entra-app",
				"sub":                "oid-alice",
				"preferred_username": "alice@corp.internal",
				"nonce":              lastNonce,
				"groups":             []string{"che-admins", "local-devs"},
				"nbf":                now - 10,
				"exp":                now + 3600,
			})
			_ = json.NewEncoder(w).Encode(map[string]string{"id_token": jwt})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	idpURL = idp.URL

	auth := &authConfig{
		Enabled:       true,
		SigningSecret: []byte("test-hmac-secret-32-bytes-long!!"),
		OIDCFile:      filepath.Join(t.TempDir(), "oidc.enc"),
		Accounts:      parseAccounts("admin@corp.internal:Admin123!:che-admins"),
		AdminGroups:   []string{"che-admins"},
		HTTPClient:    idp.Client(),
	}
	base := newConsoleHandler(idp.URL, idp.URL, "http://127.0.0.1:13100", "vscode://test")
	consoleSrv := httptest.NewServer(auth.wrap(base))
	defer consoleSrv.Close()

	// 1. Admin logs in and configures Entra ID OIDC live via PUT /admin/oidc
	adminJar, _ := cookiejar.New(nil)
	adminClient := &http.Client{Jar: adminJar}
	_, _ = adminClient.PostForm(consoleSrv.URL+"/login", url.Values{"email": {"admin@corp.internal"}, "password": {"Admin123!"}})

	cfgJSON, _ := json.Marshal(OIDCConfig{
		Enabled:      true,
		TenantID:     "tenant",
		IssuerURL:    idpURL + "/tenant/v2.0",
		ClientID:     "che-entra-app",
		ClientSecret: "entra-secret-xyz",
		RedirectURI:  consoleSrv.URL + "/auth/oidc/callback",
		Scopes:       "openid profile email",
		AdminGroup:   "che-admins",
	})
	putReq, _ := http.NewRequest(http.MethodPut, consoleSrv.URL+"/admin/oidc", bytes.NewReader(cfgJSON))
	putResp, err := adminClient.Do(putReq)
	if err != nil || putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /admin/oidc failed: status=%v err=%v", putResp, err)
	}
	_ = putResp.Body.Close()

	// 2. Admin runs POST /admin/oidc/test -> verifies live discovery + JWKS key count
	testResp, err := adminClient.Post(consoleSrv.URL+"/admin/oidc/test", "application/json", bytes.NewBufferString(`{}`))
	if err != nil || testResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /admin/oidc/test failed: status=%v err=%v", testResp, err)
	}
	var discRes map[string]any
	_ = json.NewDecoder(testResp.Body).Decode(&discRes)
	_ = testResp.Body.Close()
	if discRes["status"] != "ok" || discRes["jwks_keys"].(float64) != 1 {
		t.Fatalf("unexpected OIDC discovery test result: %+v", discRes)
	}

	// 3. Fresh browser sees "Sign in with Microsoft Entra ID" on /login & completes full OIDC Auth Code flow!
	ssoJar, _ := cookiejar.New(nil)
	ssoClient := &http.Client{Jar: ssoJar}
	loginPage, _ := ssoClient.Get(consoleSrv.URL + "/login")
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(loginPage.Body)
	_ = loginPage.Body.Close()
	if !strings.Contains(buf.String(), "Sign in with Microsoft Entra ID") {
		t.Fatal("expected Entra ID SSO button on /login once OIDC is enabled")
	}

	// Follow full /auth/oidc/login -> Entra /authorize -> /auth/oidc/callback -> /
	finalResp, err := ssoClient.Get(consoleSrv.URL + "/auth/oidc/login")
	if err != nil || finalResp.StatusCode != http.StatusOK {
		t.Fatalf("full Entra OIDC SSO flow failed: status=%v err=%v", finalResp, err)
	}
	_ = finalResp.Body.Close()

	// Confirm signed session belongs to alice@corp.internal with role=admin!
	meResp, err := ssoClient.Get(consoleSrv.URL + "/auth/me")
	if err != nil || meResp.StatusCode != http.StatusOK {
		t.Fatalf("/auth/me after OIDC SSO failed: status=%v err=%v", meResp, err)
	}
	var me sessionUser
	_ = json.NewDecoder(meResp.Body).Decode(&me)
	_ = meResp.Body.Close()
	if me.Email != "alice@corp.internal" || me.Role != "admin" {
		t.Fatalf("unexpected OIDC session user: %+v", me)
	}

	// 4. CSRF check: callback with bogus state rejected with 400
	badResp, _ := ssoClient.Get(consoleSrv.URL + "/auth/oidc/callback?code=abc&state=tampered")
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for tampered OIDC state, got %d", badResp.StatusCode)
	}
	_ = badResp.Body.Close()
}
