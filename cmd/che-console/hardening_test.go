// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/elazzi/che-microk8s-extensions/pkg/scim"
)

func TestConsole_Hardening_AuthenticatedIDEProxyOwnerIsolationAndInstantSCIMRevocation(t *testing.T) {
	// Mock loopback OpenVSCode Server
	ideUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "VSCODE_UPSTREAM_OK:"+r.URL.Path)
	}))
	defer ideUpstream.Close()

	// Mock che-lifecycle-controller serving /v1/ws (owned by alice) and /scim/v2/* + /v1/scim/revoked
	scimStore := scim.NewStore("secret-scim-tok", nil)
	lcMux := http.NewServeMux()
	lcMux.HandleFunc("/v1/ws", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `[{"name":"ws-alice","owner_upn":"alice@corp.internal"}]`)
	})
	lcMux.Handle("/scim/v2/", scimStore.HTTPHandler())
	lcMux.Handle("/v1/scim/revoked", scimStore.RevokedHTTPHandler())
	lcSrv := httptest.NewServer(lcMux)
	defer lcSrv.Close()

	base := newConsoleHandler(lcSrv.URL, "", "/ide/", "vscode://test", ideUpstream.URL)
	authCfg := &authConfig{
		Enabled:       true,
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Accounts: parseAccounts(
			"admin@corp.internal:Admin!2026:che-admins;" +
				"alice@corp.internal:Alice!2026:local-devs;" +
				"bob@corp.internal:Bob!2026:local-devs",
		),
		AdminGroups:  []string{"che-admins"},
		LifecycleURL: lcSrv.URL,
	}
	consoleSrv := httptest.NewServer(authCfg.wrap(base))
	defer consoleSrv.Close()

	newClient := func() *http.Client {
		j, _ := cookiejar.New(nil)
		return &http.Client{
			Jar: j,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	// 1. Unauthenticated /ide/ws-alice/ must redirect to /login (never reach OpenVSCode)
	anon := newClient()
	r0, err := anon.Get(consoleSrv.URL + "/ide/ws-alice/")
	if err != nil || r0.StatusCode != http.StatusFound {
		t.Fatalf("expected unauthenticated /ide/ws-alice/ -> 302, got %v %v", err, r0)
	}
	r0.Body.Close()

	// 2. Login as Bob (with X-Forwarded-Proto: https to verify Secure cookie flag!) and attempt to access Alice's IDE -> 403!
	bob := newClient()
	loginReq, _ := http.NewRequest(http.MethodPost, consoleSrv.URL+"/login", strings.NewReader(url.Values{
		"email":    {"bob@corp.internal"},
		"password": {"Bob!2026"},
	}.Encode()))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginReq.Header.Set("X-Forwarded-Proto", "https")
	bobLogin, err := bob.Do(loginReq)
	if err != nil || bobLogin.StatusCode != http.StatusSeeOther {
		t.Fatalf("bob login failed: %v", err)
	}
	foundSecure := false
	for _, ck := range bobLogin.Cookies() {
		if ck.Name == sessionCookieName && ck.Secure {
			foundSecure = true
		}
	}
	bobLogin.Body.Close()
	if !foundSecure {
		t.Fatalf("expected Secure cookie when X-Forwarded-Proto: https")
	}
	// Re-login over plain HTTP test server so cookiejar sends cookie to http:// httptest URL
	rBobPlain, _ := bob.PostForm(consoleSrv.URL+"/login", url.Values{"email": {"bob@corp.internal"}, "password": {"Bob!2026"}})
	rBobPlain.Body.Close()

	bobIDE, err := bob.Get(consoleSrv.URL + "/ide/ws-alice/index.html")
	if err != nil || bobIDE.StatusCode != http.StatusForbidden {
		t.Fatalf("expected Bob denied from Alice's IDE (403), got %v %v", err, bobIDE.StatusCode)
	}
	bobIDE.Body.Close()

	// 3. Login as Alice -> /ide/ws-alice/index.html succeeds (200 OK)!
	alice := newClient()
	ra, _ := alice.PostForm(consoleSrv.URL+"/login", url.Values{"email": {"alice@corp.internal"}, "password": {"Alice!2026"}})
	ra.Body.Close()
	aliceIDE, err := alice.Get(consoleSrv.URL + "/ide/ws-alice/index.html")
	if err != nil || aliceIDE.StatusCode != http.StatusOK {
		t.Fatalf("expected Alice allowed into her own IDE, got %v %v", err, aliceIDE.StatusCode)
	}
	body, _ := io.ReadAll(aliceIDE.Body)
	aliceIDE.Body.Close()
	if !strings.Contains(string(body), "VSCODE_UPSTREAM_OK:/index.html") {
		t.Fatalf("unexpected proxied IDE body: %s", string(body))
	}

	// 4. Provision Alice in SCIM, then deactivate via SCIM PATCH active=false -> Alice's active session must immediately fail after cache window!
	scimCreateReq, _ := http.NewRequest(http.MethodPost, lcSrv.URL+"/scim/v2/Users", bytes.NewBufferString(`{"userName":"alice@corp.internal","active":true}`))
	scimCreateReq.Header.Set("Authorization", "Bearer secret-scim-tok")
	scimCreateResp, err := http.DefaultClient.Do(scimCreateReq)
	if err != nil || scimCreateResp.StatusCode != http.StatusCreated {
		t.Fatalf("SCIM create failed: %v %v", err, scimCreateResp.StatusCode)
	}
	var created scim.User
	_ = json.NewDecoder(scimCreateResp.Body).Decode(&created)
	scimCreateResp.Body.Close()

	scimPatchReq, _ := http.NewRequest(http.MethodPatch, lcSrv.URL+"/scim/v2/Users/"+created.ID, bytes.NewBufferString(`{"Operations":[{"op":"replace","path":"active","value":false}]}`))
	scimPatchReq.Header.Set("Authorization", "Bearer secret-scim-tok")
	scimPatchResp, err := http.DefaultClient.Do(scimPatchReq)
	if err != nil || scimPatchResp.StatusCode != http.StatusOK {
		t.Fatalf("SCIM patch failed: %v", err)
	}
	scimPatchResp.Body.Close()

	// Force revokedSync refresh so no sleep is needed in unit test
	authCfg.mu.Lock()
	authCfg.revokedSync = authCfg.revokedSync.Add(-5_000_000_000)
	authCfg.mu.Unlock()

	meAfterSCIM, err := alice.Get(consoleSrv.URL + "/auth/me")
	if err != nil || meAfterSCIM.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected Alice's active session immediately revoked (401) after SCIM active=false, got %v", meAfterSCIM.StatusCode)
	}
	meAfterSCIM.Body.Close()
}
