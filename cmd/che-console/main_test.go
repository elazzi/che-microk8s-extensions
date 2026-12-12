// SPDX-License-Identifier: EPL-2.0

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestConsoleHandler_AuthGateLoginAndProxiedAPI(t *testing.T) {
	mockLifecycle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/quotas" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{"entra_group":"grp-backend","max_workspaces":4}]`)
			return
		}
		http.NotFound(w, r)
	}))
	defer mockLifecycle.Close()

	base := newConsoleHandler(mockLifecycle.URL, mockLifecycle.URL, "http://127.0.0.1:13100", "vscode://vscode-remote/ssh-remote+che.ws/projects")
	auth := &authConfig{
		Enabled:       true,
		SigningSecret: []byte("test-secret-key"),
		AdminGroups:   []string{"che-admins"},
		Accounts:      parseAccounts("admin@corp.internal:Admin123!:che-admins,local-devs;dev@corp.internal:Dev123!:local-devs"),
	}
	srv := httptest.NewServer(auth.wrap(base))
	defer srv.Close()

	// 1. Unauthenticated /api/* -> 401
	unauthAPI, err := http.Get(srv.URL + "/api/lifecycle/v1/quotas")
	if err != nil || unauthAPI.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated API, got status=%v err=%v", unauthAPI, err)
	}
	_ = unauthAPI.Body.Close()

	// 2. Unauthenticated GET / -> 302 redirect to /login
	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	redirResp, err := noRedir.Get(srv.URL + "/")
	if err != nil || redirResp.StatusCode != http.StatusFound || redirResp.Header.Get("Location") != "/login" {
		t.Fatalf("expected 302 -> /login, got status=%v loc=%q", redirResp.StatusCode, redirResp.Header.Get("Location"))
	}
	_ = redirResp.Body.Close()

	// 3. Standard Developer login -> 403 Forbidden on admin API (/v1/quotas)
	devLogin, err := noRedir.PostForm(srv.URL+"/login", url.Values{"email": {"dev@corp.internal"}, "password": {"Dev123!"}})
	if err != nil || devLogin.StatusCode != http.StatusSeeOther || len(devLogin.Cookies()) == 0 {
		t.Fatalf("dev login failed: status=%v err=%v", devLogin, err)
	}
	devCookie := devLogin.Cookies()[0]
	_ = devLogin.Body.Close()

	devReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/lifecycle/v1/quotas", nil)
	devReq.AddCookie(devCookie)
	devResp, err := http.DefaultClient.Do(devReq)
	if err != nil || devResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for standard dev on admin API, got status=%v err=%v", devResp, err)
	}
	_ = devResp.Body.Close()

	// 4. Platform Admin login -> 200 OK on admin API (/v1/quotas)
	admLogin, err := noRedir.PostForm(srv.URL+"/login", url.Values{"email": {"admin@corp.internal"}, "password": {"Admin123!"}})
	if err != nil || admLogin.StatusCode != http.StatusSeeOther || len(admLogin.Cookies()) == 0 {
		t.Fatalf("admin login failed: status=%v err=%v", admLogin, err)
	}
	admCookie := admLogin.Cookies()[0]
	_ = admLogin.Body.Close()

	admReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/lifecycle/v1/quotas", nil)
	admReq.AddCookie(admCookie)
	apiResp, err := http.DefaultClient.Do(admReq)
	if err != nil || apiResp.StatusCode != http.StatusOK {
		t.Fatalf("admin API failed: status=%v err=%v", apiResp, err)
	}
	apiBody, _ := io.ReadAll(apiResp.Body)
	_ = apiResp.Body.Close()
	if !strings.Contains(string(apiBody), "grp-backend") {
		t.Fatalf("unexpected proxied quotas body: %s", string(apiBody))
	}
}
