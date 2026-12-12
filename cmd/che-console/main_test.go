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
		Accounts:      parseAccounts("alice@corp.internal:Pass123!:local-devs"),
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

	// 3. POST /login -> sets signed HttpOnly cookie, then GET / and API succeed
	form := url.Values{"email": {"alice@corp.internal"}, "password": {"Pass123!"}}
	loginResp, err := noRedir.PostForm(srv.URL+"/login", form)
	if err != nil || loginResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login failed: status=%v err=%v", loginResp, err)
	}
	cookies := loginResp.Cookies()
	_ = loginResp.Body.Close()
	if len(cookies) == 0 {
		t.Fatal("expected signed session cookie from /login")
	}

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/lifecycle/v1/quotas", nil)
	req.AddCookie(cookies[0])
	apiResp, err := http.DefaultClient.Do(req)
	if err != nil || apiResp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated API failed: status=%v err=%v", apiResp, err)
	}
	apiBody, _ := io.ReadAll(apiResp.Body)
	_ = apiResp.Body.Close()
	if !strings.Contains(string(apiBody), "grp-backend") {
		t.Fatalf("unexpected proxied quotas body: %s", string(apiBody))
	}
}
