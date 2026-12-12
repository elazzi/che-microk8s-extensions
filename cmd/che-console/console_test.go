// SPDX-License-Identifier: EPL-2.0

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b)
}

func TestConsole_VersionExposedInHealthzAuthMeAndUI(t *testing.T) {
	lifecycle := httptest.NewServer(http.NotFoundHandler())
	defer lifecycle.Close()

	base := newConsoleHandler(lifecycle.URL, lifecycle.URL, "http://127.0.0.1:13100", "vscode://test")
	auth := &authConfig{
		Enabled:       true,
		SigningSecret: []byte("test-secret-key"),
		AdminGroups:   []string{"che-admins"},
		Accounts:      parseAccounts("admin@corp.internal:Admin123!:che-admins"),
		LifecycleURL:  lifecycle.URL,
	}
	srv := httptest.NewServer(auth.wrap(base))
	defer srv.Close()

	// /healthz exposes the version.
	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatalf("healthz: %v", err)
	}
	var hz map[string]any
	if err := json.Unmarshal([]byte(readBody(t, resp)), &hz); err != nil {
		t.Fatalf("decode healthz: %v", err)
	}
	if hz["version"] != consoleVersion || hz["status"] != "ok" {
		t.Fatalf("unexpected healthz: %+v", hz)
	}

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	if _, err := client.PostForm(srv.URL+"/login", url.Values{"email": {"admin@corp.internal"}, "password": {"Admin123!"}}); err != nil {
		t.Fatalf("login: %v", err)
	}

	// /auth/me exposes version alongside the session user.
	meResp, err := client.Get(srv.URL + "/auth/me")
	if err != nil || meResp.StatusCode != http.StatusOK {
		t.Fatalf("/auth/me: status=%v err=%v", meResp, err)
	}
	var me struct {
		Email   string `json:"email"`
		Role    string `json:"role"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal([]byte(readBody(t, meResp)), &me); err != nil {
		t.Fatalf("decode /auth/me: %v", err)
	}
	if me.Email != "admin@corp.internal" || me.Role != "admin" || me.Version != consoleVersion {
		t.Fatalf("unexpected /auth/me: %+v", me)
	}

	// Served SPA: version injected, no stale badge, single OIDC form, sidebar groups.
	uiResp, err := client.Get(srv.URL + "/")
	if err != nil || uiResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /: status=%v err=%v", uiResp, err)
	}
	html := readBody(t, uiResp)
	if !strings.Contains(html, consoleVersion) || strings.Contains(html, "__CONSOLE_VERSION__") {
		t.Fatal("expected console version injected into UI")
	}
	if strings.Contains(html, "MicroK8s v1.0.0") {
		t.Fatal("stale v1.0.0 version badge still present")
	}
	for _, dup := range []string{`id="ds-issuer"`, `id="ds-client"`, `id="ds-admin-grp"`} {
		if strings.Contains(html, dup) {
			t.Fatalf("duplicate OIDC input %s must be removed from Deployment Settings", dup)
		}
	}
	for _, id := range []string{"oidc-tenant", "oidc-issuer", "oidc-client", "oidc-secret", "oidc-redir", "oidc-scopes", "oidc-gclaim", "oidc-admgrp", "oidc-enabled", "ap-banner", "conns-table", "sa-table", "prebuilds-list"} {
		if strings.Count(html, `id="`+id+`"`) != 1 {
			t.Fatalf("expected exactly one element with id %q", id)
		}
	}
	for _, want := range []string{">Developer<", ">Platform Admin<", "Audit &amp; Sessions", "mergeWorkspaces"} {
		if !strings.Contains(html, want) {
			t.Fatalf("expected UI to contain %q", want)
		}
	}
}

func TestConsole_LoginWhiteLabelFromAppearance(t *testing.T) {
	lifecycle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/appearance" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"org_name":"Acme <Corp> Cloud IDE","banner_text":"Maintenance Sunday 02:00 UTC","banner_color":"blue"}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer lifecycle.Close()

	auth := &authConfig{
		Enabled:       true,
		SigningSecret: []byte("test-secret-key"),
		Accounts:      parseAccounts("dev@corp.internal:Dev123!:local-devs"),
		LifecycleURL:  lifecycle.URL,
		OIDC:          OIDCConfig{Enabled: true, IssuerURL: "https://login.example/v2.0", ClientID: "cid"},
	}
	srv := httptest.NewServer(auth.wrap(newConsoleHandler(lifecycle.URL, lifecycle.URL, "", "")))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/login")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /login: status=%v err=%v", resp, err)
	}
	page := readBody(t, resp)
	for _, want := range []string{
		"Acme &lt;Corp&gt; Cloud IDE",
		"Sign in — Acme &lt;Corp&gt; Cloud IDE",
		"Sign in with Microsoft Entra ID",
		"or sign in with local credentials",
		"Maintenance Sunday 02:00 UTC",
		consoleVersion,
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("expected /login to contain %q", want)
		}
	}
	if strings.Contains(page, "Acme <Corp>") {
		t.Fatal("org title must be HTML-escaped on /login")
	}

	// Failed login keeps branding and shows the error.
	bad, err := http.PostForm(srv.URL+"/login", url.Values{"email": {"dev@corp.internal"}, "password": {"wrong"}})
	if err != nil || bad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad credentials, got %v err=%v", bad, err)
	}
	badPage := readBody(t, bad)
	if !strings.Contains(badPage, "Invalid or disabled corporate credentials") || !strings.Contains(badPage, "Acme &lt;Corp&gt; Cloud IDE") {
		t.Fatal("expected branded error page on failed login")
	}
}

func TestConsole_LoginFallsBackToDefaultOrgTitle(t *testing.T) {
	auth := &authConfig{
		Enabled:       true,
		SigningSecret: []byte("test-secret-key"),
		Accounts:      parseAccounts("dev@corp.internal:Dev123!:local-devs"),
		LifecycleURL:  "http://127.0.0.1:1", // unreachable
	}
	srv := httptest.NewServer(auth.wrap(http.NotFoundHandler()))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/login")
	if err != nil {
		t.Fatalf("GET /login: %v", err)
	}
	page := readBody(t, resp)
	if !strings.Contains(page, defaultOrgTitle) {
		t.Fatalf("expected fallback org title %q on /login", defaultOrgTitle)
	}
	if strings.Contains(page, "Sign in with Microsoft Entra ID") || strings.Contains(page, "or sign in with local credentials") {
		t.Fatal("SSO button and divider must be hidden when OIDC is disabled")
	}
}
