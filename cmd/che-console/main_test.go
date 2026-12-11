// SPDX-License-Identifier: EPL-2.0

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestConsoleHandler_ServesUIAndProxiesLifecycleAPI(t *testing.T) {
	mockLifecycle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/quotas" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{"entra_group":"grp-backend","max_workspaces":4}]`)
			return
		}
		http.NotFound(w, r)
	}))
	defer mockLifecycle.Close()

	h := newConsoleHandler(mockLifecycle.URL, mockLifecycle.URL, "http://127.0.0.1:13100", "vscode://vscode-remote/ssh-remote+che.ws/projects")
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / failed: status=%v err=%v", resp, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "Eclipse Che Enterprise") || !strings.Contains(string(body), "vscode://vscode-remote/ssh-remote+che.ws/projects") {
		t.Fatalf("expected rendered console SPA, got len=%d", len(body))
	}

	apiResp, err := http.Get(srv.URL + "/api/lifecycle/v1/quotas")
	if err != nil || apiResp.StatusCode != http.StatusOK {
		t.Fatalf("proxy /api/lifecycle/v1/quotas failed: status=%v err=%v", apiResp, err)
	}
	apiBody, _ := io.ReadAll(apiResp.Body)
	_ = apiResp.Body.Close()
	if !strings.Contains(string(apiBody), "grp-backend") {
		t.Fatalf("unexpected proxied quotas body: %s", string(apiBody))
	}
}
