// SPDX-License-Identifier: EPL-2.0

package extauth

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExtAuth_EnterpriseGitHubAllowedAndPersonalBlocked(t *testing.T) {
	b := NewBroker([]string{"corp.ghe.com"}, true, nil)

	// Personal github.com rejected
	if err := b.StoreToken(TokenRecord{UserUPN: "alice@corp.example", Host: "github.com", Token: "ghp_personal"}); err == nil {
		t.Fatal("expected personal github.com to be blocked in enterprise-only mode")
	}

	// Enterprise *.ghe.com allowed
	if err := b.StoreToken(TokenRecord{UserUPN: "alice@corp.example", Host: "corp.ghe.com", Token: "ghu_enterprise"}); err != nil {
		t.Fatalf("expected corp.ghe.com to be allowed: %v", err)
	}

	srv := httptest.NewServer(b.HTTPHandler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/v1/extauth/git-credential?user=alice@corp.example&host=corp.ghe.com")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for enterprise git credential, got status=%v err=%v", resp, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "password=ghu_enterprise") {
		t.Fatalf("unexpected git credential output: %q", string(body))
	}

	denyResp, _ := http.Get(srv.URL + "/v1/extauth/git-credential?user=alice@corp.example&host=github.com")
	if denyResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for personal github.com, got %d", denyResp.StatusCode)
	}
	_ = denyResp.Body.Close()
}
