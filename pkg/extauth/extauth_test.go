// SPDX-License-Identifier: EPL-2.0

package extauth

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtAuth_EnterpriseGitHubAllowedPersonalBlockedAndIDORPrevented(t *testing.T) {
	b := NewBroker([]string{"corp.ghe.com"}, true, nil)
	if err := b.SetEncryptedStateFile(filepath.Join(t.TempDir(), "extauth.enc"), "test-strong-passphrase-32-bytes!"); err != nil {
		t.Fatalf("SetEncryptedStateFile: %v", err)
	}

	// 1. Personal github.com rejected
	if err := b.StoreToken(TokenRecord{UserUPN: "alice@corp.example", Host: "github.com", Token: "ghp_personal"}); err == nil {
		t.Fatal("expected personal github.com to be blocked in enterprise-only mode")
	}

	// 2. CRLF injection rejected
	if err := b.StoreToken(TokenRecord{UserUPN: "alice@corp.example", Host: "corp.ghe.com", Token: "ghu_tok\nprotocol=http\nhost=evil"}); err == nil {
		t.Fatal("expected CRLF injection in token to be rejected")
	}

	// 3. Enterprise *.ghe.com allowed
	if err := b.StoreToken(TokenRecord{UserUPN: "alice@corp.example", Host: "corp.ghe.com", Token: "ghu_enterprise"}); err != nil {
		t.Fatalf("expected corp.ghe.com to be allowed: %v", err)
	}

	srv := httptest.NewServer(b.HTTPHandler())
	defer srv.Close()

	// 4. Unauthenticated request (missing X-Forwarded-Email) -> 401
	unauthResp, err := http.Get(srv.URL + "/v1/extauth/git-credential?user=alice@corp.example&host=corp.ghe.com")
	if err != nil || unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without X-Forwarded-Email, got %v err=%v", unauthResp, err)
	}
	_ = unauthResp.Body.Close()

	// 5. Cross-user IDOR: Bob requesting Alice's GitHub Enterprise token -> 403 Forbidden!
	idorReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/extauth/git-credential?user=alice@corp.example&host=corp.ghe.com", nil)
	idorReq.Header.Set("X-Forwarded-Email", "bob@corp.example")
	idorReq.Header.Set("X-Che-Role", "user")
	idorResp, err := http.DefaultClient.Do(idorReq)
	if err != nil || idorResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-user Git credential IDOR, got %v err=%v", idorResp, err)
	}
	_ = idorResp.Body.Close()

	// 6. Cross-user token poisoning: Bob posting token with user_upn=alice@corp.example -> 403 Forbidden!
	poisonReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/extauth/tokens", bytes.NewBufferString(`{"user_upn":"alice@corp.example","host":"corp.ghe.com","token":"ghu_poisoned"}`))
	poisonReq.Header.Set("X-Forwarded-Email", "bob@corp.example")
	poisonReq.Header.Set("X-Che-Role", "user")
	poisonResp, err := http.DefaultClient.Do(poisonReq)
	if err != nil || poisonResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-user token poisoning, got %v err=%v", poisonResp, err)
	}
	_ = poisonResp.Body.Close()

	// 7. CRLF over HTTP POST -> 400 Bad Request
	crlfReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/extauth/tokens", bytes.NewBufferString(`{"host":"corp.ghe.com","username":"bad\r\nuser","token":"ghu_ok"}`))
	crlfReq.Header.Set("X-Forwarded-Email", "alice@corp.example")
	crlfResp, err := http.DefaultClient.Do(crlfReq)
	if err != nil || crlfResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for CRLF username, got %v err=%v", crlfResp, err)
	}
	_ = crlfResp.Body.Close()

	// 8. Legitimate owner Alice fetches her own enterprise credential -> 200 OK
	aliceReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/extauth/git-credential?host=corp.ghe.com", nil)
	aliceReq.Header.Set("X-Forwarded-Email", "alice@corp.example")
	resp, err := http.DefaultClient.Do(aliceReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for enterprise git credential, got status=%v err=%v", resp, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "password=ghu_enterprise") {
		t.Fatalf("unexpected git credential output: %q", string(body))
	}

	// 9. Personal github.com rejected even for authenticated owner -> 403
	denyReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/extauth/git-credential?host=github.com", nil)
	denyReq.Header.Set("X-Forwarded-Email", "alice@corp.example")
	denyResp, _ := http.DefaultClient.Do(denyReq)
	if denyResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for personal github.com, got %d", denyResp.StatusCode)
	}
	_ = denyResp.Body.Close()
}
