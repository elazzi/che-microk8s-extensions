// SPDX-License-Identifier: EPL-2.0

package extauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/store"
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

func TestExtAuth_EncryptedHAPersisterAutoMigrationAndAdminFlows(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	haStore, err := store.NewFileStore("")
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	keySum := sha256.Sum256([]byte("cluster-shared-extauth-secret-key"))
	key32 := keySum[:]

	// 1. Key validation checks
	bCheck := NewBroker(nil, true, clock)
	if err := bCheck.SetEncryptedPersister(haStore, []byte("short-key")); err == nil {
		t.Fatal("expected non-32-byte AES-256-GCM key rejected")
	}
	if err := bCheck.SetEncryptedStateFile(filepath.Join(t.TempDir(), "x.enc"), "   "); err == nil {
		t.Fatal("expected empty passphrase rejected")
	}

	// 2. Seed local extauth.enc on disk, then attach empty HA persister -> auto-migrates encrypted ciphertext!
	encPath := filepath.Join(t.TempDir(), "extauth.enc")
	seed := NewBroker([]string{"git.corp.internal"}, true, clock)
	if err := seed.SetEncryptedStateFile(encPath, "local-file-passphrase"); err != nil {
		t.Fatalf("seed SetEncryptedStateFile: %v", err)
	}
	if err := seed.StoreToken(TokenRecord{
		UserUPN: "alice@corp.internal",
		Host:    "git.corp.internal",
		Token:   "ghu_super_secret_enterprise_pat",
	}); err != nil {
		t.Fatalf("seed StoreToken: %v", err)
	}

	rep1 := NewBroker([]string{"git.corp.internal"}, true, clock)
	if err := rep1.SetEncryptedPersister(haStore, key32); err != nil {
		t.Fatalf("rep1 SetEncryptedPersister: %v", err)
	}
	if err := rep1.SetEncryptedStateFile(encPath, "local-file-passphrase"); err != nil {
		t.Fatalf("rep1 SetEncryptedStateFile auto-migrate: %v", err)
	}

	// Verify ciphertext in haStore NEVER contains plaintext token!
	var rawEnv map[string]any
	if ok, err := haStore.LoadJSON("extauth", &rawEnv); err != nil || !ok {
		t.Fatalf("expected extauth envelope in haStore: ok=%v err=%v", ok, err)
	}
	if strings.Contains(rawEnv["ciphertext"].(string), "ghu_super_secret") {
		t.Fatal("CRITICAL SECURITY BUG: plaintext token leaked into HA store!")
	}

	// Sibling replica rep2 loads and decrypts from haStore
	rep2 := NewBroker(nil, true, clock)
	rep2.SetAllowedHosts([]string{"git.corp.internal", "dev.ghe.com"})
	if err := rep2.SetEncryptedPersister(haStore, key32); err != nil {
		t.Fatalf("rep2 SetEncryptedPersister: %v", err)
	}
	// Wrong key on another broker must fail decryption
	wrongKey := sha256.Sum256([]byte("wrong-key"))
	if err := NewBroker(nil, true, clock).SetEncryptedPersister(haStore, wrongKey[:]); err == nil {
		t.Fatal("expected AES-256-GCM authentication failure with wrong key")
	}

	if rec, ok := rep2.Lookup("alice@corp.internal", "git.corp.internal"); !ok || rec.Token != "ghu_super_secret_enterprise_pat" {
		t.Fatalf("expected rep2 to decrypt migrated token from HA store, got ok=%v rec=%+v", ok, rec)
	}

	// 3. Store token via admin HTTP POST on rep1 -> syncs encrypted to rep2!
	h1 := rep1.HTTPHandler()
	h2 := rep2.HTTPHandler()

	adminPost := httptest.NewRequest(http.MethodPost, "/v1/extauth/tokens",
		bytes.NewBufferString(`{"user_upn":"bob@corp.internal","host":"sub.ghe.com","token":"ghu_bob_ghe"}`))
	adminPost.Header.Set("X-Che-Role", "admin")
	adminRec := httptest.NewRecorder()
	h1.ServeHTTP(adminRec, adminPost)
	if adminRec.Code != http.StatusCreated {
		t.Fatalf("admin POST /v1/extauth/tokens: %d %s", adminRec.Code, adminRec.Body.String())
	}

	time.Sleep(130 * time.Millisecond)
	adminGet := httptest.NewRequest(http.MethodGet, "/v1/extauth/git-credential?user=bob@corp.internal&host=sub.ghe.com", nil)
	adminGet.Header.Set("X-Che-Role", "admin")
	adminGetRec := httptest.NewRecorder()
	h2.ServeHTTP(adminGetRec, adminGet)
	if adminGetRec.Code != http.StatusOK || !strings.Contains(adminGetRec.Body.String(), "password=ghu_bob_ghe") {
		t.Fatalf("expected admin GET credential on rep2, got %d %s", adminGetRec.Code, adminGetRec.Body.String())
	}

	// Advance clock past 1h TTL -> Lookup returns expired (404)
	now = now.Add(2 * time.Hour)
	expGet := httptest.NewRequest(http.MethodGet, "/v1/extauth/git-credential?user=bob@corp.internal&host=sub.ghe.com", nil)
	expGet.Header.Set("X-Che-Role", "admin")
	expRec := httptest.NewRecorder()
	h2.ServeHTTP(expRec, expGet)
	if expRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for expired credential, got %d", expRec.Code)
	}

	// Non-enterprise mode allows arbitrary hosts; HTTP error branches (400, 401, 405)
	openBroker := NewBroker(nil, false, nil)
	if !openBroker.IsHostAllowed("gitlab.example.org") || openBroker.IsHostAllowed("") || openBroker.IsHostAllowed("bad\nhost") {
		t.Fatal("unexpected IsHostAllowed behavior in non-enterprise mode")
	}
	if _, ok := openBroker.Lookup("bad\nuser", "gitlab.example.org"); ok {
		t.Fatal("expected control-char Lookup false")
	}

	for _, tc := range []struct {
		method, path, body, email string
		want                      int
	}{
		{http.MethodGet, "/v1/extauth/tokens", ``, "alice@corp.internal", http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/extauth/tokens", ``, "", http.StatusUnauthorized},
		{http.MethodPost, "/v1/extauth/tokens", `{bad`, "alice@corp.internal", http.StatusBadRequest},
		{http.MethodPost, "/v1/extauth/git-credential", ``, "alice@corp.internal", http.StatusMethodNotAllowed},
		{http.MethodGet, "/v1/extauth/git-credential?host=bad%0Ahost", ``, "alice@corp.internal", http.StatusBadRequest},
	} {
		req := httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body))
		if tc.email != "" {
			req.Header.Set("X-Forwarded-Email", tc.email)
		}
		rec := httptest.NewRecorder()
		h1.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s %s: expected %d, got %d", tc.method, tc.path, tc.want, rec.Code)
		}
	}

	_ = rep1.SetEncryptedPersister(nil, nil)
	corruptEnc := filepath.Join(t.TempDir(), "corrupt.enc")
	_ = os.WriteFile(corruptEnc, []byte("short"), 0o600)
	if err := NewBroker(nil, true, nil).SetEncryptedStateFile(corruptEnc, "pass"); err == nil {
		t.Fatal("expected corrupt encrypted store error")
	}

	// Authoritative persister preserved when SetEncryptedStateFile called afterward + non-versioned KeyValuePersister fallback
	if err := rep2.SetEncryptedStateFile(filepath.Join(t.TempDir(), "ignored.enc"), "pass"); err != nil {
		t.Fatalf("rep2 SetEncryptedStateFile with authoritative persister: %v", err)
	}
	if err := NewBroker(nil, true, nil).SetEncryptedStateFile("", "pass"); err != nil {
		t.Fatalf("empty path SetEncryptedStateFile: %v", err)
	}

	kv := &simpleExtAuthKV{m: map[string][]byte{}}
	b1 := NewBroker([]string{"git.corp.internal"}, true, nil)
	_ = b1.StoreToken(TokenRecord{UserUPN: "dev@corp", Host: "git.corp.internal", Token: "ghu_kv_tok"})
	if err := b1.SetEncryptedPersister(kv, key32); err != nil {
		t.Fatalf("b1 simpleKV SetEncryptedPersister: %v", err)
	}
	b2 := NewBroker([]string{"git.corp.internal"}, true, nil)
	if err := b2.SetEncryptedPersister(kv, key32); err != nil {
		t.Fatalf("b2 simpleKV SetEncryptedPersister: %v", err)
	}
	_ = b2.SetEncryptedStateFile(filepath.Join(t.TempDir(), "ignored2.enc"), "pass")
	time.Sleep(130 * time.Millisecond)
	if rec, ok := b2.Lookup("dev@corp", "git.corp.internal"); !ok || rec.Token != "ghu_kv_tok" {
		t.Fatalf("expected simpleKV encrypted lookup, got ok=%v rec=%+v", ok, rec)
	}

	// X-Forwarded-User fallback & missing required fields on StoreToken
	if err := b1.StoreToken(TokenRecord{UserUPN: "", Host: "git.corp.internal", Token: ""}); err == nil {
		t.Fatal("expected missing required fields error")
	}
	xfuReq := httptest.NewRequest(http.MethodGet, "/v1/extauth/git-credential?host=git.corp.internal", nil)
	xfuReq.Header.Set("X-Forwarded-User", "dev@corp")
	xfuRec := httptest.NewRecorder()
	b2.HTTPHandler().ServeHTTP(xfuRec, xfuReq)
	if xfuRec.Code != http.StatusOK {
		t.Fatalf("expected 200 via X-Forwarded-User header, got %d", xfuRec.Code)
	}
}

type simpleExtAuthKV struct {
	m map[string][]byte
}

func (s *simpleExtAuthKV) LoadJSON(key string, dst any) (bool, error) {
	raw, ok := s.m[key]
	if !ok {
		return false, nil
	}
	return true, json.Unmarshal(raw, dst)
}

func (s *simpleExtAuthKV) SaveJSON(key string, val any) error {
	raw, err := json.Marshal(val)
	if err != nil {
		return err
	}
	s.m[key] = raw
	return nil
}
