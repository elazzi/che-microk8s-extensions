// SPDX-License-Identifier: EPL-2.0

package enterprise

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestEnterprise_RolesServiceAccountsConnectionsAndAppearance(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "enterprise.json")
	st := NewStore()
	if err := st.SetStateFile(stateFile); err != nil {
		t.Fatalf("set state file: %v", err)
	}
	acc, rawTok, err := st.CreateServiceAccount("ci-deployer", "template-admin", 30)
	if err != nil {
		t.Fatalf("create SA: %v", err)
	}
	if verified, ok := st.VerifyServiceAccountToken(rawTok); !ok || verified.ID != acc.ID {
		t.Fatalf("expected valid SA token verification")
	}
	st.RecordConnection(ConnectionRecord{Workspace: "ws-1", UserUPN: "alice@corp.internal", Protocol: "ssh-relay", DurationSec: 12.5, BytesIn: 1024, BytesOut: 4096})
	if len(st.conns) != 1 {
		t.Fatalf("expected 1 connection record")
	}

	// Verify 0600 permissions, SA TokenHash persistence across reload, and no TokenHash leak over HTTP GET!
	info, err := os.Stat(stateFile)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on enterprise.json, got err=%v mode=%v", err, info)
	}
	reloaded := NewStore()
	if err := reloaded.SetStateFile(stateFile); err != nil {
		t.Fatalf("reload enterprise.json: %v", err)
	}
	if verified, ok := reloaded.VerifyServiceAccountToken(rawTok); !ok || verified.ID != acc.ID {
		t.Fatalf("expected SA TokenHash rebuilt and verified after restart")
	}

	rec := httptest.NewRecorder()
	reloaded.HTTPHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/service-accounts", nil))
	if bytes.Contains(rec.Body.Bytes(), []byte("token_hash")) || bytes.Contains(rec.Body.Bytes(), []byte(acc.TokenHash)) {
		t.Fatalf("GET /v1/service-accounts must not expose token_hash: %s", rec.Body.String())
	}
}
