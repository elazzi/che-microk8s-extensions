// SPDX-License-Identifier: EPL-2.0

package enterprise

import (
	"path/filepath"
	"testing"
)

func TestEnterprise_RolesServiceAccountsConnectionsAndAppearance(t *testing.T) {
	st := NewStore()
	if err := st.SetStateFile(filepath.Join(t.TempDir(), "enterprise.json")); err != nil {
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
}
