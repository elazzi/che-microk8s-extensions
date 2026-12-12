// SPDX-License-Identifier: EPL-2.0

package groups

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestGroups_CRUDMemberRolesIdempotentIdPSyncAndPersistence(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "groups.json")
	store := NewStore()
	if err := store.SetStateFile(stateFile); err != nil {
		t.Fatalf("SetStateFile: %v", err)
	}

	// 1. Create custom group & assign leader + member
	g, err := store.Create("platform-sre", "Site Reliability Engineering", "local", "template-admin")
	if err != nil || g.Name != "platform-sre" {
		t.Fatalf("Create: %v %+v", err, g)
	}
	if _, err := store.UpsertMember("platform-sre", "alice@corp.internal", RoleLeader); err != nil {
		t.Fatalf("UpsertMember leader: %v", err)
	}
	if _, err := store.UpsertMember("platform-sre", "bob@corp.internal", RoleMember); err != nil {
		t.Fatalf("UpsertMember member: %v", err)
	}

	// 2. Idempotent SAML group-to-team auto-sync (auto-creates missing team + joins existing)
	res1 := store.SyncUserGroups("carol@corp.internal", "saml", []string{"platform-sre", "secops-auditors"})
	if len(res1.CreatedTeams) != 1 || res1.CreatedTeams[0] != "secops-auditors" || len(res1.JoinedTeams) != 2 {
		t.Fatalf("unexpected sync result 1: %+v", res1)
	}
	// Repeat sync must be idempotent (0 created, 0 newly joined)
	res2 := store.SyncUserGroups("carol@corp.internal", "saml", []string{"platform-sre", "secops-auditors"})
	if len(res2.CreatedTeams) != 0 || len(res2.JoinedTeams) != 0 {
		t.Fatalf("expected idempotent second sync, got %+v", res2)
	}

	// 3. Reload from persisted state file
	reloaded := NewStore()
	if err := reloaded.SetStateFile(stateFile); err != nil {
		t.Fatalf("reload SetStateFile: %v", err)
	}
	foundSecOps := false
	for _, grp := range reloaded.List() {
		if grp.Name == "secops-auditors" && grp.Source == "saml" && grp.MemberCount == 1 {
			foundSecOps = true
		}
	}
	if !foundSecOps {
		t.Fatalf("expected persisted saml group secops-auditors with 1 member")
	}

	// 4. HTTP API smoke test
	ts := httptest.NewServer(reloaded.HTTPHandler())
	defer ts.Close()
	resp, err := http.Post(ts.URL+"/v1/groups/sync", "application/json", bytes.NewBufferString(`{"email":"dave@corp.internal","source":"oidc","groups":["ml-research"]}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/groups/sync failed: %v", err)
	}
	var sr SyncResult
	_ = json.NewDecoder(resp.Body).Decode(&sr)
	resp.Body.Close()
	if len(sr.CreatedTeams) != 1 || sr.CreatedTeams[0] != "ml-research" {
		t.Fatalf("unexpected HTTP sync result: %+v", sr)
	}
}
