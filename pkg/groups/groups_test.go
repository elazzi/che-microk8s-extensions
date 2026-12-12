// SPDX-License-Identifier: EPL-2.0

package groups

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/elazzi/che-microk8s-extensions/pkg/store"
)

func TestGroups_CRUDMemberRolesIdempotentIdPSyncAndPersistence(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "groups.json")
	st := NewStore()
	if err := st.SetStateFile(stateFile); err != nil {
		t.Fatalf("SetStateFile: %v", err)
	}

	// 1. Create custom group & assign leader + member
	g, err := st.Create("platform-sre", "Site Reliability Engineering", "local", "template-admin")
	if err != nil || g.Name != "platform-sre" {
		t.Fatalf("Create: %v %+v", err, g)
	}
	if _, err := st.UpsertMember("platform-sre", "alice@corp.internal", RoleLeader); err != nil {
		t.Fatalf("UpsertMember leader: %v", err)
	}
	if _, err := st.UpsertMember("platform-sre", "bob@corp.internal", RoleMember); err != nil {
		t.Fatalf("UpsertMember member: %v", err)
	}

	// 2. Idempotent SAML group-to-team auto-sync (auto-creates missing team + joins existing)
	res1 := st.SyncUserGroups("carol@corp.internal", "saml", []string{"platform-sre", "secops-auditors"})
	if len(res1.CreatedTeams) != 1 || res1.CreatedTeams[0] != "secops-auditors" || len(res1.JoinedTeams) != 2 {
		t.Fatalf("unexpected sync result 1: %+v", res1)
	}
	// Repeat sync must be idempotent (0 created, 0 newly joined)
	res2 := st.SyncUserGroups("carol@corp.internal", "saml", []string{"platform-sre", "secops-auditors"})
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

func TestGroups_TeamLeaderDelegationRBACAndHASync(t *testing.T) {
	backing, err := store.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	replicaA := NewStore()
	if err := replicaA.SetPersister(backing); err != nil {
		t.Fatalf("replicaA SetPersister: %v", err)
	}
	replicaB := NewStore()
	if err := replicaB.SetPersister(backing); err != nil {
		t.Fatalf("replicaB SetPersister: %v", err)
	}

	copilotTrue := true
	_, err = replicaA.UpsertGroup("", UpsertGroupInput{
		Name:             "payments-core",
		Description:      "Core Payments Monorepo Team",
		Source:           "oidc",
		ExternalID:       "entra-oid-payments-001",
		DefaultRole:      "developer",
		CopilotEnabled:   &copilotTrue,
		AllowedTemplates: []string{"go-microk8s"},
		Members: []Member{
			{Email: "lead@corp.internal", Role: RoleLeader},
			{Email: "dev1@corp.internal", Role: RoleMember},
		},
	})
	if err != nil {
		t.Fatalf("UpsertGroup on replicaA: %v", err)
	}

	// Replica B must immediately observe payments-core via versioned Persister sync!
	gotB, ok := replicaB.Get("payments-core")
	if !ok || gotB.LeaderCount != 1 || gotB.MemberCount != 2 || !gotB.CopilotEnabled {
		t.Fatalf("expected replicaB cross-replica sync of payments-core, got ok=%v %+v", ok, gotB)
	}
	if !replicaB.IsLeaderOfUser("lead@corp.internal", "dev1@corp.internal") {
		t.Fatalf("expected lead@corp.internal to be recognized as leader of dev1@corp.internal")
	}

	// ExternalID matching on OIDC login claim
	sr := replicaB.SyncUserGroups("sso-dev@corp.internal", "oidc", []string{"entra-oid-payments-001"})
	if len(sr.CreatedTeams) != 0 || len(sr.JoinedTeams) != 1 || sr.JoinedTeams[0] != "payments-core" {
		t.Fatalf("expected ExternalID claim to join existing payments-core, got %+v", sr)
	}

	// HTTP RBAC: Team Leader can add/remove members in payments-core, CANNOT edit group policies or touch che-admins!
	srv := httptest.NewServer(replicaB.HTTPHandler())
	defer srv.Close()

	doAs := func(method, urlPath, email, role, body string) *http.Response {
		req, _ := http.NewRequest(method, srv.URL+urlPath, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-Email", email)
		req.Header.Set("X-Che-Role", role)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, urlPath, err)
		}
		return resp
	}

	// 1. Team Leader adds dev2@corp.internal to payments-core -> 200 OK
	rAdd := doAs(http.MethodPost, "/v1/groups/payments-core/members", "lead@corp.internal", "user", `{"emails":["dev2@corp.internal"],"role":"member"}`)
	rAdd.Body.Close()
	if rAdd.StatusCode != http.StatusOK {
		t.Fatalf("expected Team Leader member add 200, got %d", rAdd.StatusCode)
	}

	// 2. Non-leader dev1 tries to add member -> 403 Forbidden
	rNonLead := doAs(http.MethodPost, "/v1/groups/payments-core/members", "dev1@corp.internal", "user", `{"email":"rogue@corp.internal","role":"member"}`)
	rNonLead.Body.Close()
	if rNonLead.StatusCode != http.StatusForbidden {
		t.Fatalf("expected non-leader member add 403, got %d", rNonLead.StatusCode)
	}

	// 3. Team Leader tries to create a new group or edit group policies -> 403 Forbidden
	rCreate := doAs(http.MethodPost, "/v1/groups", "lead@corp.internal", "user", `{"name":"shadow-it"}`)
	rCreate.Body.Close()
	if rCreate.StatusCode != http.StatusForbidden {
		t.Fatalf("expected non-admin group create 403, got %d", rCreate.StatusCode)
	}

	// 4. Even if someone were marked leader of che-admins without admin role, che-admins is system-protected -> 403 Forbidden
	rEscalate := doAs(http.MethodPost, "/v1/groups/che-admins/members", "lead@corp.internal", "user", `{"email":"lead@corp.internal","role":"leader"}`)
	rEscalate.Body.Close()
	if rEscalate.StatusCode != http.StatusForbidden {
		t.Fatalf("expected che-admins privilege escalation blocked with 403, got %d", rEscalate.StatusCode)
	}
}
