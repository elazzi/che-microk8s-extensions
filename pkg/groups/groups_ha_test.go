// SPDX-License-Identifier: EPL-2.0

package groups

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type simpleKVPersister struct {
	mu   sync.Mutex
	data map[string][]byte
}

func (p *simpleKVPersister) LoadJSON(key string, dst any) (bool, error) {
	p.mu.Lock()
	raw, ok := p.data[key]
	p.mu.Unlock()
	if !ok {
		return false, nil
	}
	return true, json.Unmarshal(raw, dst)
}

func (p *simpleKVPersister) SaveJSON(key string, val any) error {
	raw, err := json.Marshal(val)
	if err != nil {
		return err
	}
	p.mu.Lock()
	if p.data == nil {
		p.data = make(map[string][]byte)
	}
	p.data[key] = raw
	p.mu.Unlock()
	return nil
}

func TestGroups_EffectiveRoleRankingPolicyHooksAndMutations(t *testing.T) {
	st := NewStore()
	var changes atomic.Int32
	st.SetOnChange(func() { changes.Add(1) })

	var quotasMu sync.Mutex
	groupQuotas := make(map[string]*QuotaPolicySpec)
	var tplUpdates int
	st.SetPolicyHooks(
		func(g GroupSummary, quota *QuotaPolicySpec, updateTemplates bool) {
			quotasMu.Lock()
			if quota == nil {
				delete(groupQuotas, g.ID)
			} else {
				cp := *quota
				groupQuotas[g.ID] = &cp
			}
			if updateTemplates {
				tplUpdates++
			}
			quotasMu.Unlock()
		},
		func(groupName string) *QuotaPolicySpec {
			quotasMu.Lock()
			defer quotasMu.Unlock()
			return groupQuotas[normalizeID(groupName)]
		},
	)

	// Empty email defaults cleanly to developer
	if eff := st.EffectiveForUser(""); eff.EffectiveRole != "developer" || eff.CopilotEnabled || eff.IsPlatformAdm {
		t.Fatalf("expected default developer for empty email, got %+v", eff)
	}

	// Create groups across every role rank: auditor < template-admin < team-leader < platform-admin
	tBool := true
	if _, err := st.UpsertGroup("", UpsertGroupInput{
		Name:             "Sec Auditors",
		Source:           "saml",
		ExternalID:       "urn:saml:auditors",
		DefaultRole:      "auditor",
		CopilotEnabled:   &tBool,
		AllowedTemplates: []string{"regulated-no-ai", "go-microservices-cdp"},
		HasTemplates:     true,
		Quota:            &QuotaPolicySpec{MaxWorkspaces: 3, MaxCPU: 12, MaxMemoryGiB: 24, MaxStorageGiB: 100},
		Members:          []Member{{Email: "cara@corp.internal", Role: RoleMember}},
	}); err != nil {
		t.Fatalf("UpsertGroup sec-auditors: %v", err)
	}

	effCara := st.EffectiveForUser("cara@corp.internal")
	if effCara.EffectiveRole != "auditor" || !effCara.CopilotEnabled || effCara.IsPlatformAdm {
		t.Fatalf("expected auditor + copilot for cara, got %+v", effCara)
	}

	// Add cara to a template-admin group -> effective_role upgrades to template-admin
	if _, err := st.Create("tpl-owners", "Template Publishers", "local", "template-admin"); err != nil {
		t.Fatalf("Create tpl-owners: %v", err)
	}
	if _, err := st.UpsertMember("tpl-owners", "cara@corp.internal", RoleMember); err != nil {
		t.Fatalf("UpsertMember tpl-owners: %v", err)
	}
	if got := st.EffectiveForUser("cara@corp.internal").EffectiveRole; got != "template-admin" {
		t.Fatalf("expected template-admin, got %q", got)
	}

	// Promote cara to RoleLeader of local-devs -> effective_role upgrades to team-leader
	if _, err := st.UpsertMember("local-devs", "cara@corp.internal", RoleLeader); err != nil {
		t.Fatalf("UpsertMember leader: %v", err)
	}
	if got := st.EffectiveForUser("cara@corp.internal").EffectiveRole; got != "team-leader" {
		t.Fatalf("expected team-leader, got %q", got)
	}

	// Add cara to che-admins -> effective_role upgrades to platform-admin
	if _, err := st.UpsertMember("che-admins", "cara@corp.internal", RoleMember); err != nil {
		t.Fatalf("UpsertMember che-admins: %v", err)
	}
	effAdmin := st.EffectiveForUser("cara@corp.internal")
	if effAdmin.EffectiveRole != "platform-admin" || !effAdmin.IsPlatformAdm {
		t.Fatalf("expected platform-admin, got %+v", effAdmin)
	}

	// Test DeleteQuota via UpsertGroup edit
	updated, err := st.UpsertGroup("sec-auditors", UpsertGroupInput{
		Description: "Updated description",
		DeleteQuota: true,
	})
	if err != nil {
		t.Fatalf("UpsertGroup DeleteQuota: %v", err)
	}
	if updated.Quota != nil {
		t.Fatalf("expected inline quota cleared by DeleteQuota, got %+v", updated.Quota)
	}

	// SetUserMemberships creates missing groups, updates roles, and drops old groups
	effSet := st.SetUserMemberships("dave@corp.internal", []UserGroupAssignment{
		{GroupID: "local-copilot", Role: RoleMember},
		{GroupID: "new-alpha-team", Role: RoleLeader},
	})
	if !effSet.CopilotEnabled || effSet.EffectiveRole != "team-leader" || len(effSet.Groups) != 2 {
		t.Fatalf("unexpected EffectiveForUser after SetUserMemberships: %+v", effSet)
	}
	effTrimmed := st.SetUserMemberships("dave@corp.internal", []UserGroupAssignment{
		{GroupID: "local-devs", Role: RoleMember},
	})
	if effTrimmed.CopilotEnabled || effTrimmed.EffectiveRole != "developer" || len(effTrimmed.Groups) != 1 {
		t.Fatalf("expected dave removed from previous groups, got %+v", effTrimmed)
	}
	if empty := st.SetUserMemberships("  ", nil); empty.Email != "" {
		t.Fatalf("expected empty result for blank email")
	}

	// RemoveMember and Delete protections
	if _, err := st.RemoveMember("local-devs", "dave@corp.internal"); err != nil {
		t.Fatalf("RemoveMember: %v", err)
	}
	if _, err := st.RemoveMember("missing-group", "dave@corp.internal"); err == nil {
		t.Fatalf("expected error on RemoveMember for missing group")
	}
	if err := st.Delete("che-admins"); err == nil {
		t.Fatalf("expected system-protected che-admins deletion to fail")
	}
	if err := st.Delete("missing-group"); err == nil {
		t.Fatalf("expected error deleting non-existent group")
	}
	if err := st.Delete("new-alpha-team"); err != nil {
		t.Fatalf("Delete new-alpha-team: %v", err)
	}

	// Non-versioned persister round-trip + state file backup
	kv := &simpleKVPersister{}
	if err := st.SetPersister(nil); err != nil {
		t.Fatalf("SetPersister(nil): %v", err)
	}
	statePath := filepath.Join(t.TempDir(), "groups.json")
	if err := st.SetStateFile(statePath); err != nil {
		t.Fatalf("SetStateFile: %v", err)
	}
	_ = kv.SaveJSON("groups", st.groups)
	st2 := NewStore()
	if err := st2.SetPersister(kv); err != nil {
		t.Fatalf("st2 SetPersister(simpleKVPersister): %v", err)
	}
	if _, ok := st2.Get("sec-auditors"); !ok {
		t.Fatalf("expected sec-auditors loaded from non-versioned persister")
	}
	if changes.Load() == 0 || tplUpdates == 0 {
		t.Fatalf("expected onChange and policyHook template updates to fire")
	}
}

func TestGroups_HTTPHandlerFullRBACMatrix(t *testing.T) {
	st := NewStore()
	_, _ = st.Create("payments-platform", "Payments Team", "oidc", "developer")
	_, _ = st.UpsertMember("payments-platform", "lead@corp.internal", RoleLeader)
	_, _ = st.UpsertMember("payments-platform", "member@corp.internal", RoleMember)

	h := st.HTTPHandler()
	req := func(method, target, body, email, role string) *httptest.ResponseRecorder {
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, target, bytes.NewBufferString(body))
		} else {
			r = httptest.NewRequest(method, target, nil)
		}
		if email != "" {
			r.Header.Set("X-Forwarded-Email", email)
		}
		if role != "" {
			r.Header.Set("X-Che-Role", role)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}

	// 1. /v1/groups/effective
	if rec := req(http.MethodPost, "/v1/groups/effective", "", "lead@corp.internal", "user"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
	if rec := req(http.MethodGet, "/v1/groups/effective?email=member@corp.internal", "", "lead@corp.internal", "user"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when non-admin queries another user's effective groups, got %d", rec.Code)
	}
	effRec := req(http.MethodGet, "/v1/groups/effective", "", "lead@corp.internal", "user")
	if effRec.Code != http.StatusOK || !strings.Contains(effRec.Body.String(), `"effective_role":"team-leader"`) {
		t.Fatalf("expected team-leader effective_role, got %d: %s", effRec.Code, effRec.Body.String())
	}

	// 2. /v1/groups/user-memberships
	if rec := req(http.MethodGet, "/v1/groups/user-memberships", "", "admin@corp.internal", "admin"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
	if rec := req(http.MethodPost, "/v1/groups/user-memberships", `{"email":"x@corp.internal"}`, "lead@corp.internal", "user"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin user-memberships, got %d", rec.Code)
	}
	if rec := req(http.MethodPost, "/v1/groups/user-memberships", `{"email":""}`, "admin@corp.internal", "admin"); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing email, got %d", rec.Code)
	}
	// Passing string array "groups" preserves existing leader role on payments-platform!
	umRec := req(http.MethodPut, "/v1/groups/user-memberships", `{"email":"lead@corp.internal","groups":["payments-platform","local-copilot"]}`, "admin@corp.internal", "admin")
	if umRec.Code != http.StatusOK || !strings.Contains(umRec.Body.String(), `"copilot_enabled":true`) || !strings.Contains(umRec.Body.String(), `"effective_role":"team-leader"`) {
		t.Fatalf("expected preserved leader + copilot_enabled, got %d: %s", umRec.Code, umRec.Body.String())
	}

	// 3. /v1/groups/sync
	if rec := req(http.MethodGet, "/v1/groups/sync", "", "admin@corp.internal", "admin"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
	if rec := req(http.MethodPost, "/v1/groups/sync", `{"email":"sso@corp.internal"}`, "member@corp.internal", "user"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin sync, got %d", rec.Code)
	}
	if rec := req(http.MethodPost, "/v1/groups/sync", `{bad`, "admin@corp.internal", "admin"); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad JSON, got %d", rec.Code)
	}
	if rec := req(http.MethodPost, "/v1/groups/sync", `{"email":"sso@corp.internal","source":"oidc","groups":["oidc-team-1"]}`, "admin@corp.internal", "admin"); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on POST /v1/groups/sync, got %d", rec.Code)
	}

	// 4. /v1/groups (GET filtered vs admin, POST create)
	if rec := req(http.MethodDelete, "/v1/groups", "", "admin@corp.internal", "admin"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
	devList := req(http.MethodGet, "/v1/groups", "", "member@corp.internal", "user")
	if devList.Code != http.StatusOK || strings.Contains(devList.Body.String(), `"che-admins"`) {
		t.Fatalf("expected non-admin list to hide che-admins, got %s", devList.Body.String())
	}
	if rec := req(http.MethodPost, "/v1/groups", `{"name":"illegal"}`, "member@corp.internal", "user"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on non-admin group create, got %d", rec.Code)
	}
	if rec := req(http.MethodPost, "/v1/groups", `{bad`, "admin@corp.internal", "admin"); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad JSON, got %d", rec.Code)
	}
	if rec := req(http.MethodPost, "/v1/groups", `{"name":""}`, "admin@corp.internal", "admin"); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty name, got %d", rec.Code)
	}
	if rec := req(http.MethodPost, "/v1/groups", `{"name":"qa-team","default_role":"auditor"}`, "admin@corp.internal", "admin"); rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on group create, got %d", rec.Code)
	}

	// 5. /v1/groups/<id> & /v1/groups/<id>/members
	if rec := req(http.MethodGet, "/v1/groups/", "", "admin@corp.internal", "admin"); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty group id, got %d", rec.Code)
	}
	if rec := req(http.MethodGet, "/v1/groups/no-such", "", "admin@corp.internal", "admin"); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown group, got %d", rec.Code)
	}
	if rec := req(http.MethodGet, "/v1/groups/che-admins", "", "member@corp.internal", "user"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when non-member fetches che-admins, got %d", rec.Code)
	}
	if rec := req(http.MethodGet, "/v1/groups/payments-platform", "", "member@corp.internal", "user"); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 when member fetches own group, got %d", rec.Code)
	}
	// Team leader can add/remove members on payments-platform (emails batch, members batch, single email), but NOT on che-admins!
	if rec := req(http.MethodPost, "/v1/groups/che-admins/members", `{"email":"lead@corp.internal"}`, "lead@corp.internal", "user"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when team leader attempts to modify che-admins, got %d", rec.Code)
	}
	if rec := req(http.MethodPost, "/v1/groups/payments-platform/members", `{"emails":["b1@corp.internal","b2@corp.internal"],"role":"member"}`, "lead@corp.internal", "user"); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on leader batch emails add, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := req(http.MethodPut, "/v1/groups/payments-platform/members", `{"members":[{"email":"b3@corp.internal","role":"leader"}]}`, "lead@corp.internal", "user"); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on leader members struct add, got %d", rec.Code)
	}
	if rec := req(http.MethodDelete, "/v1/groups/payments-platform/members?email=b1@corp.internal", "", "lead@corp.internal", "user"); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on leader member delete, got %d", rec.Code)
	}
	if rec := req(http.MethodPatch, "/v1/groups/payments-platform/members", "", "admin@corp.internal", "admin"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on PATCH members, got %d", rec.Code)
	}

	// PUT and DELETE /v1/groups/<id>
	if rec := req(http.MethodPut, "/v1/groups/qa-team", `{"description":"x"}`, "lead@corp.internal", "user"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on non-admin PUT group, got %d", rec.Code)
	}
	if rec := req(http.MethodPut, "/v1/groups/qa-team", `{"description":"QA Engineers","replace_members":true,"members":[{"email":"qa1@corp.internal","role":"member"}]}`, "admin@corp.internal", "admin"); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on admin PUT group, got %d", rec.Code)
	}
	if rec := req(http.MethodDelete, "/v1/groups/qa-team", "", "lead@corp.internal", "user"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on non-admin DELETE group, got %d", rec.Code)
	}
	if rec := req(http.MethodDelete, "/v1/groups/che-admins", "", "admin@corp.internal", "admin"); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 deleting protected che-admins, got %d", rec.Code)
	}
	if rec := req(http.MethodDelete, "/v1/groups/qa-team", "", "admin@corp.internal", "admin"); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 deleting qa-team, got %d", rec.Code)
	}
	if rec := req(http.MethodPatch, "/v1/groups/payments-platform", "", "admin@corp.internal", "admin"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on PATCH group, got %d", rec.Code)
	}
	time.Sleep(10 * time.Millisecond)
}
