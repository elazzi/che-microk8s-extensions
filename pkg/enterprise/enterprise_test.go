// SPDX-License-Identifier: EPL-2.0

package enterprise

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/store"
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

func TestEnterprise_MultiReplicaHASyncRoleProtectionInstantSARevocationAndHTTP(t *testing.T) {
	haStore, err := store.NewFileStore("")
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}

	rep1 := NewStore()
	rep2 := NewStore()
	rep1.SetOnChange(func() {})
	var gotSettings DeploymentSettings
	rep1.SetOnDeploymentSettingsChange(func(ds DeploymentSettings) { gotSettings = ds })

	if err := rep1.SetPersister(haStore); err != nil {
		t.Fatalf("rep1 SetPersister: %v", err)
	}
	if err := rep2.SetPersister(haStore); err != nil {
		t.Fatalf("rep2 SetPersister: %v", err)
	}

	h1 := rep1.HTTPHandler()
	h2 := rep2.HTTPHandler()

	// 1. Custom Role creation on rep1 -> visible on rep2 -> built-in roles protected (403) -> custom role deleted on rep2 (200)
	roleReq := httptest.NewRequest(http.MethodPost, "/v1/roles", bytes.NewBufferString(`{"name":"finops-viewer","description":"Read quotas & workspaces","permissions":["workspaces:read","quotas:read","groups:read","shares:read","templates:read","prebuilds:read","mcp:read"]}`))
	roleRec := httptest.NewRecorder()
	h1.ServeHTTP(roleRec, roleReq)
	if roleRec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/roles failed: %d %s", roleRec.Code, roleRec.Body.String())
	}

	time.Sleep(130 * time.Millisecond)
	getRolesRec := httptest.NewRecorder()
	h2.ServeHTTP(getRolesRec, httptest.NewRequest(http.MethodGet, "/v1/roles", nil))
	var roles []CustomRole
	_ = json.Unmarshal(getRolesRec.Body.Bytes(), &roles)
	foundCustom := false
	for _, rl := range roles {
		if rl.Name == "finops-viewer" {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatalf("expected finops-viewer role synced to rep2, got %+v", roles)
	}

	// Built-in role deletion MUST fail with ErrBuiltinRole / HTTP 403
	for _, builtin := range []string{"platform-admin", "template-admin", "auditor"} {
		if err := rep1.DeleteRole(builtin); !errors.Is(err, ErrBuiltinRole) {
			t.Fatalf("expected ErrBuiltinRole for %s, got %v", builtin, err)
		}
		bRec := httptest.NewRecorder()
		h2.ServeHTTP(bRec, httptest.NewRequest(http.MethodDelete, "/v1/roles?name="+builtin, nil))
		if bRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 deleting built-in role %s, got %d", builtin, bRec.Code)
		}
	}

	// 2. Mint Service Account on rep1 via HTTP -> Verify immediately on rep2 (0ms delay!) -> Authorize matrix -> Revoke on rep2 -> Verify immediately fails on rep1 & rep2!
	saMintRec := httptest.NewRecorder()
	h1.ServeHTTP(saMintRec, httptest.NewRequest(http.MethodPost, "/v1/service-accounts", bytes.NewBufferString(`{"name":"finops-bot","role":"finops-viewer","ttl_days":30}`)))
	if saMintRec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/service-accounts failed: %d %s", saMintRec.Code, saMintRec.Body.String())
	}
	var mintResp struct {
		Account ServiceAccount `json:"account"`
		Token   string         `json:"token"`
	}
	_ = json.Unmarshal(saMintRec.Body.Bytes(), &mintResp)

	// Immediate cross-replica verification WITHOUT sleeping!
	verified, ok := rep2.VerifyServiceAccountToken(mintResp.Token)
	if !ok || verified.Name != "finops-bot" {
		t.Fatalf("expected newly minted SA token verified immediately on rep2, got ok=%v sa=%+v", ok, verified)
	}

	// AuthorizeServiceAccountRequest full permission matrix
	for _, tc := range []struct {
		role      string
		method    string
		path      string
		wantAllow bool
		wantAdmin bool
	}{
		{"platform-admin", http.MethodDelete, "/v1/ws/foo", true, true},
		{"platform-admin", http.MethodGet, "/v1/internal/console-state/users", false, false},
		{"template-admin", http.MethodPost, "/v1/templates/publish", true, false},
		{"template-admin", http.MethodPost, "/v1/prebuilds", true, false},
		{"template-admin", http.MethodPost, "/mcp", true, false},
		{"template-admin", http.MethodGet, "/v1/audit", false, false},
		{"auditor", http.MethodGet, "/v1/audit", true, false},
		{"auditor", http.MethodGet, "/v1/insights/summary", true, false},
		{"auditor", http.MethodGet, "/v1/connections", true, false},
		{"auditor", http.MethodPost, "/mcp", true, false},
		{"auditor", http.MethodPost, "/v1/templates/publish", false, false},
		{"finops-viewer", http.MethodGet, "/v1/ws", true, false},
		{"finops-viewer", http.MethodGet, "/v1/quotas", true, false},
		{"finops-viewer", http.MethodGet, "/v1/groups", true, false},
		{"finops-viewer", http.MethodGet, "/v1/shares", true, false},
		{"finops-viewer", http.MethodGet, "/v1/templates", true, false},
		{"finops-viewer", http.MethodGet, "/v1/prebuilds", true, false},
		{"finops-viewer", http.MethodPost, "/mcp", true, false},
		{"finops-viewer", http.MethodPost, "/v1/ws", false, false},
		{"unknown-role", http.MethodGet, "/v1/ws", false, false},
	} {
		allow, isAdmin := rep2.AuthorizeServiceAccountRequest(ServiceAccount{Role: tc.role}, tc.method, tc.path)
		if allow != tc.wantAllow || isAdmin != tc.wantAdmin {
			t.Fatalf("Authorize(%s, %s %s): got (%v, %v), want (%v, %v)", tc.role, tc.method, tc.path, allow, isAdmin, tc.wantAllow, tc.wantAdmin)
		}
	}

	// Single-click Revoke on rep2 -> immediately invalidates token on rep1 AND rep2!
	revRec := httptest.NewRecorder()
	h2.ServeHTTP(revRec, httptest.NewRequest(http.MethodDelete, "/v1/service-accounts?id="+mintResp.Account.ID, nil))
	if revRec.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/service-accounts failed: %d", revRec.Code)
	}
	if _, ok := rep1.VerifyServiceAccountToken(mintResp.Token); ok {
		t.Fatal("SECURITY BUG: revoked SA token still accepted on rep1!")
	}
	if _, ok := rep2.VerifyServiceAccountToken(mintResp.Token); ok {
		t.Fatal("SECURITY BUG: revoked SA token still accepted on rep2!")
	}

	// Delete custom role finops-viewer on rep2 -> 200, second delete -> 404
	delRoleRec := httptest.NewRecorder()
	h2.ServeHTTP(delRoleRec, httptest.NewRequest(http.MethodDelete, "/v1/roles?name=finops-viewer", nil))
	if delRoleRec.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/roles?name=finops-viewer failed: %d %s", delRoleRec.Code, delRoleRec.Body.String())
	}
	delRole404 := httptest.NewRecorder()
	h1.ServeHTTP(delRole404, httptest.NewRequest(http.MethodDelete, "/v1/roles?name=finops-viewer", nil))
	if delRole404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting already-deleted custom role, got %d", delRole404.Code)
	}

	// 3. Role assignments, connections, appearance, and deployment settings cross-replica sync
	raRec := httptest.NewRecorder()
	h1.ServeHTTP(raRec, httptest.NewRequest(http.MethodPost, "/v1/role-assignments", bytes.NewBufferString(`{"subject":"alice@corp","role":"auditor"}`)))
	if raRec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/role-assignments: %d", raRec.Code)
	}
	connRec := httptest.NewRecorder()
	h1.ServeHTTP(connRec, httptest.NewRequest(http.MethodPost, "/v1/connections", bytes.NewBufferString(`{"workspace":"ws-1","user_upn":"alice@corp","protocol":"ssh-relay","bytes_in":500,"bytes_out":1200}`)))
	if connRec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/connections: %d", connRec.Code)
	}
	apRec := httptest.NewRecorder()
	h1.ServeHTTP(apRec, httptest.NewRequest(http.MethodPut, "/v1/appearance", bytes.NewBufferString(`{"org_name":"","banner_text":"HA Upgrade","banner_color":"green"}`)))
	if apRec.Code != http.StatusOK {
		t.Fatalf("PUT /v1/appearance: %d", apRec.Code)
	}
	dsRec := httptest.NewRecorder()
	h1.ServeHTTP(dsRec, httptest.NewRequest(http.MethodPut, "/v1/deployment-settings", bytes.NewBufferString(`{"powerstore_storage_class":"microk8s-hostpath","default_idle_ttl":"45m","scim_enabled":false}`)))
	if dsRec.Code != http.StatusOK || gotSettings.DefaultIdleTTL != "45m" {
		t.Fatalf("PUT /v1/deployment-settings: code=%d callback=%+v", dsRec.Code, gotSettings)
	}

	time.Sleep(130 * time.Millisecond)
	if rep2.GetAppearance().BannerText != "HA Upgrade" || rep2.GetAppearance().OrgName != "Eclipse Che Enterprise" {
		t.Fatalf("rep2 appearance not synced: %+v", rep2.GetAppearance())
	}
	if rep2.GetDeploymentSettings().PowerStoreStorageClass != "microk8s-hostpath" {
		t.Fatalf("rep2 deployment settings not synced: %+v", rep2.GetDeploymentSettings())
	}

	for _, getPath := range []string{"/v1/role-assignments", "/v1/service-accounts", "/v1/connections", "/v1/appearance", "/v1/deployment-settings"} {
		rec := httptest.NewRecorder()
		h2.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, getPath, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s failed: %d", getPath, rec.Code)
		}
	}

	// Error & 405 branches across all enterprise endpoints
	for _, tc := range []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodPost, "/v1/roles", `{bad`, http.StatusBadRequest},
		{http.MethodDelete, "/v1/roles", ``, http.StatusBadRequest},
		{http.MethodPatch, "/v1/roles", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/role-assignments", `{}`, http.StatusBadRequest},
		{http.MethodDelete, "/v1/role-assignments", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/service-accounts", `{bad`, http.StatusBadRequest},
		{http.MethodPost, "/v1/service-accounts", `{"name":""}`, http.StatusBadRequest},
		{http.MethodPut, "/v1/service-accounts", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/connections", `{bad`, http.StatusBadRequest},
		{http.MethodDelete, "/v1/connections", ``, http.StatusMethodNotAllowed},
		{http.MethodPut, "/v1/appearance", `{bad`, http.StatusBadRequest},
		{http.MethodDelete, "/v1/appearance", ``, http.StatusMethodNotAllowed},
		{http.MethodPut, "/v1/deployment-settings", `{bad`, http.StatusBadRequest},
		{http.MethodDelete, "/v1/deployment-settings", ``, http.StatusMethodNotAllowed},
	} {
		rec := httptest.NewRecorder()
		h1.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body)))
		if rec.Code != tc.want {
			t.Fatalf("%s %s: expected %d, got %d", tc.method, tc.path, tc.want, rec.Code)
		}
	}

	// Auto-migrate local enterprise.json into empty HA store + authoritative HA check + corrupt file
	localPath := filepath.Join(t.TempDir(), "ent-mig.json")
	seed := NewStore()
	_ = seed.SetStateFile(localPath)
	_ = seed.UpsertRole(CustomRole{Name: "ops-write", Permissions: []string{"workspaces:write", "quotas:write", "groups:write", "shares:write"}})
	migHA, _ := store.NewFileStore("")
	mig1 := NewStore()
	_ = mig1.SetPersister(migHA)
	_ = mig1.SetStateFile(localPath)
	if allow, _ := mig1.AuthorizeServiceAccountRequest(ServiceAccount{Role: "ops-write"}, http.MethodPost, "/v1/ws"); !allow {
		t.Fatal("expected ops-write workspace:write allowed after migration")
	}
	if allow, _ := mig1.AuthorizeServiceAccountRequest(ServiceAccount{Role: "ops-write"}, http.MethodPost, "/v1/quotas"); !allow {
		t.Fatal("expected ops-write quotas:write allowed")
	}
	if allow, _ := mig1.AuthorizeServiceAccountRequest(ServiceAccount{Role: "ops-write"}, http.MethodPost, "/v1/groups"); !allow {
		t.Fatal("expected ops-write groups:write allowed")
	}
	if allow, _ := mig1.AuthorizeServiceAccountRequest(ServiceAccount{Role: "ops-write"}, http.MethodPost, "/v1/shares"); !allow {
		t.Fatal("expected ops-write shares:write allowed")
	}
	_ = mig1.SetPersister(nil)

	corrupt := filepath.Join(t.TempDir(), "corrupt-ent.json")
	_ = os.WriteFile(corrupt, []byte("{bad"), 0o600)
	if err := NewStore().SetStateFile(corrupt); err == nil {
		t.Fatal("expected corrupt enterprise.json error")
	}
}
