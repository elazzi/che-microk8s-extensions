// SPDX-License-Identifier: EPL-2.0

package quotas

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type memVersionedPersister struct {
	mu   sync.Mutex
	data map[string][]byte
	revs map[string]uint64
}

func newMemVersionedPersister() *memVersionedPersister {
	return &memVersionedPersister{
		data: make(map[string][]byte),
		revs: make(map[string]uint64),
	}
}

func (p *memVersionedPersister) LoadJSON(key string, dst any) (bool, error) {
	_, ok, err := p.LoadVersionedJSON(key, dst)
	return ok, err
}

func (p *memVersionedPersister) SaveJSON(key string, val any) error {
	raw, err := json.Marshal(val)
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.data[key] = raw
	p.revs[key]++
	p.mu.Unlock()
	return nil
}

func (p *memVersionedPersister) PeekRevision(key string) (uint64, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rev, ok := p.revs[key]
	return rev, ok, nil
}

func (p *memVersionedPersister) LoadVersionedJSON(key string, dst any) (uint64, bool, error) {
	p.mu.Lock()
	raw, ok := p.data[key]
	rev := p.revs[key]
	p.mu.Unlock()
	if !ok {
		return 0, false, nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return 0, false, err
	}
	return rev, true, nil
}

func TestQuotas_HAPersisterSyncAutoMigrateAndCallbacks(t *testing.T) {
	persister := newMemVersionedPersister()
	dir := t.TempDir()
	seedFile := filepath.Join(dir, "quotas.json")

	// Pre-seed a local file and verify SetPersister + SetStateFile auto-migrates when Postgres is empty.
	seedPayload := `{"quotas":{"team-a":{"entra_group":"team-a","max_workspaces":4,"max_cpu":16,"max_memory_gib":32,"max_storage_gib":120}},"user_quotas":{"vip@corp.internal":{"user_upn":"vip@corp.internal","max_workspaces":8,"max_cpu":32,"max_memory_gib":64,"max_storage_gib":300}},"allocations":{}}`
	if err := os.WriteFile(seedFile, []byte(seedPayload), 0o600); err != nil {
		t.Fatalf("write seed file: %v", err)
	}

	replicaA := NewManager(GroupQuota{})
	var changeCalls atomic.Int32
	replicaA.SetOnChange(func() { changeCalls.Add(1) })

	var eventsMu sync.Mutex
	var quotaEvents []string
	replicaA.SetOnQuotaChanged(func(target string, isUser bool) {
		eventsMu.Lock()
		if isUser {
			quotaEvents = append(quotaEvents, "user:"+target)
		} else {
			quotaEvents = append(quotaEvents, "group:"+target)
		}
		eventsMu.Unlock()
	})

	if err := replicaA.SetPersister(nil); err != nil {
		t.Fatalf("SetPersister(nil): %v", err)
	}
	if err := replicaA.SetPersister(persister); err != nil {
		t.Fatalf("SetPersister: %v", err)
	}
	if err := replicaA.SetStateFile(seedFile); err != nil {
		t.Fatalf("SetStateFile auto-migrate: %v", err)
	}

	// Replica B attaches to the now-populated persister and ignores a divergent local file (Postgres authoritative).
	otherFile := filepath.Join(dir, "other.json")
	_ = os.WriteFile(otherFile, []byte(`{"quotas":{"stale":{"entra_group":"stale","max_workspaces":1,"max_cpu":1,"max_memory_gib":1,"max_storage_gib":1}}}`), 0o600)
	replicaB := NewManager(GroupQuota{})
	if err := replicaB.SetPersister(persister); err != nil {
		t.Fatalf("replicaB SetPersister: %v", err)
	}
	if err := replicaB.SetStateFile(otherFile); err != nil {
		t.Fatalf("replicaB SetStateFile: %v", err)
	}
	if len(replicaB.ListQuotas()) != 1 || replicaB.ListQuotas()[0].EntraGroup != "team-a" {
		t.Fatalf("expected replicaB to hydrate team-a from persister, got %+v", replicaB.ListQuotas())
	}
	if len(replicaB.ListUserQuotas()) != 1 {
		t.Fatalf("expected 1 user quota on replicaB, got %+v", replicaB.ListUserQuotas())
	}

	// Mutate on replicaA: add second group, test multi-group EffectiveQuota, user quota defaults, DeleteGroupQuota, DeleteUserQuota, Release.
	if err := replicaA.SetGroupQuota(GroupQuota{
		EntraGroup: "team-b", MaxWorkspaces: 6, MaxCPU: 12, MaxMemoryGiB: 64, MaxStorageGiB: 250,
	}); err != nil {
		t.Fatalf("SetGroupQuota team-b: %v", err)
	}
	if err := replicaA.SetGroupQuota(GroupQuota{}); err == nil {
		t.Fatalf("expected error for empty entra_group")
	}

	// Wait >120ms so replicaB's read-path syncFromPersister refreshes from shared revision.
	time.Sleep(140 * time.Millisecond)
	eff := replicaB.EffectiveQuota([]string{"unknown", "team-a", "team-b"})
	if eff.MaxWorkspaces != 6 || eff.MaxCPU != 16 || eff.MaxMemoryGiB != 64 || eff.MaxStorageGiB != 250 || eff.EntraGroup != "team-a+team-b" {
		t.Fatalf("unexpected merged EffectiveQuota: %+v", eff)
	}

	if err := replicaA.SetUserQuota(UserQuota{UserUPN: "dev@corp.internal"}); err != nil {
		t.Fatalf("SetUserQuota default values: %v", err)
	}
	if err := replicaA.SetUserQuota(UserQuota{}); err == nil {
		t.Fatalf("expected error for empty user_upn")
	}
	uqEff := replicaA.EffectiveQuotaForUser("dev@corp.internal", nil)
	if uqEff.MaxWorkspaces != 3 || uqEff.MaxCPU != 16 || uqEff.MaxMemoryGiB != 32 || uqEff.MaxStorageGiB != 100 {
		t.Fatalf("expected default fallback values on zeroed UserQuota, got %+v", uqEff)
	}

	// Allocate and Release across replicas
	if _, err := replicaA.CheckAndAllocate(Allocation{
		Workspace: "ws-rel", OwnerUPN: "dev@corp.internal", CPU: 4, MemoryGiB: 8, StorageGiB: 20,
	}, nil); err != nil {
		t.Fatalf("CheckAndAllocate: %v", err)
	}
	replicaB.Release("dev@corp.internal", "ws-rel")
	time.Sleep(140 * time.Millisecond)
	if u := replicaA.Usage("dev@corp.internal", nil); u.TotalVolumes != 0 || u.StorageGiB != 0 {
		t.Fatalf("expected Release on replicaB to sync back to replicaA, got %+v", u)
	}

	replicaA.DeleteUserQuota("dev@corp.internal")
	replicaA.DeleteUserQuota("   ")
	replicaA.DeleteGroupQuota("TEAM-B")
	replicaA.DeleteGroupQuota("")

	time.Sleep(140 * time.Millisecond)
	if len(replicaB.ListQuotas()) != 1 {
		t.Fatalf("expected DeleteGroupQuota to remove team-b across replicas, got %+v", replicaB.ListQuotas())
	}

	eventsMu.Lock()
	evCopy := append([]string(nil), quotaEvents...)
	eventsMu.Unlock()
	if len(evCopy) != 4 {
		t.Fatalf("expected 4 onQuotaChanged callbacks, got %v", evCopy)
	}
	if changeCalls.Load() == 0 {
		t.Fatalf("expected onChange callback to fire")
	}
}

func TestQuotas_HTTPHandlerFullMatrix(t *testing.T) {
	mgr := NewManager(GroupQuota{MaxWorkspaces: 1, MaxCPU: 4, MaxMemoryGiB: 8, MaxStorageGiB: 30})
	h := mgr.HTTPHandler()

	doReq := func(method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, target, bytes.NewBufferString(body))
		} else {
			r = httptest.NewRequest(method, target, nil)
		}
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}

	// /v1/quotas
	if rec := doReq(http.MethodPatch, "/v1/quotas", "", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on PATCH /v1/quotas, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/v1/quotas", "{bad", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed JSON, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/v1/quotas", `{"entra_group":""}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty group, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/v1/quotas", `{"entra_group":"devs","max_workspaces":2,"max_cpu":8,"max_memory_gib":16,"max_storage_gib":50}`, nil); rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on POST /v1/quotas, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/v1/quotas", "", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"devs"`) {
		t.Fatalf("unexpected GET /v1/quotas: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodDelete, "/v1/quotas", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on DELETE /v1/quotas without group param, got %d", rec.Code)
	}
	if rec := doReq(http.MethodDelete, "/v1/quotas?group=devs", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE /v1/quotas?group=devs, got %d", rec.Code)
	}
	if len(mgr.ListQuotas()) != 0 {
		t.Fatalf("expected group quota deleted, got %+v", mgr.ListQuotas())
	}

	// /v1/quotas/users
	if rec := doReq(http.MethodPatch, "/v1/quotas/users", "", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on PATCH /v1/quotas/users, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/v1/quotas/users", "{bad", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad user quota JSON, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/v1/quotas/users", `{"user_upn":""}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty user_upn, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPut, "/v1/quotas/users", `{"user_upn":"alice@corp.internal","max_workspaces":2,"max_cpu":8,"max_memory_gib":16,"max_storage_gib":60}`, nil); rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on PUT /v1/quotas/users, got %d", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/v1/quotas/users", "", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "alice@corp.internal") {
		t.Fatalf("unexpected GET /v1/quotas/users: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodDelete, "/v1/quotas/users", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on DELETE /v1/quotas/users without user_upn, got %d", rec.Code)
	}
	if rec := doReq(http.MethodDelete, "/v1/quotas/users?user_upn=alice@corp.internal", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE /v1/quotas/users, got %d", rec.Code)
	}

	// /v1/quotas/check & /v1/quotas/usage
	if rec := doReq(http.MethodGet, "/v1/quotas/check", "", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /v1/quotas/check, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/v1/quotas/check", "{bad", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad check JSON, got %d", rec.Code)
	}
	// Exceed memory first (default limit 8Gi)
	if rec := doReq(http.MethodPost, "/v1/quotas/check", `{"workspace":"ws-mem","owner_upn":"bob@corp.internal","cpu":2,"memory_gib":16,"storage_gib":10}`, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on memory exceeded, got %d", rec.Code)
	}
	// Valid allocation (uses 1/1 workspace)
	if rec := doReq(http.MethodPost, "/v1/quotas/check", `{"workspace":"ws-1","owner_upn":"bob@corp.internal","cpu":2,"memory_gib":4,"storage_gib":10}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid check, got %d: %s", rec.Code, rec.Body.String())
	}
	// Exceed max_workspaces (1)
	if rec := doReq(http.MethodPost, "/v1/quotas/check", `{"workspace":"ws-2","owner_upn":"bob@corp.internal","cpu":1,"memory_gib":1,"storage_gib":5}`, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on max_workspaces exceeded, got %d", rec.Code)
	}

	if rec := doReq(http.MethodPost, "/v1/quotas/usage", "", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /v1/quotas/usage, got %d", rec.Code)
	}
	rec := doReq(http.MethodGet, "/v1/quotas/usage", "", map[string]string{
		"X-Forwarded-Email":  "bob@corp.internal",
		"X-Forwarded-Groups": "devs, extra",
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"workspaces":1`) {
		t.Fatalf("unexpected GET /v1/quotas/usage: %d %s", rec.Code, rec.Body.String())
	}
}
