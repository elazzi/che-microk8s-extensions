// SPDX-License-Identifier: EPL-2.0

package lifecycle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
)

type memLifecyclePersister struct {
	mu   sync.Mutex
	data map[string][]byte
	revs map[string]uint64
}

func newMemLifecyclePersister() *memLifecyclePersister {
	return &memLifecyclePersister{
		data: make(map[string][]byte),
		revs: make(map[string]uint64),
	}
}

func (p *memLifecyclePersister) LoadJSON(key string, dst any) (bool, error) {
	_, ok, err := p.LoadVersionedJSON(key, dst)
	return ok, err
}

func (p *memLifecyclePersister) SaveJSON(key string, val any) error {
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

func (p *memLifecyclePersister) PeekRevision(key string) (uint64, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rev, ok := p.revs[key]
	return rev, ok, nil
}

func (p *memLifecyclePersister) LoadVersionedJSON(key string, dst any) (uint64, bool, error) {
	p.mu.Lock()
	raw, ok := p.data[key]
	rev := p.revs[key]
	p.mu.Unlock()
	if !ok {
		return 0, false, nil
	}
	return rev, true, json.Unmarshal(raw, dst)
}

func TestLifecycle_HAPersisterRemoveWorkspaceSetDefaultsAndRun(t *testing.T) {
	persister := newMemLifecyclePersister()
	var nowMu sync.Mutex
	cur := time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		cur = cur.Add(d)
		nowMu.Unlock()
	}

	patcherA := &fakePatcher{}
	patcherB := &fakePatcher{}
	ctrlA, err := NewController(Config{
		DefaultIdleTTL:     30 * time.Minute,
		DefaultMaxLifetime: 12 * time.Hour,
		CheckInterval:      15 * time.Millisecond,
		Patcher:            patcherA,
		Clock:              clock,
	})
	if err != nil {
		t.Fatalf("NewController A: %v", err)
	}
	var changeCount atomic.Int32
	ctrlA.SetOnChange(func() { changeCount.Add(1) })

	// Pre-load schedule from YAML before SetPersister to test auto-migration to HA persister.
	schedFile := filepath.Join(t.TempDir(), "schedules.yaml")
	schedYAML := "schedules:\n  - workspace: ws-morning\n    namespace: alice-che\n    actor: alice@corp.internal\n    cronExpr: \"0 8 * * 1-7\"\n    enabled: true\n"
	if err := os.WriteFile(schedFile, []byte(schedYAML), 0o600); err != nil {
		t.Fatalf("write schedules yaml: %v", err)
	}
	if err := ctrlA.LoadSchedulesFile(schedFile); err != nil {
		t.Fatalf("LoadSchedulesFile: %v", err)
	}
	if err := ctrlA.SetPersister(nil); err != nil {
		t.Fatalf("SetPersister(nil): %v", err)
	}
	if err := ctrlA.SetPersister(persister); err != nil {
		t.Fatalf("ctrlA SetPersister: %v", err)
	}

	// Replica B joins the HA cluster and immediately sees the auto-migrated schedule (with parsed CronSpec!).
	ctrlB, err := NewController(Config{
		DefaultIdleTTL:     30 * time.Minute,
		DefaultMaxLifetime: 12 * time.Hour,
		CheckInterval:      15 * time.Millisecond,
		Patcher:            patcherB,
		Clock:              clock,
	})
	if err != nil {
		t.Fatalf("NewController B: %v", err)
	}
	if err := ctrlB.SetPersister(persister); err != nil {
		t.Fatalf("ctrlB SetPersister: %v", err)
	}
	if len(ctrlB.Schedules()) != 1 || ctrlB.Schedules()[0].Workspace != "ws-morning" {
		t.Fatalf("expected ws-morning schedule on replica B, got %+v", ctrlB.Schedules())
	}

	// Heartbeat arrives on Replica A; Replica B reads it via 120ms syncFromPersister and runs leader Sweep!
	if _, err := ctrlA.RecordActivity(ActivityHeartbeat{
		Workspace: "ws-ha-1",
		Namespace: "alice-che",
		Owner:     "alice@corp.internal",
		Source:    "ssh_shell",
	}); err != nil {
		t.Fatalf("RecordActivity on A: %v", err)
	}
	if _, err := ctrlA.RecordActivity(ActivityHeartbeat{
		Workspace: "ws-ghost",
		Namespace: "bob-che",
		Owner:     "bob@corp.internal",
	}); err != nil {
		t.Fatalf("RecordActivity ws-ghost: %v", err)
	}

	time.Sleep(140 * time.Millisecond)
	if got := len(ctrlB.Workspaces()); got != 2 {
		t.Fatalf("expected 2 synced workspaces on replica B, got %d", got)
	}

	// RemoveWorkspace purges deleted workspace across replicas (no ghost EXTERNAL row!)
	ctrlA.RemoveWorkspace("")
	ctrlA.RemoveWorkspace("ws-ghost")
	time.Sleep(140 * time.Millisecond)
	if list := ctrlB.Workspaces(); len(list) != 1 || list[0].Workspace != "ws-ha-1" {
		t.Fatalf("expected ws-ghost purged across HA replicas, got %+v", list)
	}

	// SetDefaults updates DefaultIdleTTL (10m) and DefaultMaxLifetime (2h) dynamically
	ctrlB.SetDefaults(10*time.Minute, 2*time.Hour)
	idle, maxLife := ctrlB.Defaults()
	if idle != 10*time.Minute || maxLife != 2*time.Hour {
		t.Fatalf("unexpected Defaults(): idle=%s max=%s", idle, maxLife)
	}

	// Advance 11m (>= new 10m idle TTL, < old 30m TTL) and run background Run(ctx) loop on leader B!
	advance(11 * time.Minute)
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		ctrlB.Run(runCtx)
		close(done)
	}()
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		ws := ctrlB.Workspaces()
		if len(ws) == 1 && ws[0].Stopped {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	<-done

	time.Sleep(140 * time.Millisecond)
	wsOnA := ctrlA.Workspaces()
	if len(wsOnA) != 1 || !wsOnA[0].Stopped || wsOnA[0].StopReason != "inactivity" {
		t.Fatalf("expected leader Sweep stop to propagate back to replica A, got %+v", wsOnA)
	}

	// Also test SetDefaults clearing MaxLifetime to 0 on an active workspace
	_, _ = ctrlA.RecordActivity(ActivityHeartbeat{Workspace: "ws-unlimited", Namespace: "alice-che", Actor: "alice@corp.internal"})
	ctrlA.SetDefaults(15*time.Minute, 0)
	ctrlA.RemoveWorkspace("alice-che/ws-unlimited")
	if changeCount.Load() == 0 {
		t.Fatalf("expected SetOnChange callback to fire")
	}
}

func TestLifecycle_HTTPHandlerCronPatchersAndDormancyEdges(t *testing.T) {
	auditLog, err := audit.NewLogger(audit.Config{})
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	defer auditLog.Close()

	dry := &DryRunPatcher{}
	if err := dry.StopWorkspace(context.Background(), "alice-che", "ws-1", "inactivity"); err != nil {
		t.Fatalf("DryRunPatcher.StopWorkspace: %v", err)
	}
	if err := dry.StartWorkspace(context.Background(), "alice-che", "ws-1", "cron"); err != nil {
		t.Fatalf("DryRunPatcher.StartWorkspace: %v", err)
	}

	if _, err := NewController(Config{}); err == nil {
		t.Fatalf("expected error when Patcher is nil")
	}
	ctrl, err := NewController(Config{
		DefaultMaxLifetime: -1,
		Patcher:            dry,
		Audit:              auditLog,
	})
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	h := ctrl.HTTPHandler()

	call := func(method, path, body string, hdrs map[string]string) *httptest.ResponseRecorder {
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, path, bytes.NewBufferString(body))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		for k, v := range hdrs {
			r.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}

	if rec := call(http.MethodGet, "/healthz", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("/healthz: %d", rec.Code)
	}
	if rec := call(http.MethodGet, "/readyz", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("/readyz: %d", rec.Code)
	}
	if rec := call(http.MethodGet, "/v1/activity", "", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /v1/activity expected 405, got %d", rec.Code)
	}
	if rec := call(http.MethodPost, "/v1/activity", "{bad", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON /v1/activity expected 400, got %d", rec.Code)
	}
	if rec := call(http.MethodPost, "/v1/activity", `{"workspace":""}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty workspace expected 400, got %d", rec.Code)
	}
	if rec := call(http.MethodPost, "/v1/activity", `{"workspace":"ws-a","namespace":"alice-che","actor":"alice@corp.internal"}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/activity alice: %d", rec.Code)
	}
	if rec := call(http.MethodPost, "/v1/activity", `{"workspace":"ws-b","namespace":"bob-che","actor":"bob@corp.internal"}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/activity bob: %d", rec.Code)
	}

	// RBAC filtering on GET /v1/workspaces
	if rec := call(http.MethodPost, "/v1/workspaces", "", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /v1/workspaces expected 405, got %d", rec.Code)
	}
	aliceWS := call(http.MethodGet, "/v1/workspaces", "", map[string]string{"X-Forwarded-User": "alice@corp.internal", "X-Che-Role": "user"})
	if aliceWS.Code != http.StatusOK || strings.Contains(aliceWS.Body.String(), "ws-b") || !strings.Contains(aliceWS.Body.String(), "ws-a") {
		t.Fatalf("expected non-admin /v1/workspaces filtered to ws-a, got %s", aliceWS.Body.String())
	}
	admWS := call(http.MethodGet, "/v1/workspaces", "", map[string]string{"X-Forwarded-Email": "alice@corp.internal", "X-Che-Role": "admin"})
	if admWS.Code != http.StatusOK || !strings.Contains(admWS.Body.String(), "ws-b") {
		t.Fatalf("expected admin /v1/workspaces to include ws-b, got %s", admWS.Body.String())
	}

	// /v1/schedules, /metrics, /v1/audit
	if rec := call(http.MethodDelete, "/v1/schedules", "", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE /v1/schedules expected 405, got %d", rec.Code)
	}
	if rec := call(http.MethodPost, "/v1/schedules", "{bad", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON /v1/schedules expected 400, got %d", rec.Code)
	}
	if rec := call(http.MethodPost, "/v1/schedules", `{"workspace":"ws-a","namespace":"alice-che","cron_expr":"bad"}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad cron /v1/schedules expected 400, got %d", rec.Code)
	}
	if rec := call(http.MethodPost, "/v1/schedules", `{"workspace":"ws-a","namespace":"alice-che","cron_expr":"*/15 8-18 1,15 * 1-5","enabled":true}`, nil); rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/schedules: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(http.MethodGet, "/v1/schedules", "", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ws-a") {
		t.Fatalf("GET /v1/schedules: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(http.MethodGet, "/metrics", "", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "che_lifecycle_workspaces_tracked 2") {
		t.Fatalf("GET /metrics: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(http.MethodGet, "/v1/audit", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/audit: %d", rec.Code)
	}

	// LoadSchedulesFile error paths
	if err := ctrl.LoadSchedulesFile(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatalf("expected error on missing schedules file")
	}
	badYAML := filepath.Join(t.TempDir(), "bad.yaml")
	_ = os.WriteFile(badYAML, []byte(":::bad"), 0o600)
	if err := ctrl.LoadSchedulesFile(badYAML); err == nil {
		t.Fatalf("expected error on malformed schedules YAML")
	}
	badSched := filepath.Join(t.TempDir(), "bad_sched.yaml")
	_ = os.WriteFile(badSched, []byte("schedules:\n  - workspace: ws\n    namespace: ns\n    cronExpr: \"99 * * * *\"\n"), 0o600)
	if err := ctrl.LoadSchedulesFile(badSched); err == nil {
		t.Fatalf("expected error on out-of-range cron schedule")
	}

	// Cron edge cases (Vixie DOM+DOW OR semantics, step on single start value "5/15", nil CronSpec, error branches)
	var nilSpec *CronSpec
	if nilSpec.Matches(time.Now()) {
		t.Fatalf("nil CronSpec must not match")
	}
	vixie, err := ParseCron("5/15 9 15 12 1")
	if err != nil {
		t.Fatalf("ParseCron vixie: %v", err)
	}
	// 2026-12-15 is a Tuesday (DOW=2), DOM=15 -> matches via DOM even though DOW!=1!
	if !vixie.Matches(time.Date(2026, 12, 15, 9, 20, 0, 0, time.UTC)) {
		t.Fatalf("expected restricted DOM+DOW Vixie OR match on DOM=15")
	}
	for _, badExpr := range []string{"* * *", ", * * * *", "*/0 * * * *", "1/2/3 * * * *", "5-2 * * * *", "a-5 * * * *", "1-b * * * *", "x * * * *"} {
		if _, err := ParseCron(badExpr); err == nil {
			t.Fatalf("expected ParseCron(%q) to fail", badExpr)
		}
	}

	// K8sWorkspacePatcher against httptest Kubernetes API server
	if _, err := NewK8sWorkspacePatcher("", "", nil); err == nil {
		t.Fatalf("expected error for empty K8s baseURL")
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if _, err := NewInClusterK8sPatcher(); err == nil {
		t.Fatalf("expected error when in-cluster env is unset")
	}
	var patchCount atomic.Int32
	k8sSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch || r.Header.Get("Authorization") != "Bearer rotated-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/fail-ws") {
			http.Error(w, "apiserver failure", http.StatusInternalServerError)
			return
		}
		patchCount.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"kind":"DevWorkspace"}`))
	}))
	defer k8sSrv.Close()

	tokFile := filepath.Join(t.TempDir(), "sa.token")
	_ = os.WriteFile(tokFile, []byte("rotated-tok\n"), 0o600)
	kp, err := NewK8sWorkspacePatcher(k8sSrv.URL, "", k8sSrv.Client())
	if err != nil {
		t.Fatalf("NewK8sWorkspacePatcher: %v", err)
	}
	kp.tokenFile = tokFile
	if err := kp.StopWorkspace(context.Background(), "alice-che", "ws-1", ""); err != nil {
		t.Fatalf("K8s StopWorkspace: %v", err)
	}
	if err := kp.StartWorkspace(context.Background(), "alice-che", "ws-1", ""); err != nil {
		t.Fatalf("K8s StartWorkspace: %v", err)
	}
	if err := kp.StartWorkspace(context.Background(), "", "ws-1", ""); err == nil {
		t.Fatalf("expected error on empty namespace")
	}
	if err := kp.StopWorkspace(context.Background(), "alice-che", "fail-ws", "idle"); err == nil {
		t.Fatalf("expected error on HTTP 500 from K8s API")
	}
	if patchCount.Load() != 2 {
		t.Fatalf("expected 2 successful K8s patches, got %d", patchCount.Load())
	}

	// DormancyReconciler setters & error branches
	if _, err := NewDormancyReconciler(DormancyConfig{}, nil, nil, nil); err == nil {
		t.Fatalf("expected error when DormancyActions is nil")
	}
	errAct := &errDormancyActions{}
	dr, err := NewDormancyReconciler(DormancyConfig{}, errAct, auditLog, nil)
	if err != nil {
		t.Fatalf("NewDormancyReconciler: %v", err)
	}
	dr.SetSnapshotBeforeDelete(true)
	dr.SetConfig(DormancyConfig{TimeTilDormant: time.Hour, DeleteGracePeriod: time.Hour, SnapshotBeforeDelete: true})
	if !dr.Config().SnapshotBeforeDelete || dr.Config().TimeTilDormant != time.Hour {
		t.Fatalf("unexpected DormancyConfig: %+v", dr.Config())
	}
	if err := dr.Evaluate(context.Background(), nil); err != nil {
		t.Fatalf("Evaluate(nil): %v", err)
	}
	errAct.failMark = true
	if err := dr.Evaluate(context.Background(), &DormancyRecord{Workspace: "w", Namespace: "n", LastActivityAt: time.Now().Add(-2 * time.Hour)}); err == nil {
		t.Fatalf("expected MarkDormant error")
	}
	past := time.Now().Add(-time.Minute)
	errAct.failMark = false
	errAct.failSnap = true
	if err := dr.Evaluate(context.Background(), &DormancyRecord{Workspace: "w", Namespace: "n", DormantSince: &past, DeletingAt: &past}); err == nil {
		t.Fatalf("expected CreatePowerStoreSnapshot error")
	}
	errAct.failSnap = false
	errAct.failDel = true
	if err := dr.Evaluate(context.Background(), &DormancyRecord{Workspace: "w", Namespace: "n", DormantSince: &past, DeletingAt: &past, SnapshotTaken: "s1"}); err == nil {
		t.Fatalf("expected DeleteWorkspace error")
	}
}

type errDormancyActions struct {
	failMark bool
	failSnap bool
	failDel  bool
}

func (e *errDormancyActions) MarkDormant(_ context.Context, _, _ string, _ time.Time) error {
	if e.failMark {
		return errors.New("mark failed")
	}
	return nil
}

func (e *errDormancyActions) CreatePowerStoreSnapshot(_ context.Context, _, _, _ string) error {
	if e.failSnap {
		return errors.New("snap failed")
	}
	return nil
}

func (e *errDormancyActions) DeleteWorkspace(_ context.Context, _, _ string) error {
	if e.failDel {
		return errors.New("delete failed")
	}
	return nil
}
