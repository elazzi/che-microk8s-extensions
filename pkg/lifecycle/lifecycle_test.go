// SPDX-License-Identifier: EPL-2.0

package lifecycle

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
)

type patchCall struct {
	Op        string
	Namespace string
	Name      string
	Reason    string
}

type fakePatcher struct {
	mu    sync.Mutex
	calls []patchCall
}

func (f *fakePatcher) StopWorkspace(_ context.Context, namespace, name, reason string) error {
	f.mu.Lock()
	f.calls = append(f.calls, patchCall{Op: "stop", Namespace: namespace, Name: name, Reason: reason})
	f.mu.Unlock()
	return nil
}

func (f *fakePatcher) StartWorkspace(_ context.Context, namespace, name, reason string) error {
	f.mu.Lock()
	f.calls = append(f.calls, patchCall{Op: "start", Namespace: namespace, Name: name, Reason: reason})
	f.mu.Unlock()
	return nil
}

func (f *fakePatcher) snapshot() []patchCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]patchCall(nil), f.calls...)
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func postActivity(t *testing.T, handler http.Handler, hb ActivityHeartbeat) WorkspaceState {
	t.Helper()
	raw, err := json.Marshal(hb)
	if err != nil {
		t.Fatalf("marshal heartbeat: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/activity", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/activity expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var st WorkspaceState
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode WorkspaceState: %v", err)
	}
	return st
}

func TestActivityHeartbeatsKeepAliveDebounceAndIdleAutostop(t *testing.T) {
	t.Parallel()

	clock := &fakeClock{now: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)}
	patcher := &fakePatcher{}
	auditLogger, err := audit.NewLogger(audit.Config{RingCapacity: 64})
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	defer auditLogger.Close()

	// IdleTTL = 20m -> 5% debounce window = 1m. MaxLifetime = 4h.
	ctrl, err := NewController(Config{
		DefaultIdleTTL:     20 * time.Minute,
		DefaultMaxLifetime: 4 * time.Hour,
		DebounceFraction:   0.05,
		Patcher:            patcher,
		Audit:              auditLogger,
		Clock:              clock.Now,
	})
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	handler := ctrl.HTTPHandler()

	// 1. Initial SSH activity heartbeat at 09:00.
	st0 := postActivity(t, handler, ActivityHeartbeat{
		Workspace: "orders-api",
		Namespace: "alice-che",
		Owner:     "alice@contoso.com",
		Source:    "ssh_shell",
	})
	if st0.ActivityBumps != 1 || st0.DebounceWindow != time.Minute {
		t.Fatalf("unexpected initial state: %+v", st0)
	}

	// 2. Heartbeat after 30s (within 5% = 1m debounce) should NOT churn LastActivityAt.
	clock.Advance(30 * time.Second)
	stDebounced := postActivity(t, handler, ActivityHeartbeat{
		Workspace: "orders-api",
		Namespace: "alice-che",
		Owner:     "alice@contoso.com",
		Source:    "ssh_exec",
	})
	if stDebounced.ActivityBumps != 1 {
		t.Fatalf("expected 5%% debounce to suppress bump at +30s, got bumps=%d", stDebounced.ActivityBumps)
	}

	// 3. Browser che-code activity tick at +15m keeps workspace alive!
	clock.Advance(14*time.Minute + 30*time.Second) // now 09:15
	stBrowser := postActivity(t, handler, ActivityHeartbeat{
		Workspace: "orders-api",
		Namespace: "alice-che",
		Owner:     "alice@contoso.com",
		Source:    "che_code_tick",
	})
	if stBrowser.ActivityBumps != 2 || !stBrowser.LastActivityAt.Equal(clock.Now()) {
		t.Fatalf("expected browser heartbeat at 09:15 to bump activity: %+v", stBrowser)
	}

	// Sweep at 09:25 (25m after start, but only 10m after browser activity) -> must stay alive!
	clock.Advance(10 * time.Minute) // now 09:25
	if err := ctrl.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep at 09:25: %v", err)
	}
	if len(patcher.snapshot()) != 0 {
		t.Fatalf("expected active workspace to remain running at 09:25, got calls: %+v", patcher.snapshot())
	}

	// 4. Periodic che-agent heartbeat with stale LastActivity=09:15 and ActiveConnections=0 at 09:35
	// (20m idle since 09:15) must NOT extend idle TTL!
	clock.Advance(10 * time.Minute) // now 09:35
	_ = postActivity(t, handler, ActivityHeartbeat{
		Workspace:         "orders-api",
		Namespace:         "alice-che",
		Owner:             "alice@contoso.com",
		Source:            "che_code_tick",
		LastActivity:      time.Date(2026, 12, 10, 9, 15, 0, 0, time.UTC),
		ActiveConnections: 0,
	})

	if err := ctrl.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep at 09:35: %v", err)
	}
	calls := patcher.snapshot()
	if len(calls) != 1 || calls[0].Op != "stop" || calls[0].Reason != "inactivity" || calls[0].Name != "orders-api" {
		t.Fatalf("expected 1 inactivity StopWorkspace call at 09:35, got %+v", calls)
	}

	evts := auditLogger.Recent(10, audit.Filter{Action: "workspace.autostop"})
	if len(evts) != 1 || evts[0].Reason != "inactivity" || evts[0].Actor != "alice@contoso.com" {
		t.Fatalf("expected workspace.autostop audit event for inactivity, got %+v", evts)
	}
}

func TestHardComplianceMaxDeadlineEnforcedDespiteActiveHeartbeats(t *testing.T) {
	t.Parallel()

	clock := &fakeClock{now: time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)}
	patcher := &fakePatcher{}
	auditLogger, err := audit.NewLogger(audit.Config{RingCapacity: 32})
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	defer auditLogger.Close()

	ctrl, err := NewController(Config{
		DefaultIdleTTL:     30 * time.Minute,
		DefaultMaxLifetime: 2 * time.Hour,
		Patcher:            patcher,
		Audit:              auditLogger,
		Clock:              clock.Now,
	})
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}

	// Keep sending fresh SSH heartbeats every 15 minutes for 2 hours.
	for i := 0; i < 8; i++ {
		if _, err := ctrl.RecordActivity(ActivityHeartbeat{
			Workspace:         "finance-ws",
			Namespace:         "bob-che",
			Actor:             "entra:bob@contoso.com",
			Source:            "ssh_port_forward",
			ActiveConnections: 1,
		}); err != nil {
			t.Fatalf("RecordActivity step %d: %v", i, err)
		}
		if err := ctrl.Sweep(context.Background()); err != nil {
			t.Fatalf("Sweep step %d: %v", i, err)
		}
		if len(patcher.snapshot()) != 0 {
			t.Fatalf("workspace should not stop before 2h MaxDeadline (step %d)", i)
		}
		clock.Advance(15 * time.Minute)
	}

	// At exactly +2h (10:00), hard compliance MaxDeadline MUST stop the workspace even with ActiveConnections=1!
	if err := ctrl.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep at MaxDeadline: %v", err)
	}
	calls := patcher.snapshot()
	if len(calls) != 1 || calls[0].Op != "stop" || calls[0].Reason != "max-deadline" {
		t.Fatalf("expected max-deadline stop call, got %+v", calls)
	}
	evts := auditLogger.Recent(10, audit.Filter{Action: "workspace.autostop", Outcome: "stopped"})
	if len(evts) != 1 || evts[0].Reason != "max-deadline" {
		t.Fatalf("expected max-deadline audit event, got %+v", evts)
	}
}

func TestK8sWorkspacePatcherSendsValidMergePatch(t *testing.T) {
	t.Parallel()

	var (
		gotMethod      string
		gotPath        string
		gotContentType string
		gotAuth        string
		gotBody        map[string]any
	)

	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotContentType = r.Header.Get("Content-Type")
		gotAuth = r.Header.Get("Authorization")
		bodyBytes, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(bodyBytes, &gotBody)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"patched"}`))
	}))
	defer apiServer.Close()

	patcher, err := NewK8sWorkspacePatcher(apiServer.URL, "sa-token-xyz", apiServer.Client())
	if err != nil {
		t.Fatalf("NewK8sWorkspacePatcher: %v", err)
	}

	if err := patcher.StopWorkspace(context.Background(), "alice-che", "orders-api", "inactivity"); err != nil {
		t.Fatalf("StopWorkspace: %v", err)
	}

	if gotMethod != http.MethodPatch {
		t.Fatalf("expected PATCH method, got %q", gotMethod)
	}
	if gotPath != "/apis/workspace.devfile.io/v1alpha2/namespaces/alice-che/devworkspaces/orders-api" {
		t.Fatalf("unexpected K8s API path %q", gotPath)
	}
	if gotContentType != "application/merge-patch+json" {
		t.Fatalf("unexpected Content-Type %q", gotContentType)
	}
	if gotAuth != "Bearer sa-token-xyz" {
		t.Fatalf("unexpected Authorization header %q", gotAuth)
	}

	specMap, _ := gotBody["spec"].(map[string]any)
	if started, ok := specMap["started"].(bool); !ok || started {
		t.Fatalf("expected spec.started=false, got %+v", gotBody)
	}
	metaMap, _ := gotBody["metadata"].(map[string]any)
	annMap, _ := metaMap["annotations"].(map[string]any)
	if annMap[AnnotationStoppedBy] != "inactivity" {
		t.Fatalf("expected %s=inactivity, got %+v", AnnotationStoppedBy, annMap)
	}
}

func TestCronAutostartScheduleTriggersOncePerMinute(t *testing.T) {
	t.Parallel()

	// 2026-12-10 is a Thursday (weekday=4). Schedule: 08:30 Mon-Fri ("30 8 * * 1-5").
	clock := &fakeClock{now: time.Date(2026, 12, 10, 8, 29, 0, 0, time.UTC)}
	patcher := &fakePatcher{}
	auditLogger, err := audit.NewLogger(audit.Config{RingCapacity: 32})
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	defer auditLogger.Close()

	ctrl, err := NewController(Config{
		Patcher: patcher,
		Audit:   auditLogger,
		Clock:   clock.Now,
	})
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}

	if err := ctrl.RegisterSchedule(AutostartSchedule{
		Workspace: "orders-api",
		Namespace: "alice-che",
		Actor:     "entra:alice@contoso.com",
		CronExpr:  "30 8 * * 1-5",
		Enabled:   true,
	}); err != nil {
		t.Fatalf("RegisterSchedule: %v", err)
	}

	// At 08:29 -> should NOT trigger.
	if err := ctrl.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep 08:29: %v", err)
	}
	if len(patcher.snapshot()) != 0 {
		t.Fatalf("expected no autostart at 08:29")
	}

	// At 08:30:00 -> triggers once.
	clock.Advance(time.Minute)
	if err := ctrl.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep 08:30:00: %v", err)
	}
	// Second sweep within same minute (08:30:30) -> must NOT duplicate trigger!
	clock.Advance(30 * time.Second)
	if err := ctrl.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep 08:30:30: %v", err)
	}

	calls := patcher.snapshot()
	if len(calls) != 1 || calls[0].Op != "start" || calls[0].Reason != "autostart-schedule" {
		t.Fatalf("expected exactly 1 autostart call, got %+v", calls)
	}
	evts := auditLogger.Recent(10, audit.Filter{Action: "workspace.autostart"})
	if len(evts) != 1 || evts[0].Outcome != "started" {
		t.Fatalf("expected 1 workspace.autostart audit event, got %+v", evts)
	}
}

func TestRecordActivity_CannotExtendMaxDeadlineBeyondStartedAtPlusMaxLifetime(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	ctrl, err := NewController(Config{
		DefaultIdleTTL:     30 * time.Minute,
		DefaultMaxLifetime: 2 * time.Hour,
		Patcher:            &fakePatcher{},
		Clock:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}

	farFuture := now.Add(99 * time.Hour)
	st0, err := ctrl.RecordActivity(ActivityHeartbeat{
		Workspace:   "ws-alice",
		Namespace:   "alice-che",
		Actor:       "alice@corp.internal",
		MaxDeadline: &farFuture,
	})
	if err != nil {
		t.Fatalf("RecordActivity initial: %v", err)
	}
	wantCap := now.Add(2 * time.Hour)
	if !st0.MaxDeadline.Equal(wantCap) {
		t.Fatalf("expected initial MaxDeadline clamped to %s, got %s", wantCap, st0.MaxDeadline)
	}

	evenLater := now.Add(200 * time.Hour)
	st1, err := ctrl.RecordActivity(ActivityHeartbeat{
		Workspace:   "ws-alice",
		Namespace:   "alice-che",
		MaxDeadline: &evenLater,
	})
	if err != nil || !st1.MaxDeadline.Equal(wantCap) {
		t.Fatalf("expected subsequent heartbeat unable to push MaxDeadline past %s, got %s", wantCap, st1.MaxDeadline)
	}
}
