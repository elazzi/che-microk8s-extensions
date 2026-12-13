// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
	"github.com/elazzi/che-microk8s-extensions/pkg/enterprise"
	"github.com/elazzi/che-microk8s-extensions/pkg/groups"
	"github.com/elazzi/che-microk8s-extensions/pkg/lifecycle"
	"github.com/elazzi/che-microk8s-extensions/pkg/policy"
	"github.com/elazzi/che-microk8s-extensions/pkg/quotas"
	"github.com/elazzi/che-microk8s-extensions/pkg/sshrelay"
	"github.com/elazzi/che-microk8s-extensions/pkg/store"
	"github.com/elazzi/che-microk8s-extensions/pkg/workspaces"
)

// TestInternalEndpoints_RequireInternalTokenAndRejectServiceAccounts proves /v1/internal/* and
// POST /v1/ssh-relay/report are satisfiable ONLY by X-Che-Internal-Token (never che_sa_* tokens).
func TestInternalEndpoints_RequireInternalTokenAndRejectServiceAccounts(t *testing.T) {
	app := newTestApp(t, newMemStore(t))
	_, saTok, err := app.entStore.CreateServiceAccount("root-ci", "platform-admin", 7)
	if err != nil {
		t.Fatal(err)
	}

	paths := []struct{ method, path string }{
		{http.MethodGet, "/v1/internal/runtime-policy"},
		{http.MethodGet, "/v1/internal/console-state/users"},
		{http.MethodPost, "/v1/ssh-relay/report"},
	}
	for _, p := range paths {
		if rec := call(t, app, p.method, p.path, nil, noInternalToken()); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without token: want 401, got %d", p.method, p.path, rec.Code)
		}
		if rec := call(t, app, p.method, p.path, nil, noInternalToken(), withHeader("Authorization", "Bearer "+saTok)); rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s with che_sa_ bearer: want 403, got %d", p.method, p.path, rec.Code)
		}
		if rec := call(t, app, p.method, p.path, nil, withHeader("X-Che-Internal-Token", saTok)); rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s with che_sa_ in internal header: want 403, got %d", p.method, p.path, rec.Code)
		}
		if rec := call(t, app, p.method, p.path, nil, withHeader("X-Che-Internal-Token", "wrong-token")); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s with wrong token: want 401, got %d", p.method, p.path, rec.Code)
		}
	}
	// Bearer-carried internal token is also accepted.
	rec := call(t, app, http.MethodGet, "/v1/internal/runtime-policy", nil, noInternalToken(), withHeader("Authorization", "Bearer "+testInternalToken))
	mustStatus(t, rec, http.StatusOK)

	// Fail closed when no internal token is configured at all.
	open := newTestApp(t, newMemStore(t), testAppOpts{cfg: func(c *lifecycleConfig) { c.InternalAPIToken = "" }})
	if rec := call(t, open, http.MethodGet, "/v1/internal/runtime-policy", nil, noInternalToken()); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 fail-closed without configured internal token, got %d", rec.Code)
	}
}

func TestConsoleState_PutGetDeleteAndValidation(t *testing.T) {
	app := newTestApp(t, newMemStore(t))
	const base = "/v1/internal/console-state/"

	mustStatus(t, call(t, app, http.MethodGet, base+"users", nil), http.StatusNotFound)
	mustStatus(t, call(t, app, http.MethodGet, base+"not-allowed", nil), http.StatusNotFound)
	mustStatus(t, call(t, app, http.MethodPut, base+"users", "not-json{"), http.StatusBadRequest)
	mustStatus(t, call(t, app, http.MethodPut, base+"users", ""), http.StatusBadRequest)
	mustStatus(t, call(t, app, http.MethodPost, base+"users", `{}`), http.StatusMethodNotAllowed)

	doc := `{"alice@corp.internal":{"hash":"x","groups":["local-devs"]}}`
	mustStatus(t, call(t, app, http.MethodPut, base+"users", doc), http.StatusOK)
	got := call(t, app, http.MethodGet, base+"users", nil)
	mustStatus(t, got, http.StatusOK)
	if strings.TrimSpace(got.Body.String()) != doc {
		t.Fatalf("console-state round trip mismatch: %q", got.Body.String())
	}

	// Stored under console:<key> in the shared datastore and visible to a sibling replica.
	var raw json.RawMessage
	if ok, err := app.haStore.LoadJSON("console:users", &raw); err != nil || !ok {
		t.Fatalf("expected console:users key in datastore, ok=%v err=%v", ok, err)
	}
	sibling := newTestApp(t, app.haStore, testAppOpts{cfg: func(c *lifecycleConfig) { c.ReplicaID = "che-lifecycle-2" }})
	mustStatus(t, call(t, sibling, http.MethodGet, base+"users", nil), http.StatusOK)

	// Oversized payloads are rejected.
	big := `"` + strings.Repeat("a", maxConsoleStateBytes+10) + `"`
	if rec := call(t, app, http.MethodPut, base+"saml_state", big); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", rec.Code)
	}

	mustStatus(t, call(t, app, http.MethodDelete, base+"users", nil), http.StatusOK)
	mustStatus(t, call(t, app, http.MethodGet, base+"users", nil), http.StatusNotFound)
	mustStatus(t, call(t, sibling, http.MethodGet, base+"users", nil), http.StatusNotFound)
}

// noDeleteStore embeds the store.Store interface so KeyDeleter is hidden (tombstone fallback).
type noDeleteStore struct{ store.Store }

func TestConsoleState_DeleteFallsBackToTombstoneWithoutKeyDeleter(t *testing.T) {
	app := newTestApp(t, noDeleteStore{Store: newMemStore(t)})
	const p = "/v1/internal/console-state/revoked_jtis"
	mustStatus(t, call(t, app, http.MethodPut, p, `{"revoked_jtis":{"a":9999999999}}`), http.StatusOK)
	mustStatus(t, call(t, app, http.MethodDelete, p, nil), http.StatusOK)
	mustStatus(t, call(t, app, http.MethodGet, p, nil), http.StatusNotFound)
}

func TestRuntimePolicy_ReflectsTemplatesCopilotGroupsAndDeploymentSettings(t *testing.T) {
	app := newTestApp(t, newMemStore(t))
	publishTemplate(t, app.templateReg, "restricted-go", "che-admins", "team-a")
	cop := true
	if _, err := app.groupStore.UpsertGroup("", groups.UpsertGroupInput{Name: "ai-team", CopilotEnabled: &cop, ExternalID: "oid-1234"}); err != nil {
		t.Fatal(err)
	}
	nocop := false
	if _, err := app.groupStore.UpsertGroup("", groups.UpsertGroupInput{Name: "no-ai", CopilotEnabled: &nocop}); err != nil {
		t.Fatal(err)
	}
	app.entStore.SetDeploymentSettings(enterprise.DeploymentSettings{CopilotEnterpriseHost: "corp.ghe.com", BlockThirdPartyAI: true})

	rec := call(t, app, http.MethodGet, "/v1/internal/runtime-policy", nil)
	mustStatus(t, rec, http.StatusOK)
	snap := decode[policy.RuntimePolicySnapshot](t, rec)

	var found bool
	for _, tp := range snap.Templates {
		if tp.TemplateName == "restricted-go" {
			found = true
			if len(tp.AllowedEntraGroups) != 2 || tp.CopilotPolicy != "group-required" {
				t.Fatalf("unexpected template spec: %+v", tp)
			}
		}
	}
	if !found {
		t.Fatalf("runtime policy missing published template: %+v", snap.Templates)
	}
	joined := strings.Join(snap.CopilotGroups, ",")
	if !strings.Contains(joined, "ai-team") || !strings.Contains(joined, "oid-1234") || strings.Contains(joined, "no-ai") {
		t.Fatalf("unexpected Copilot groups: %v", snap.CopilotGroups)
	}
	if snap.BlockThirdPartyAI == nil || !*snap.BlockThirdPartyAI || snap.CopilotEnterpriseHost != "corp.ghe.com" {
		t.Fatalf("deployment settings not propagated: %+v", snap)
	}
	if snap.DeploymentSettings == nil || snap.DeploymentSettings.CopilotEnterpriseHost != "corp.ghe.com" {
		t.Fatalf("deployment_settings missing: %+v", snap.DeploymentSettings)
	}
	mustStatus(t, call(t, app, http.MethodPost, "/v1/internal/runtime-policy", nil), http.StatusMethodNotAllowed)

	// The webhook-side store can consume exactly this payload.
	cfg := &policy.PolicyConfig{}
	store, err := policy.NewConfigStore(cfg)
	if err == nil {
		if aerr := store.ApplyRuntimePolicy(snap); aerr != nil {
			t.Fatalf("policy.ApplyRuntimePolicy rejected control-plane snapshot: %v", aerr)
		}
	}
}

func TestSSHRelayReportAggregationAcrossInstances(t *testing.T) {
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return now }
	advance := func(d time.Duration) { clockMu.Lock(); now = now.Add(d); clockMu.Unlock() }

	app := newTestApp(t, newMemStore(t), testAppOpts{deps: func(d *lifecycleDeps) { d.Clock = clock }})

	post := func(rep sshrelay.RelayStatsReport) *httptest.ResponseRecorder {
		return call(t, app, http.MethodPost, "/v1/ssh-relay/report", rep)
	}
	mustStatus(t, post(sshrelay.RelayStatsReport{InstanceID: "che-ssh-relay-1", ActiveConnections: 2, TotalConnections: 10, BytesIn: 1000, BytesOut: 2000, EndpointsCount: 5}), http.StatusOK)
	mustStatus(t, post(sshrelay.RelayStatsReport{InstanceID: "che-ssh-relay-2", ActiveConnections: 1, TotalConnections: 4, BytesIn: 500, BytesOut: 700, EndpointsCount: 9}), http.StatusOK)

	stats := decode[relayAggregate](t, call(t, app, http.MethodGet, "/v1/ssh-relay/stats", nil, asAdmin()))
	if stats.Instances != 2 || stats.ActiveSessions != 3 || stats.TotalSessions != 14 || stats.TotalBytesIn != 1500 || stats.TotalBytesOut != 2700 || stats.EndpointsCount != 9 {
		t.Fatalf("unexpected aggregated stats: %+v", stats)
	}
	if stats.BufferSizeKiB != 64 || !stats.TCPNoDelay || len(stats.InstanceIDs) != 2 {
		t.Fatalf("expected transport metadata in aggregate: %+v", stats)
	}

	// Instance 1 re-reports (replaces, never double counts); instance 2 goes silent past the 60s window.
	advance(45 * time.Second)
	mustStatus(t, post(sshrelay.RelayStatsReport{InstanceID: "che-ssh-relay-1", ActiveConnections: 7, TotalConnections: 20, BytesIn: 1, BytesOut: 2, EndpointsCount: 5}), http.StatusOK)
	advance(30 * time.Second)
	stats = decode[relayAggregate](t, call(t, app, http.MethodGet, "/v1/ssh-relay/stats", nil, asAdmin()))
	if stats.Instances != 1 || stats.ActiveSessions != 7 || stats.TotalSessions != 20 {
		t.Fatalf("expected only the fresh instance within the 60s window: %+v", stats)
	}

	// The bootstrap payload carries the very same aggregate for admins only.
	boot := decode[map[string]json.RawMessage](t, call(t, app, http.MethodGet, "/v1/bootstrap", nil, asAdmin()))
	var bootRelay relayAggregate
	if err := json.Unmarshal(boot["relay_stats"], &bootRelay); err != nil || bootRelay.ActiveSessions != 7 {
		t.Fatalf("bootstrap relay_stats mismatch: %v %+v", err, bootRelay)
	}
	userBoot := decode[map[string]json.RawMessage](t, call(t, app, http.MethodGet, "/v1/bootstrap", nil, asUser("dev@corp.internal")))
	if _, leaked := userBoot["relay_stats"]; leaked {
		t.Fatal("non-admin bootstrap must not expose relay_stats")
	}

	// Validation.
	mustStatus(t, call(t, app, http.MethodPost, "/v1/ssh-relay/report", `{"instance_id":""}`), http.StatusBadRequest)
	mustStatus(t, call(t, app, http.MethodPost, "/v1/ssh-relay/report", `garbage`), http.StatusBadRequest)
	mustStatus(t, post(sshrelay.RelayStatsReport{InstanceID: "neg", ActiveConnections: -1}), http.StatusBadRequest)
	mustStatus(t, call(t, app, http.MethodGet, "/v1/ssh-relay/report", nil), http.StatusMethodNotAllowed)
	mustStatus(t, call(t, app, http.MethodPost, "/v1/ssh-relay/stats", `{}`, asAdmin()), http.StatusMethodNotAllowed)
}

func TestSSHRelayReport_ConcurrentReportersNeverLoseInstances(t *testing.T) {
	app := newTestApp(t, newMemStore(t))
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rec := call(t, app, http.MethodPost, "/v1/ssh-relay/report", sshrelay.RelayStatsReport{
				InstanceID: fmt.Sprintf("relay-%02d", i), ActiveConnections: 1, TotalConnections: 1,
			})
			if rec.Code != http.StatusOK {
				t.Errorf("report %d -> %d", i, rec.Code)
			}
		}(i)
	}
	wg.Wait()
	stats := app.aggregateRelayStats()
	if stats.Instances != 12 || stats.ActiveSessions != 12 {
		t.Fatalf("lost relay instance reports under concurrency: %+v", stats)
	}
}

func TestHAStatusAndLeaderLoop(t *testing.T) {
	st := newMemStore(t)
	a := newTestApp(t, st, testAppOpts{cfg: func(c *lifecycleConfig) { c.ReplicaID = "che-lifecycle-A" }})
	b := newTestApp(t, st, testAppOpts{cfg: func(c *lifecycleConfig) { c.ReplicaID = "che-lifecycle-B" }})

	ctxA, cancelA := context.WithCancel(context.Background())
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelB()
	doneA := make(chan struct{})
	go func() { a.Run(ctxA); close(doneA) }()

	eventually(t, 3*time.Second, "replica A leads", a.IsLeader)
	go b.Run(ctxB)
	time.Sleep(200 * time.Millisecond)
	if b.IsLeader() {
		t.Fatal("replica B must not lead while A holds the lease")
	}

	ha := decode[map[string]any](t, call(t, b, http.MethodGet, "/v1/ha/status", nil))
	if ha["leader_id"] != "che-lifecycle-A" || ha["replica_id"] != "che-lifecycle-B" || ha["is_leader"] != false || ha["database_mode"] != st.Mode() {
		t.Fatalf("unexpected HA status from standby: %+v", ha)
	}
	rec := call(t, a, http.MethodGet, "/v1/ha/status", nil)
	if rec.Header().Get("X-Che-Lifecycle-Replica") != "che-lifecycle-A" || rec.Header().Get("X-Che-Lifecycle-Leader") != "che-lifecycle-A" {
		t.Fatalf("missing HA headers: %v", rec.Header())
	}

	// Leader stops renewing -> standby takes over once the lease TTL expires.
	cancelA()
	<-doneA
	eventually(t, 5*time.Second, "replica B takes over leadership", b.IsLeader)
	ha = decode[map[string]any](t, call(t, b, http.MethodGet, "/v1/ha/status", nil))
	if ha["leader_id"] != "che-lifecycle-B" || ha["is_leader"] != true {
		t.Fatalf("expected B as leader after failover: %+v", ha)
	}
}

func TestEventsStream_CrossReplicaHASyncDeliversDeltas(t *testing.T) {
	st := newMemStore(t)
	a := newTestApp(t, st, testAppOpts{cfg: func(c *lifecycleConfig) { c.ReplicaID = "A" }})
	b := newTestApp(t, st, testAppOpts{cfg: func(c *lifecycleConfig) { c.ReplicaID = "B" }})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	go b.Run(ctx)

	srv := httptest.NewServer(b)
	defer srv.Close()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/events/stream", nil)
	req.Header.Set("X-Che-Internal-Token", testInternalToken)
	req.Header.Set("X-Che-Role", "admin")
	req.Header.Set("X-Forwarded-Email", "admin@corp.internal")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("unexpected SSE response: %d %v", resp.StatusCode, resp.Header)
	}

	// Mutate via replica A; replica B's subscribers must receive an ha.sync delta for "templates".
	time.Sleep(120 * time.Millisecond)
	publishTemplate(t, a.templateReg, "sse-visible", "che-admins")
	found := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			line := sc.Text()
			if strings.Contains(line, "templates") && strings.Contains(line, "ha.sync") {
				found <- line
				return
			}
		}
	}()
	select {
	case <-found:
	case <-time.After(5 * time.Second):
		t.Fatal("replica B SSE stream never received the cross-replica templates ha.sync delta")
	}
	if n := decode[map[string]any](t, call(t, b, http.MethodGet, "/v1/ha/status", nil))["sse_subscribers"]; n == nil {
		t.Fatal("ha status must report sse_subscribers")
	}
}

func TestBootstrap_RBACScopesWorkspacesTemplatesAndAdminOnlyFields(t *testing.T) {
	app := newTestApp(t, newMemStore(t))
	publishTemplate(t, app.templateReg, "public-tpl")
	publishTemplate(t, app.templateReg, "team-a-only", "team-a")
	if _, err := app.groupStore.UpsertGroup("", groups.UpsertGroupInput{Name: "team-a", Members: []groups.Member{{Email: "alice@corp.internal", Role: groups.RoleMember}}}); err != nil {
		t.Fatal(err)
	}
	for _, owner := range []string{"alice@corp.internal", "bob@corp.internal"} {
		if _, err := app.ctrl.RecordActivity(lifecycle.ActivityHeartbeat{Workspace: "ws-" + strings.Split(owner, "@")[0], Namespace: "ns", Actor: owner}); err != nil {
			t.Fatal(err)
		}
	}

	type boot struct {
		Workspaces struct {
			Workspaces []lifecycle.WorkspaceState `json:"workspaces"`
		} `json:"workspaces"`
		Templates  []map[string]any `json:"templates"`
		Quotas     json.RawMessage  `json:"quotas"`
		UserQuotas json.RawMessage  `json:"user_quotas"`
		Prebuilds  json.RawMessage  `json:"prebuilds"`
		Groups     []map[string]any `json:"groups"`
	}
	tplNames := func(b boot) []string {
		var out []string
		for _, tp := range b.Templates {
			out = append(out, fmt.Sprint(tp["template_name"]))
		}
		return out
	}

	admin := decode[boot](t, call(t, app, http.MethodGet, "/v1/bootstrap", nil, asAdmin()))
	if len(admin.Workspaces.Workspaces) != 2 || len(admin.Templates) != 2 || admin.Quotas == nil || admin.UserQuotas == nil || admin.Prebuilds == nil {
		t.Fatalf("admin bootstrap must expose everything: %+v", admin)
	}

	alice := decode[boot](t, call(t, app, http.MethodGet, "/v1/bootstrap", nil, asUser("alice@corp.internal", "team-a")))
	if len(alice.Workspaces.Workspaces) != 1 || alice.Workspaces.Workspaces[0].Actor != "alice@corp.internal" {
		t.Fatalf("alice must only see her workspace: %+v", alice.Workspaces.Workspaces)
	}
	if got := strings.Join(tplNames(alice), ","); !strings.Contains(got, "team-a-only") || !strings.Contains(got, "public-tpl") {
		t.Fatalf("alice (team-a) expected both templates, got %s", got)
	}
	if alice.Quotas != nil || alice.UserQuotas != nil || alice.Prebuilds != nil {
		t.Fatalf("non-admin bootstrap leaked admin-only sections: %+v", alice)
	}

	bob := decode[boot](t, call(t, app, http.MethodGet, "/v1/bootstrap", nil, asUser("bob@corp.internal")))
	if got := strings.Join(tplNames(bob), ","); strings.Contains(got, "team-a-only") {
		t.Fatalf("bob must not see team-a-only template, got %s", got)
	}
	if len(bob.Workspaces.Workspaces) != 1 || bob.Workspaces.Workspaces[0].Actor != "bob@corp.internal" {
		t.Fatalf("bob must only see his workspace: %+v", bob.Workspaces.Workspaces)
	}

	anon := decode[boot](t, call(t, app, http.MethodGet, "/v1/bootstrap", nil, withHeader("X-Che-Role", "user")))
	if len(anon.Workspaces.Workspaces) != 0 {
		t.Fatalf("anonymous caller must see no workspaces: %+v", anon.Workspaces.Workspaces)
	}
	mustStatus(t, call(t, app, http.MethodPost, "/v1/bootstrap", `{}`), http.StatusMethodNotAllowed)
}

func TestGroupModalHooks_AllowedTemplatesQuotaAndQuotaDelete(t *testing.T) {
	app := newTestApp(t, newMemStore(t))
	publishTemplate(t, app.templateReg, "regulated", "che-admins")
	publishTemplate(t, app.templateReg, "open-tpl") // public: never narrowed
	publishTemplate(t, app.templateReg, "solo", "team-x")

	grp, err := app.groupStore.UpsertGroup("", groups.UpsertGroupInput{
		Name: "team-x", HasTemplates: true, AllowedTemplates: []string{"regulated", "open-tpl"},
		Quota: &groups.QuotaPolicySpec{MaxWorkspaces: 3, MaxCPU: 8, MaxMemoryGiB: 16, MaxStorageGiB: 60},
	})
	if err != nil {
		t.Fatal(err)
	}
	groupsOf := func(name string) []string {
		for _, tv := range app.templateReg.ListTemplates() {
			if tv.TemplateName == name {
				return tv.AllowedEntraGroups
			}
		}
		return nil
	}
	if got := strings.Join(groupsOf("regulated"), ","); !strings.Contains(got, "team-x") || !strings.Contains(got, "che-admins") {
		t.Fatalf("regulated template must now authorize team-x (in place): %s", got)
	}
	if got := groupsOf("open-tpl"); len(got) != 0 {
		t.Fatalf("public template must stay public: %v", got)
	}
	// "solo" was granted to team-x but the group no longer lists it -> revoked, never widened to public.
	if got := groupsOf("solo"); len(got) != 1 || got[0] != "che-admins" {
		t.Fatalf("revoking the last group must fall back to che-admins, got %v", got)
	}
	foundQuota := func(name string) bool {
		for _, q := range app.quotaMgr.ListQuotas() {
			if strings.EqualFold(q.EntraGroup, name) {
				return true
			}
		}
		return false
	}
	if !foundQuota(grp.ID) {
		t.Fatalf("group quota missing after upsert: %+v", app.quotaMgr.ListQuotas())
	}

	// Unchecking the quota in the Group Modal deletes enforcement.
	if _, err := app.groupStore.UpsertGroup(grp.ID, groups.UpsertGroupInput{Name: "team-x", DeleteQuota: true}); err != nil {
		t.Fatal(err)
	}
	if foundQuota(grp.ID) || foundQuota("team-x") {
		t.Fatalf("group quota must be deleted when disabled: %+v", app.quotaMgr.ListQuotas())
	}

	// Unchecking a template removes the group from that restricted template (keeping other groups).
	if _, err := app.groupStore.UpsertGroup(grp.ID, groups.UpsertGroupInput{Name: "team-x", HasTemplates: true, AllowedTemplates: []string{}}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(groupsOf("regulated"), ","); strings.Contains(got, "team-x") || !strings.Contains(got, "che-admins") {
		t.Fatalf("expected team-x removed while che-admins kept: %s", got)
	}
}

func TestQuotaChange_SyncsKubernetesResourceQuotaImmediately(t *testing.T) {
	k8s := &fakeK8s{}
	app := newTestApp(t, newMemStore(t), testAppOpts{deps: func(d *lifecycleDeps) { d.K8sStorage = k8s }})

	mustStatus(t, call(t, app, http.MethodPost, "/v1/quotas/users", quotas.UserQuota{
		UserUPN: "carol@corp.internal", MaxWorkspaces: 3, MaxCPU: 8, MaxMemoryGiB: 16, MaxStorageGiB: 50,
	}, asAdmin()), http.StatusCreated)
	eventually(t, 3*time.Second, "user quota triggers ResourceQuota sync", func() bool {
		for _, o := range k8s.syncedOwners() {
			if o == "carol@corp.internal" {
				return true
			}
		}
		return false
	})

	if _, err := app.groupStore.UpsertGroup("", groups.UpsertGroupInput{
		Name: "payments", Members: []groups.Member{{Email: "dave@corp.internal"}, {Email: "erin@corp.internal"}},
		Quota: &groups.QuotaPolicySpec{MaxWorkspaces: 2, MaxCPU: 4, MaxMemoryGiB: 8, MaxStorageGiB: 20},
	}); err != nil {
		t.Fatal(err)
	}
	eventually(t, 3*time.Second, "group quota syncs every member namespace", func() bool {
		seen := strings.Join(k8s.syncedOwners(), ",")
		return strings.Contains(seen, "dave@corp.internal") && strings.Contains(seen, "erin@corp.internal")
	})
}

func createWorkspace(t *testing.T, app *lifecycleApp, name, tpl, owner string, groupsHdr ...string) *httptest.ResponseRecorder {
	t.Helper()
	return call(t, app, http.MethodPost, "/v1/ws", workspaces.CreateRequest{Name: name, TemplateName: tpl, Preset: "small"}, asUser(owner, groupsHdr...))
}

func TestWorkspaceLifecycle_DeleteRemovesGhostHeartbeatAndRecordsInsights(t *testing.T) {
	st := newMemStore(t)
	a := newTestApp(t, st, testAppOpts{cfg: func(c *lifecycleConfig) { c.ReplicaID = "A" }})
	b := newTestApp(t, st, testAppOpts{cfg: func(c *lifecycleConfig) { c.ReplicaID = "B" }})
	publishTemplate(t, a.templateReg, "go-svc", "local-devs")

	rec := createWorkspace(t, a, "ghost-ws", "go-svc", "alice@corp.internal", "local-devs")
	mustStatus(t, rec, http.StatusCreated)
	created := decode[workspaces.Workspace](t, rec)
	if created.UID < 100000 || created.Namespace == "" {
		t.Fatalf("expected deterministic kernel uid + namespace: %+v", created)
	}

	// Live activity sample was recorded automatically (Insights KPIs increment).
	if got := a.insightStore.Summarize(); got.TotalSamples < 1 || got.UniqueActiveUsers < 1 {
		t.Fatalf("expected insights sample from workspace Create: %+v", got)
	}
	// ... and is visible from the sibling replica via the shared datastore.
	eventually(t, 2*time.Second, "sibling replica sees insights", func() bool { return b.insightStore.Summarize().TotalSamples >= 1 })

	// Heartbeat arrives on replica B; the workspace is visible on A (shared lifecycle_state).
	mustStatus(t, call(t, b, http.MethodPost, "/v1/activity", lifecycle.ActivityHeartbeat{Workspace: created.Name, Namespace: created.Namespace, Actor: "alice@corp.internal"}), http.StatusOK)
	eventually(t, 2*time.Second, "heartbeat visible cluster-wide", func() bool {
		for _, w := range a.ctrl.Workspaces() {
			if w.Workspace == created.Name {
				return true
			}
		}
		return false
	})

	// A stop/start cycle also works (workspaces.Start path) and records another sample.
	mustStatus(t, call(t, a, http.MethodPost, "/v1/ws/"+created.Name+"/stop", nil, asUser("alice@corp.internal")), http.StatusOK)
	mustStatus(t, call(t, b, http.MethodPost, "/v1/ws/"+created.Name+"/start", nil, asUser("alice@corp.internal", "local-devs")), http.StatusOK)

	mustStatus(t, call(t, b, http.MethodDelete, "/v1/ws/"+created.Name, nil, asUser("alice@corp.internal")), http.StatusOK)
	for _, app := range []*lifecycleApp{a, b} {
		eventually(t, 2*time.Second, "no ghost EXTERNAL heartbeat row remains", func() bool {
			for _, w := range app.ctrl.Workspaces() {
				if w.Workspace == created.Name {
					return false
				}
			}
			return true
		})
		eventually(t, 2*time.Second, "workspace record gone on every replica", func() bool {
			_, ok := app.wsMgr.Get(created.Name)
			return !ok
		})
	}
}

func TestDeploymentSettings_ActuateIdleTTLStorageAndSCIMLiveAcrossReplicas(t *testing.T) {
	st := newMemStore(t)
	a := newTestApp(t, st, testAppOpts{cfg: func(c *lifecycleConfig) { c.ReplicaID = "A" }})
	b := newTestApp(t, st, testAppOpts{cfg: func(c *lifecycleConfig) { c.ReplicaID = "B" }})

	scimGet := func(app *lifecycleApp) int {
		return call(t, app, http.MethodGet, "/scim/v2/Users", nil, noInternalToken(), withHeader("Authorization", "Bearer scim-secret")).Code
	}
	if code := scimGet(a); code == http.StatusServiceUnavailable {
		t.Fatalf("SCIM must stay enabled until an admin explicitly configures Deployment Settings, got %d", code)
	}

	put := map[string]any{
		"default_idle_ttl": "45m", "hard_max_deadline": "10h", "scim_enabled": false,
		"powerstore_storage_class": "powerstore-nvme", "powerstore_snap_class": "ps-snap",
		"dormancy_pre_delete_snapshot": true, "block_third_party_ai": true,
	}
	mustStatus(t, call(t, a, http.MethodPut, "/v1/deployment-settings", put, asAdmin()), http.StatusOK)

	idleOf := func(app *lifecycleApp, ws string) time.Duration {
		state, err := app.ctrl.RecordActivity(lifecycle.ActivityHeartbeat{Workspace: ws, Namespace: "ns", Actor: "u@corp.internal"})
		if err != nil {
			t.Fatal(err)
		}
		return state.IdleTTL
	}
	if got := idleOf(a, "idle-a"); got != 45*time.Minute {
		t.Fatalf("replica A must apply idle TTL immediately, got %s", got)
	}
	eventually(t, 3*time.Second, "replica B syncs Deployment Settings from the datastore", func() bool {
		b.syncSettingsOnce()
		return idleOf(b, "idle-b-"+fmt.Sprint(time.Now().UnixNano())) == 45*time.Minute
	})

	// Storage class resolved live by the workspace manager (non-empty setting wins).
	if sc, snap := a.entStore.GetDeploymentSettings().PowerStoreStorageClass, a.entStore.GetDeploymentSettings().PowerStoreSnapClass; sc != "powerstore-nvme" || snap != "ps-snap" {
		t.Fatalf("settings not persisted: %q %q", sc, snap)
	}
	// SCIM disabled by the admin -> 503 on every replica; dormancy snapshot toggled live.
	eventually(t, 3*time.Second, "SCIM disabled cluster-wide", func() bool {
		return scimGet(a) == http.StatusServiceUnavailable && scimGet(b) == http.StatusServiceUnavailable
	})
	if !a.dormancy.Config().SnapshotBeforeDelete {
		t.Fatal("dormancy pre-delete snapshot flag not actuated")
	}

	// Re-enabling SCIM takes effect immediately.
	put["scim_enabled"] = true
	mustStatus(t, call(t, a, http.MethodPut, "/v1/deployment-settings", put, asAdmin()), http.StatusOK)
	if code := scimGet(a); code == http.StatusServiceUnavailable {
		t.Fatalf("SCIM must be enabled again, got %d", code)
	}

	// Sibling-driven change is picked up by the polling syncer (no callback on this replica).
	b.entStore.SetDeploymentSettings(enterprise.DeploymentSettings{DefaultIdleTTL: "50m", SCIMEnabled: true})
	eventually(t, 3*time.Second, "A re-applies settings written by B", func() bool {
		a.syncSettingsOnce()
		return idleOf(a, "idle-poll-"+fmt.Sprint(time.Now().UnixNano())) == 50*time.Minute
	})
	if a.syncSettingsOnce() {
		t.Fatal("syncSettingsOnce must be a no-op when nothing changed")
	}
}

func TestSCIMGroupSync_CreatesUpdatesProtectsAndDeletes(t *testing.T) {
	app := newTestApp(t, newMemStore(t))

	app.syncSCIMGroup("payments-eng", "payments-eng", []string{"a@corp.internal", "b@corp.internal"})
	g, ok := app.groupStore.Get("payments-eng")
	if !ok || g.Source != "scim" || g.MemberCount != 2 {
		t.Fatalf("expected scim-sourced group with 2 members: %+v ok=%v", g, ok)
	}
	// Replace semantics for SCIM-managed groups.
	app.syncSCIMGroup("payments-eng", "payments-eng", []string{"c@corp.internal"})
	g, _ = app.groupStore.Get("payments-eng")
	if g.MemberCount != 1 || g.Members[0].Email != "c@corp.internal" {
		t.Fatalf("SCIM membership must replace: %+v", g.Members)
	}

	// A local group with the same name only gains members and keeps its source.
	if _, err := app.groupStore.UpsertGroup("", groups.UpsertGroupInput{Name: "local-devs", Source: "local", Members: []groups.Member{{Email: "keep@corp.internal"}}}); err != nil {
		t.Fatal(err)
	}
	app.syncSCIMGroup("local-devs", "local-devs", []string{"scim-user@corp.internal"})
	lg, _ := app.groupStore.Get("local-devs")
	if lg.Source != "local" || lg.MemberCount != 2 {
		t.Fatalf("local group must keep source and gain SCIM member additively: %+v", lg)
	}
	app.syncSCIMGroup("local-devs", "", nil) // SCIM delete never deletes a non-SCIM group
	if _, ok := app.groupStore.Get("local-devs"); !ok {
		t.Fatal("non-SCIM group must survive a SCIM delete event")
	}

	// The privileged system group is never altered by SCIM.
	before, _ := app.groupStore.Get("che-admins")
	app.syncSCIMGroup("che-admins", "che-admins", []string{"evil@corp.internal"})
	after, _ := app.groupStore.Get("che-admins")
	if after.MemberCount != before.MemberCount {
		t.Fatal("SCIM must not modify che-admins")
	}
	app.syncSCIMGroup("", "", nil)

	app.syncSCIMGroup("payments-eng", "", nil)
	if _, ok := app.groupStore.Get("payments-eng"); ok {
		t.Fatal("SCIM delete must remove the SCIM-sourced group")
	}

	// End to end through the SCIM HTTP API.
	body := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"scim-http-team","members":[]}`
	rec := call(t, app, http.MethodPost, "/scim/v2/Groups", body, noInternalToken(), withHeader("Authorization", "Bearer scim-secret"), withHeader("Content-Type", "application/scim+json"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("SCIM group create: %d %s", rec.Code, rec.Body.String())
	}
	if g, ok := app.groupStore.Get("scim-http-team"); !ok || g.Source != "scim" {
		t.Fatalf("SCIM HTTP group not mirrored into directory: %+v ok=%v", g, ok)
	}
}

func TestAudit_PostgresBackedSinkSharedAcrossReplicas(t *testing.T) {
	st := newMemStore(t)
	a := newTestApp(t, st, testAppOpts{cfg: func(c *lifecycleConfig) { c.ReplicaID = "A" }})
	b := newTestApp(t, st, testAppOpts{cfg: func(c *lifecycleConfig) { c.ReplicaID = "B" }})

	if err := a.auditLog.Record(audit.Event{Action: "auth.login.success", Actor: "alice@corp.internal", Outcome: "allowed"}); err != nil {
		t.Fatal(err)
	}
	// Console-style POST /v1/audit lands on replica B and must be visible from A.
	rec := call(t, b, http.MethodPost, "/v1/audit", map[string]any{"action": "auth.login.failed", "actor": "mallory", "outcome": "denied"}, asAdmin())
	if rec.Code >= 300 {
		t.Fatalf("POST /v1/audit -> %d %s", rec.Code, rec.Body.String())
	}
	for _, app := range []*lifecycleApp{a, b} {
		var doc struct {
			Events []audit.Event `json:"events"`
		}
		got := call(t, app, http.MethodGet, "/v1/audit?limit=50", nil, asAdmin())
		mustStatus(t, got, http.StatusOK)
		doc = decode[struct {
			Events []audit.Event `json:"events"`
		}](t, got)
		actions := map[string]bool{}
		for _, e := range doc.Events {
			actions[e.Action] = true
		}
		if !actions["auth.login.success"] || !actions["auth.login.failed"] {
			t.Fatalf("replica %s audit view missing cross-replica events: %+v", app.cfg.ReplicaID, actions)
		}
	}
}

func TestSettingsHelpers(t *testing.T) {
	if got := selfURL("0.0.0.0:18090", false); got != "http://127.0.0.1:18090" {
		t.Fatalf("selfURL wildcard: %s", got)
	}
	if got := selfURL("10.0.0.5:8443", true); got != "https://10.0.0.5:8443" {
		t.Fatalf("selfURL tls: %s", got)
	}
	if got := selfURL("garbage", false); got != "http://127.0.0.1:8090" {
		t.Fatalf("selfURL fallback: %s", got)
	}
	if hasConfiguredSettings(enterprise.DeploymentSettings{}) || !hasConfiguredSettings(enterprise.DeploymentSettings{SSHCertTTL: "8h"}) {
		t.Fatal("hasConfiguredSettings mismatch")
	}
	if parseSettingDuration("30m") != 30*time.Minute || parseSettingDuration("junk") != 0 || parseSettingDuration("-5m") != 0 {
		t.Fatal("parseSettingDuration mismatch")
	}
	if derefTTL(lifecycleConfig{CheckInterval: time.Second}) != 6*time.Second || derefTTL(lifecycleConfig{CheckInterval: time.Minute}) != 2*time.Minute || derefTTL(lifecycleConfig{LeaseTTL: time.Second}) != time.Second {
		t.Fatal("derefTTL mismatch")
	}
}

func TestRuntimePolicyAndBootstrap_SSHDeploymentSettings(t *testing.T) {
	app := newTestApp(t, newMemStore(t))

	// Update DeploymentSettings with the 3 SSH settings.
	updated := app.entStore.GetDeploymentSettings()
	updated.SSHCertTTL = "8h"
	updated.RoutableIPv4CIDR = "10.50.0.0/16"
	updated.SSHRelayDefault = true
	rec := call(t, app, http.MethodPut, "/v1/deployment-settings", updated, asAdmin())
	mustStatus(t, rec, http.StatusOK)

	// Verify GET /v1/internal/runtime-policy exports all 3 fields top-level and under deployment_settings.
	rpRec := call(t, app, http.MethodGet, "/v1/internal/runtime-policy", nil, asAdmin())
	mustStatus(t, rpRec, http.StatusOK)
	var snap policy.RuntimePolicySnapshot
	if err := json.Unmarshal(rpRec.Body.Bytes(), &snap); err != nil {
		t.Fatalf("decode runtime policy: %v", err)
	}
	if snap.SSHCertTTL != "8h" || snap.RoutableIPv4CIDR != "10.50.0.0/16" || snap.SSHRelayDefault == nil || !*snap.SSHRelayDefault {
		t.Fatalf("unexpected top-level SSH fields in runtime policy: %+v", snap)
	}
	if snap.DeploymentSettings == nil ||
		snap.DeploymentSettings.SSHCertTTL != "8h" ||
		snap.DeploymentSettings.RoutableIPv4CIDR != "10.50.0.0/16" ||
		snap.DeploymentSettings.SSHRelayDefault == nil || !*snap.DeploymentSettings.SSHRelayDefault {
		t.Fatalf("unexpected deployment_settings SSH fields in runtime policy: %+v", snap.DeploymentSettings)
	}

	// Verify GET /v1/bootstrap surfaces ssh_relay_default=true for both admin and non-admin callers.
	for _, opts := range [][]reqOpt{{asAdmin()}, {asUser("alice@corp.internal", "")}} {
		bRec := call(t, app, http.MethodGet, "/v1/bootstrap", nil, opts...)
		mustStatus(t, bRec, http.StatusOK)
		var boot map[string]any
		if err := json.Unmarshal(bRec.Body.Bytes(), &boot); err != nil {
			t.Fatalf("decode bootstrap: %v", err)
		}
		if boot["ssh_relay_default"] != true {
			t.Fatalf("expected ssh_relay_default=true in bootstrap, got %v", boot["ssh_relay_default"])
		}
	}

	// Flip ssh_relay_default back to false and verify both endpoints reflect false.
	updated.SSHRelayDefault = false
	rec = call(t, app, http.MethodPut, "/v1/deployment-settings", updated, asAdmin())
	mustStatus(t, rec, http.StatusOK)

	bRec := call(t, app, http.MethodGet, "/v1/bootstrap", nil, asAdmin())
	mustStatus(t, bRec, http.StatusOK)
	var boot map[string]any
	if err := json.Unmarshal(bRec.Body.Bytes(), &boot); err != nil {
		t.Fatalf("decode bootstrap: %v", err)
	}
	if boot["ssh_relay_default"] != false {
		t.Fatalf("expected ssh_relay_default=false in bootstrap, got %v", boot["ssh_relay_default"])
	}
}

func TestMetrics_ExportsHTTPRequestHistogramAndRelayTunnels(t *testing.T) {
	app := newTestApp(t, newMemStore(t))

	// Exercise API endpoints across different paths and statuses to populate counters & histogram.
	mustStatus(t, call(t, app, http.MethodGet, "/healthz", nil, noInternalToken()), http.StatusOK)
	mustStatus(t, call(t, app, http.MethodGet, "/v1/bootstrap", nil, asAdmin()), http.StatusOK)
	_ = call(t, app, http.MethodPost, "/v1/ws", `{}`, asUser("alice@corp.internal", "local-devs"))

	// Report active relay connections so che_ssh_relay_active_tunnels is non-zero.
	rep := sshrelay.RelayStatsReport{InstanceID: "relay-1", ActiveConnections: 7, TotalConnections: 12}
	mustStatus(t, call(t, app, http.MethodPost, "/v1/ssh-relay/report", rep), http.StatusOK)

	// Confirm metricStatusRecorder preserves http.Flusher, http.Hijacker, and Unwrap.
	baseRec := httptest.NewRecorder()
	msr := &metricStatusRecorder{ResponseWriter: baseRec, status: http.StatusOK}
	msr.Flush()
	if !baseRec.Flushed {
		t.Fatal("expected metricStatusRecorder.Flush() to delegate to underlying ResponseWriter")
	}
	if _, _, err := msr.Hijack(); err == nil {
		t.Fatal("expected Hijack error when underlying ResponseWriter is not a net.Conn hijacker")
	}
	if msr.Unwrap() != baseRec {
		t.Fatal("expected Unwrap() to return underlying ResponseWriter")
	}

	mRec := call(t, app, http.MethodGet, "/metrics", nil)
	mustStatus(t, mRec, http.StatusOK)
	body := mRec.Body.String()
	for _, want := range []string{
		`che_workspaces_total `,
		`che_ssh_relay_active_tunnels 7`,
		`che_http_requests_total{method="GET",path="/v1/bootstrap",status="200"}`,
		`che_http_requests_total{method="POST",path="/v1/ws",status="`,
		`che_http_request_duration_seconds_bucket{le="+Inf"}`,
		`che_http_request_duration_seconds_count`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in /metrics output:\n%s", want, body)
		}
	}
}
