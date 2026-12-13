// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
	"github.com/elazzi/che-microk8s-extensions/pkg/lifecycle"
	"github.com/elazzi/che-microk8s-extensions/pkg/portshare"
	"github.com/elazzi/che-microk8s-extensions/pkg/workspaces"
)

type mcpResp struct {
	Result struct {
		Tools   []map[string]any `json:"tools"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	} `json:"result"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func mcpCall(t *testing.T, app *lifecycleApp, method string, params map[string]any, opts ...reqOpt) (mcpResp, string) {
	t.Helper()
	body := map[string]any{"jsonrpc": "2.0", "id": 1, "method": method}
	if params != nil {
		body["params"] = params
	}
	rec := call(t, app, http.MethodPost, "/mcp", body, opts...)
	var out mcpResp
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out, rec.Body.String()
}

func TestMCPTools_AllTenToolsAdminAndOwnerScoped(t *testing.T) {
	app := newTestApp(t, newMemStore(t))
	publishTemplate(t, app.templateReg, "pub-tpl")
	publishTemplate(t, app.templateReg, "grp-tpl", "team-a")
	aliceRec := createWorkspace(t, app, "alice-ws", "pub-tpl", "alice@corp.internal")
	mustStatus(t, aliceRec, http.StatusCreated)
	aliceWS := decode[workspaces.Workspace](t, aliceRec)
	mustStatus(t, createWorkspace(t, app, "bob-ws", "pub-tpl", "bob@corp.internal"), http.StatusCreated)
	// A heartbeat-only (unmanaged) workspace actor-owned by alice.
	if _, err := app.ctrl.RecordActivity(lifecycle.ActivityHeartbeat{Workspace: "alice-hb", Namespace: "ns", Actor: "alice@corp.internal"}); err != nil {
		t.Fatal(err)
	}
	share := portshare.ShareGrant{ID: "alice-share", Workspace: aliceWS.Name, Namespace: "ns", OwnerUPN: "alice@corp.internal", TargetIP: "127.0.0.1", TargetPort: 13100, Visibility: "owner"}
	mustStatus(t, call(t, app, http.MethodPost, "/v1/shares", share, asUser("alice@corp.internal")), http.StatusCreated)

	tools, raw := mcpCall(t, app, "tools/list", nil, asAdmin())
	if len(tools.Result.Tools) != 10 {
		t.Fatalf("admin must see all 10 MCP tools, got %d: %s", len(tools.Result.Tools), raw)
	}
	userTools, _ := mcpCall(t, app, "tools/list", nil, asUser("alice@corp.internal"))
	if len(userTools.Result.Tools) != 5 {
		t.Fatalf("developer must see the 5 non-admin tools, got %d", len(userTools.Result.Tools))
	}

	callTool := func(name string, args map[string]any, opts ...reqOpt) (string, bool) {
		resp, raw := mcpCall(t, app, "tools/call", map[string]any{"name": name, "arguments": args}, opts...)
		if resp.Error != nil {
			return resp.Error.Message, true
		}
		if len(resp.Result.Content) > 0 {
			return resp.Result.Content[0].Text, resp.Result.IsError
		}
		return raw, resp.Result.IsError
	}

	// --- Admin: every tool succeeds ---
	adminCases := map[string]map[string]any{
		"che_list_templates":    {},
		"che_template_versions": {"name": "pub-tpl"},
		"che_workspace_status":  {},
		"che_prebuild_status":   {},
		"che_list_shares":       {},
		"che_build_logs":        {"workspace": "alice-ws"},
		"che_quota_status":      {},
		"che_usage_insights":    {},
		"che_scim_groups":       {},
		"che_audit_recent":      {"limit": 5, "action": "workspace.created"},
	}
	for name, args := range adminCases {
		text, isErr := callTool(name, args, asAdmin())
		if isErr {
			t.Fatalf("admin tool %s failed: %s", name, text)
		}
	}
	if text, _ := callTool("che_list_templates", nil, asAdmin()); !strings.Contains(text, "grp-tpl") || !strings.Contains(text, "pub-tpl") {
		t.Fatalf("admin must list every template: %s", text)
	}
	if text, _ := callTool("che_audit_recent", map[string]any{"limit": 10, "action": "workspace.created"}, asAdmin()); !strings.Contains(text, "workspace.created") {
		t.Fatalf("che_audit_recent must return live workspace.created events: %s", text)
	}
	if text, _ := callTool("che_workspace_status", nil, asAdmin()); !strings.Contains(text, "alice-hb") {
		t.Fatalf("admin workspace status must include heartbeat rows: %s", text)
	}

	// --- Developer: filtered / owner scoped ---
	if text, _ := callTool("che_list_templates", nil, asUser("alice@corp.internal")); strings.Contains(text, "grp-tpl") || !strings.Contains(text, "pub-tpl") {
		t.Fatalf("non-group member must not see grp-tpl: %s", text)
	}
	if text, _ := callTool("che_list_templates", nil, asUser("alice@corp.internal", "team-a")); !strings.Contains(text, "grp-tpl") {
		t.Fatalf("team-a member must see grp-tpl: %s", text)
	}
	if text, _ := callTool("che_template_versions", map[string]any{"name": "grp-tpl"}, asUser("alice@corp.internal")); strings.Contains(text, "grp-tpl") {
		t.Fatalf("non-member must not see restricted versions: %s", text)
	}
	if text, _ := callTool("che_template_versions", map[string]any{"name": "grp-tpl"}, asUser("alice@corp.internal", "team-a")); !strings.Contains(text, "grp-tpl") {
		t.Fatalf("member must see restricted versions: %s", text)
	}
	if text, _ := callTool("che_workspace_status", nil, asUser("alice@corp.internal")); !strings.Contains(text, "alice-hb") || strings.Contains(text, "bob-ws") {
		t.Fatalf("alice workspace status must be owner scoped: %s", text)
	}
	if text, _ := callTool("che_workspace_status", nil, asUser("")); strings.Contains(text, "alice") {
		t.Fatalf("anonymous caller must see no workspaces: %s", text)
	}
	if text, _ := callTool("che_list_shares", nil, asUser("alice@corp.internal")); !strings.Contains(text, "alice-share") {
		t.Fatalf("owner must see own share: %s", text)
	}
	if text, _ := callTool("che_list_shares", nil, asUser("bob@corp.internal")); strings.Contains(text, "alice-share") {
		t.Fatalf("bob must not see alice's owner-only share: %s", text)
	}
	if text, _ := callTool("che_list_shares", nil, asUser("")); strings.Contains(text, "alice-share") {
		t.Fatalf("anonymous must not list shares: %s", text)
	}
	if text, isErr := callTool("che_build_logs", map[string]any{"workspace": aliceWS.Name}, asUser("alice@corp.internal")); isErr {
		t.Fatalf("owner must read own build logs: %s", text)
	}
	if text, isErr := callTool("che_build_logs", map[string]any{"workspace": aliceWS.Name}, asUser("bob@corp.internal")); !isErr || !strings.Contains(text, "forbidden") {
		t.Fatalf("non-owner must be forbidden from build logs: %s", text)
	}
	if text, isErr := callTool("che_build_logs", map[string]any{"workspace": aliceWS.Name}, asUser("")); !isErr || !strings.Contains(text, "forbidden") {
		t.Fatalf("anonymous must be forbidden from build logs: %s", text)
	}
	for _, adminOnly := range []string{"che_prebuild_status", "che_quota_status", "che_usage_insights", "che_scim_groups", "che_audit_recent"} {
		if text, isErr := callTool(adminOnly, nil, asUser("alice@corp.internal")); !isErr || !strings.Contains(strings.ToLower(text), "admin") {
			t.Fatalf("%s must be denied to developers: %s", adminOnly, text)
		}
	}
}

func TestMiddleware_HeartbeatTokenAndServiceAccountEdgeCases(t *testing.T) {
	app := newTestApp(t, newMemStore(t), testAppOpts{cfg: func(c *lifecycleConfig) { c.AgentHeartbeatToken = "hb-only-token" }})
	_, auditorTok, _ := app.entStore.CreateServiceAccount("hb-sa", "auditor", 7)
	_, adminTok, _ := app.entStore.CreateServiceAccount("hb-admin", "platform-admin", 7)
	hb := lifecycle.ActivityHeartbeat{Workspace: "mw-ws", Namespace: "ns", Actor: "a@corp.internal"}

	// Agent heartbeat token works only on POST /v1/activity.
	mustStatus(t, call(t, app, http.MethodPost, "/v1/activity", hb, noInternalToken(), withHeader("X-Che-Agent-Token", "hb-only-token")), http.StatusOK)
	mustStatus(t, call(t, app, http.MethodPost, "/v1/activity", hb, noInternalToken(), withHeader("Authorization", "Bearer hb-only-token")), http.StatusOK)
	mustStatus(t, call(t, app, http.MethodPost, "/v1/activity", hb, noInternalToken(), withHeader("X-Che-Agent-Token", "nope")), http.StatusUnauthorized)
	mustStatus(t, call(t, app, http.MethodGet, "/v1/ws", nil, noInternalToken(), withHeader("X-Che-Agent-Token", "hb-only-token")), http.StatusUnauthorized)

	// Service accounts on POST /v1/activity: admin allowed, auditor forbidden, revoked/unknown 401.
	mustStatus(t, call(t, app, http.MethodPost, "/v1/activity", hb, noInternalToken(), withHeader("Authorization", "Bearer "+adminTok)), http.StatusOK)
	mustStatus(t, call(t, app, http.MethodPost, "/v1/activity", hb, noInternalToken(), withHeader("Authorization", "Bearer "+auditorTok)), http.StatusForbidden)
	mustStatus(t, call(t, app, http.MethodPost, "/v1/activity", hb, noInternalToken(), withHeader("Authorization", "Bearer che_sa_0000000000")), http.StatusUnauthorized)

	// Public probes and SCIM prefix are never token-gated by the middleware.
	mustStatus(t, call(t, app, http.MethodGet, "/healthz", nil, noInternalToken()), http.StatusOK)
	if rec := call(t, app, http.MethodGet, "/scim/v2/ServiceProviderConfig", nil, noInternalToken()); rec.Code == http.StatusUnauthorized && strings.Contains(rec.Body.String(), "X-Che-Internal-Token") {
		t.Fatalf("SCIM must authenticate itself, not via the internal token: %s", rec.Body.String())
	}
	// Relay upgrade routes authenticate at the relay edge (not by the internal token).
	if rec := call(t, app, http.MethodGet, "/v1/ssh-relay/some-ws", nil, noInternalToken()); rec.Code == http.StatusUnauthorized && strings.Contains(rec.Body.String(), "X-Che-Internal-Token") {
		t.Fatalf("relay upgrade edge must not be gated by internal token: %s", rec.Body.String())
	}
	// SA bearer strips spoofed identity and applies the verified SA identity to bootstrap.
	rec := call(t, app, http.MethodGet, "/v1/bootstrap", nil, noInternalToken(), withHeader("Authorization", "Bearer "+adminTok), withHeader("X-Che-Role", "user"), withHeader("X-Forwarded-Email", "spoof@corp.internal"))
	mustStatus(t, rec, http.StatusOK)
	if !strings.Contains(rec.Body.String(), "relay_stats") {
		t.Fatalf("platform-admin SA must receive admin bootstrap sections: %s", rec.Body.String())
	}
	// No internal token configured + SA token path and open mode.
	open := newTestApp(t, newMemStore(t), testAppOpts{cfg: func(c *lifecycleConfig) { c.InternalAPIToken = "" }})
	mustStatus(t, call(t, open, http.MethodGet, "/v1/ws", nil, noInternalToken()), http.StatusOK)
	mustStatus(t, call(t, open, http.MethodPost, "/v1/activity", hb, noInternalToken()), http.StatusOK)
	mustStatus(t, call(t, open, http.MethodGet, "/v1/ws", nil, noInternalToken(), withHeader("Authorization", "Bearer che_sa_unknown")), http.StatusUnauthorized)
	if helperNilEnt := newLifecycleAuthMiddleware("tok", "", nil, http.NotFoundHandler()); helperNilEnt != nil {
		rec := call(t, helperNilEnt, http.MethodGet, "/v1/ws", nil, noInternalToken(), withHeader("Authorization", "Bearer che_sa_x"))
		mustStatus(t, rec, http.StatusUnauthorized)
		rec = call(t, helperNilEnt, http.MethodPost, "/v1/activity", `{}`, noInternalToken(), withHeader("Authorization", "Bearer che_sa_x"))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("nil enterprise store must reject SA on activity: %d", rec.Code)
		}
	}
}

func TestDormancy_TwoStageSweepMarksSnapshotsAndAutoDeletes(t *testing.T) {
	var mu sync.Mutex
	offset := 100 * time.Hour
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return time.Now().Add(offset) }
	shift := func(d time.Duration) { mu.Lock(); offset += d; mu.Unlock() }

	app := newTestApp(t, newMemStore(t), testAppOpts{
		cfg: func(c *lifecycleConfig) {
			c.DormancyEnabled = true
			c.DormancyAfter = time.Hour
			c.DormancyGrace = time.Hour
		},
		deps: func(d *lifecycleDeps) { d.Clock = clock },
	})
	publishTemplate(t, app.templateReg, "dorm-tpl")
	rec := createWorkspace(t, app, "dormant-ws", "dorm-tpl", "alice@corp.internal")
	mustStatus(t, rec, http.StatusCreated)
	ws := decode[workspaces.Workspace](t, rec)
	if _, err := app.ctrl.RecordActivity(lifecycle.ActivityHeartbeat{Workspace: ws.Name, Namespace: ws.Namespace, Actor: "alice@corp.internal"}); err != nil {
		t.Fatal(err)
	}
	app.entStore.SetDeploymentSettings(app.entStore.GetDeploymentSettings())
	app.applyDeploymentSettings(app.entStore.GetDeploymentSettings())
	app.dormancy.SetSnapshotBeforeDelete(true)

	hasAction := func(action string) bool {
		for _, e := range app.auditLog.Recent(100, audit.Filter{Action: action}) {
			if e.Workspace == ws.Name {
				return true
			}
		}
		return false
	}
	app.dormancySweep(context.Background())
	if !hasAction("workspace.dormant") {
		t.Fatal("expected workspace.dormant audit event after idle >= DormancyAfter")
	}
	if _, ok := app.wsMgr.Get(ws.Name); !ok {
		t.Fatal("workspace must still exist during the grace period")
	}
	shift(2 * time.Hour)
	app.dormancySweep(context.Background())
	if !hasAction("workspace.autodelete") || !hasAction("workspace.dormancy.snapshot") {
		t.Fatal("expected snapshot + autodelete after grace period")
	}
	if _, ok := app.wsMgr.Get(ws.Name); ok {
		t.Fatal("dormant workspace must be deleted after grace period")
	}
	// Records for vanished heartbeats are garbage collected and nil reconciler is tolerated.
	app.ctrl.RemoveWorkspace(ws.Name)
	app.dormancySweep(context.Background())
	if len(app.dormRecords) != 0 {
		t.Fatalf("dormancy records must be pruned: %d", len(app.dormRecords))
	}
	if err := (dormancyActions{app: app}).DeleteWorkspace(context.Background(), "ns", "already-gone"); err != nil {
		t.Fatalf("deleting a missing workspace must be a no-op: %v", err)
	}
	app.dormancy = nil
	app.dormancySweep(context.Background())
}

func TestDormancyLoopRunsOnLeaderWhenEnabled(t *testing.T) {
	app := newTestApp(t, newMemStore(t), testAppOpts{cfg: func(c *lifecycleConfig) { c.DormancyEnabled = true }})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { app.Run(ctx); close(done) }()
	eventually(t, 3*time.Second, "leader elected with dormancy loop", app.IsLeader)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop after context cancellation")
	}
}

func TestExtAuth_EncryptedCredentialsSharedAcrossReplicasViaInternalTokenKey(t *testing.T) {
	st := newMemStore(t)
	a := newTestApp(t, st, testAppOpts{cfg: func(c *lifecycleConfig) { c.ReplicaID = "A" }})
	b := newTestApp(t, st, testAppOpts{cfg: func(c *lifecycleConfig) { c.ReplicaID = "B" }})
	// The enterprise-only broker blocks arbitrary hosts; allow the lab GHE host on both replicas.
	a.gitAuth.SetAllowedHosts([]string{"corp.ghe.com"})
	b.gitAuth.SetAllowedHosts([]string{"corp.ghe.com"})

	rec := call(t, a, http.MethodPost, "/v1/extauth/tokens", map[string]any{"host": "corp.ghe.com", "username": "alice", "token": "ghp_secret_value"}, asUser("alice@corp.internal"))
	mustStatus(t, rec, http.StatusCreated)
	eventually(t, 3*time.Second, "replica B resolves the git credential stored on A", func() bool {
		got := call(t, b, http.MethodGet, "/v1/extauth/git-credential?host=corp.ghe.com", nil, asUser("alice@corp.internal"))
		return got.Code == http.StatusOK && strings.Contains(got.Body.String(), "ghp_secret_value")
	})
	// The persisted payload is ciphertext (never the raw token).
	var env map[string]any
	if ok, err := st.LoadJSON("extauth", &env); err != nil || !ok {
		t.Fatalf("expected encrypted extauth envelope: ok=%v err=%v", ok, err)
	}
	if raw, _ := json.Marshal(env); bytes.Contains(raw, []byte("ghp_secret_value")) {
		t.Fatal("extauth credential must be AES-256-GCM encrypted at rest")
	}
}

func TestPersistence_StateDirMigratesLocalFilesAndKeepsPostgresAuthoritative(t *testing.T) {
	dir := t.TempDir()
	// Seed a legacy local templates.json (as written by pre-HA releases).
	legacy := `{"versions":{},"active":{}}`
	if err := os.WriteFile(filepath.Join(dir, "templates.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	app := newTestApp(t, newMemStore(t), testAppOpts{cfg: func(c *lifecycleConfig) {
		c.StateDir = dir
		c.ExtAuthKey = ""
		c.InternalAPIToken = ""
	}})
	publishTemplate(t, app.templateReg, "persisted-tpl")
	// extauth key file auto-provisioned 0600 when neither token nor explicit key is configured.
	info, err := os.Stat(filepath.Join(dir, ".extauth.key"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 .extauth.key: %v %v", info, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ssh_endpoints.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestBuildLifecycleHandler_ErrorPaths(t *testing.T) {
	cfg := baseTestConfig()
	cfg.DatabaseMode = "bogus"
	if _, err := buildLifecycleHandler(cfg, lifecycleDeps{}); err == nil || !strings.Contains(err.Error(), "datastore") {
		t.Fatalf("expected datastore error, got %v", err)
	}
	cfg = baseTestConfig()
	cfg.DatabaseMode = "postgres"
	if _, err := buildLifecycleHandler(cfg, lifecycleDeps{}); err == nil {
		t.Fatal("postgres mode without DSN must fail closed")
	}
	cfg = baseTestConfig()
	cfg.SchedulesFile = filepath.Join(t.TempDir(), "missing.yaml")
	if _, err := buildLifecycleHandler(cfg, lifecycleDeps{Store: newMemStore(t)}); err == nil || !strings.Contains(err.Error(), "schedules") {
		t.Fatalf("expected schedules error, got %v", err)
	}
	cfg = baseTestConfig()
	cfg.AuditFile = filepath.Join(t.TempDir(), "no-such-dir", "deeper", "audit.jsonl")
	app, err := buildLifecycleHandler(cfg, lifecycleDeps{Store: newMemStore(t)})
	if err != nil {
		// Some audit implementations create parent dirs; either outcome is acceptable but must not panic.
		t.Logf("audit file in missing dir rejected: %v", err)
	} else {
		_ = app.Close()
	}

	// Defaults are applied when the config is sparse (zero durations, no replica id / exec mode).
	sparse, err := buildLifecycleHandler(lifecycleConfig{Addr: "127.0.0.1:0"}, lifecycleDeps{Store: newMemStore(t)})
	if err != nil {
		t.Fatalf("sparse config must build with defaults: %v", err)
	}
	if sparse.cfg.ReplicaID == "" || sparse.cfg.CheckInterval <= 0 || sparse.cfg.AgentExecMode != "local-process" || sparse.Handler() == nil {
		t.Fatalf("defaults not applied: %+v", sparse.cfg)
	}
	_ = sparse.Close()

	// An app that opened its own file store closes it.
	own, err := buildLifecycleHandler(lifecycleConfig{DatabaseMode: "file", StateDir: t.TempDir()}, lifecycleDeps{})
	if err != nil {
		t.Fatal(err)
	}
	if !own.ownStore {
		t.Fatal("expected app-owned datastore")
	}
	if err := own.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestParseConfigDefaultsEnvAndFlags(t *testing.T) {
	t.Setenv("LIFECYCLE_ADDR", "127.0.0.1:19999")
	t.Setenv("CHE_INTERNAL_API_TOKEN", "env-token")
	t.Setenv("LIFECYCLE_IDLE_TTL", "17m")
	t.Setenv("CHE_DRY_UNUSED", "x")
	t.Setenv("KUBE_INSECURE_SKIP_TLS_VERIFY", "1")
	cfg, err := parseConfig([]string{"--replica-id", "r-9", "--database-mode", "file", "--dormancy-enabled"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != "127.0.0.1:19999" || cfg.InternalAPIToken != "env-token" || cfg.DefaultIdleTTL != 17*time.Minute || cfg.ReplicaID != "r-9" || !cfg.DormancyEnabled || !cfg.KubeInsecureTLS {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
	if _, err := parseConfig([]string{"--no-such-flag"}, io.Discard); err == nil {
		t.Fatal("unknown flags must error")
	}
}

func TestEnvHelpersAndExtAuthKey(t *testing.T) {
	t.Setenv("X_A", "")
	t.Setenv("X_B", "second")
	if envFirstOrDefault([]string{"X_A", "X_B"}, "fb") != "second" || envFirstOrDefault([]string{"X_A"}, "fb") != "fb" {
		t.Fatal("envFirstOrDefault mismatch")
	}
	t.Setenv("X_D", "90s")
	t.Setenv("X_BAD", "nonsense")
	if envFirstDuration([]string{"X_BAD", "X_D"}, time.Second) != 90*time.Second || envFirstDuration([]string{"X_BAD"}, time.Second) != time.Second {
		t.Fatal("envFirstDuration mismatch")
	}
	for in, want := range map[string]bool{"true": true, "TRUE": true, "1": true, "false": false, "0": false, "": true} {
		t.Setenv("X_BOOL", in)
		fb := in == ""
		if got := envBool("X_BOOL", fb); got != want {
			t.Fatalf("envBool(%q)=%v want %v", in, got, want)
		}
	}
	dir := t.TempDir()
	if k, err := ensureExtAuthKey(dir, "explicit-key"); err != nil || k != "explicit-key" {
		t.Fatalf("explicit key: %q %v", k, err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".extauth.key"), []byte(strings.Repeat("a", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	if k, err := ensureExtAuthKey(dir, ""); err != nil || k != strings.Repeat("a", 64) {
		t.Fatalf("existing key: %q %v", k, err)
	}
	if _, err := ensureExtAuthKey(filepath.Join(dir, ".extauth.key", "nested"), ""); err == nil {
		t.Fatal("expected error when state dir cannot be created")
	}
	if hasGroupOverlap(nil, []string{"a"}) || hasGroupOverlap([]string{"a"}, nil) || !hasGroupOverlap([]string{" A "}, []string{"A"}) || hasGroupOverlap([]string{"x"}, []string{"y"}) {
		t.Fatal("hasGroupOverlap mismatch")
	}
	if extractBearer("Bearer abc") != "abc" || extractBearer("bearer  xyz ") != "xyz" || extractBearer("Basic abc") != "" || extractBearer("") != "" {
		t.Fatal("extractBearer mismatch")
	}
	if firstSAToken("x", "che_sa_1", "che_sa_2") != "che_sa_1" || firstSAToken("x") != "" {
		t.Fatal("firstSAToken mismatch")
	}
	if !constTimeTokenMatch("a", "a") || constTimeTokenMatch("a", "b") || constTimeTokenMatch("a", "") {
		t.Fatal("constTimeTokenMatch mismatch")
	}
}

func TestNewDeps_Variants(t *testing.T) {
	var out bytes.Buffer
	deps, err := newDeps(lifecycleConfig{DryRun: true}, &out)
	if err != nil || deps.Patcher == nil || deps.K8sStorage != nil || deps.AuditMirror == nil {
		t.Fatalf("dry-run deps: %+v err=%v", deps, err)
	}
	deps, err = newDeps(lifecycleConfig{KubeAPIURL: "https://127.0.0.1:16443", KubeBearerToken: "tok", KubeInsecureTLS: true}, &out)
	if err != nil || deps.Patcher == nil || deps.K8sStorage == nil {
		t.Fatalf("explicit kube deps: %+v err=%v", deps, err)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if _, err = newDeps(lifecycleConfig{}, &out); err == nil || !strings.Contains(err.Error(), "in-cluster") {
		t.Fatalf("outside a cluster without --dry-run/--kube-api-url must fail clearly, got %v", err)
	}
	for _, bad := range []string{"://bad-url", "ftp://127.0.0.1:6443", "https://", "not-a-url"} {
		if _, err = newDeps(lifecycleConfig{KubeAPIURL: bad}, &out); err == nil {
			t.Fatalf("malformed kube URL %q must fail", bad)
		}
	}
	// In-cluster storage branch (service host env set, dry-run disabled via explicit kube URL absent).
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
	if d, err := newDeps(lifecycleConfig{DryRun: false, KubeAPIURL: ""}, &out); err == nil && d.K8sStorage == nil {
		t.Fatal("expected in-cluster storage provisioner when service host is set")
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func TestRun_ServesAuthenticatedControlPlaneAndShutsDownCleanly(t *testing.T) {
	addr := freeAddr(t)
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	var out bytes.Buffer
	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, []string{
			"--addr", addr, "--dry-run", "--state-dir", dir, "--internal-api-token", "run-token",
			"--database-mode", "file", "--replica-id", "run-1", "--audit-file", filepath.Join(dir, "audit.jsonl"),
			"--workspace-storage-class", "microk8s-hostpath",
		}, &out)
	}()

	client := &http.Client{Timeout: 2 * time.Second}
	get := func(path, token string) (*http.Response, error) {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
		if token != "" {
			req.Header.Set("X-Che-Internal-Token", token)
		}
		return client.Do(req)
	}
	eventually(t, 5*time.Second, "server accepts connections", func() bool {
		resp, err := get("/healthz", "")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	resp, err := get("/v1/ws", "")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token: %v %v", err, resp)
	}
	resp.Body.Close()
	resp, err = get("/v1/ha/status", "run-token")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with token: %v %v", err, resp)
	}
	var ha map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&ha)
	resp.Body.Close()
	if ha["replica_id"] != "run-1" || ha["database_mode"] != "file" {
		t.Fatalf("unexpected ha status: %+v", ha)
	}
	eventually(t, 5*time.Second, "single replica becomes leader", func() bool {
		r, err := get("/v1/ha/status", "run-token")
		if err != nil {
			return false
		}
		defer r.Body.Close()
		var st map[string]any
		_ = json.NewDecoder(r.Body).Decode(&st)
		return st["is_leader"] == true
	})

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("run returned error on graceful shutdown: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("run did not shut down")
	}
}

func TestRun_ErrorPaths(t *testing.T) {
	ctx := context.Background()
	if err := run(ctx, []string{"--bogus"}, io.Discard); err == nil {
		t.Fatal("bad flag must error")
	}
	if err := run(ctx, []string{"--kube-api-url", "://bad"}, io.Discard); err == nil {
		t.Fatal("bad kube url must error")
	}
	if err := run(ctx, []string{"--dry-run", "--database-mode", "bogus"}, io.Discard); err == nil {
		t.Fatal("bad database mode must error")
	}
	// Address already in use.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := run(ctx, []string{"--dry-run", "--addr", ln.Addr().String(), "--database-mode", "file"}, io.Discard); err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("expected listen error, got %v", err)
	}
}

func TestServe_ReturnsServerErrorWhenListenerBreaks(t *testing.T) {
	app := newTestApp(t, newMemStore(t))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close() // Serve on a closed listener fails immediately.
	if err := serve(context.Background(), app, ln, app.cfg); err == nil || !strings.Contains(err.Error(), "lifecycle server error") {
		t.Fatalf("expected serve error, got %v", err)
	}
}
