// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/quotas"
	"github.com/elazzi/che-microk8s-extensions/pkg/store"
	"github.com/elazzi/che-microk8s-extensions/pkg/templates"
	"github.com/elazzi/che-microk8s-extensions/pkg/workspaces"
)

const testInternalToken = "test-internal-token-0123456789"

// fakeK8s implements workspaces.K8sStorageProvisioner + K8sQuotaSynchronizer.
type fakeK8s struct {
	mu       sync.Mutex
	synced   []string
	deleted  []string
	ensured  []string
	podIP    string
	ensureEr error
}

func (f *fakeK8s) EnsureWorkspaceVolumeAndPod(_ context.Context, spec workspaces.K8sVolumeSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ensured = append(f.ensured, spec.Workspace)
	return f.ensureEr
}

func (f *fakeK8s) GetWorkspacePodEndpoint(_ context.Context, _, _ string) (string, bool, error) {
	ip := f.podIP
	if ip == "" {
		ip = "10.244.0.9"
	}
	return ip, true, nil
}

func (f *fakeK8s) StopWorkspacePodKeepPVC(context.Context, string, string) error { return nil }

func (f *fakeK8s) DeleteWorkspacePodAndPVC(_ context.Context, _, workspace, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleted = append(f.deleted, workspace)
	return nil
}

func (f *fakeK8s) SyncNamespaceResourceQuota(_ context.Context, _, owner string, _ quotas.GroupQuota) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.synced = append(f.synced, owner)
	return nil
}

func (f *fakeK8s) syncedOwners() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.synced...)
}

func newMemStore(t *testing.T) store.Store {
	t.Helper()
	st, err := store.NewFileStore("")
	if err != nil {
		t.Fatalf("new file store: %v", err)
	}
	return st
}

func baseTestConfig() lifecycleConfig {
	return lifecycleConfig{
		Addr:               "127.0.0.1:18090",
		InternalAPIToken:   testInternalToken,
		SCIMBearerToken:    "scim-secret",
		DatabaseMode:       "file",
		ReplicaID:          "che-lifecycle-1",
		DryRun:             true,
		DefaultIdleTTL:     30 * time.Minute,
		DefaultMaxLifetime: 12 * time.Hour,
		CheckInterval:      50 * time.Millisecond,
		LeaseTTL:           400 * time.Millisecond,
		SettingsSyncEvery:  30 * time.Millisecond,
		EventSyncEvery:     30 * time.Millisecond,
		StorageClass:       "microk8s-hostpath",
		AgentExecMode:      "in-pod",
	}
}

type testAppOpts struct {
	cfg  func(*lifecycleConfig)
	deps func(*lifecycleDeps)
}

func newTestApp(t *testing.T, st store.Store, opts ...testAppOpts) *lifecycleApp {
	t.Helper()
	cfg := baseTestConfig()
	deps := lifecycleDeps{Store: st, K8sStorage: &fakeK8s{}}
	for _, o := range opts {
		if o.cfg != nil {
			o.cfg(&cfg)
		}
		if o.deps != nil {
			o.deps(&deps)
		}
	}
	app, err := buildLifecycleHandler(cfg, deps)
	if err != nil {
		t.Fatalf("buildLifecycleHandler: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return app
}

type reqOpt func(*http.Request)

func asAdmin() reqOpt {
	return func(r *http.Request) {
		r.Header.Set("X-Che-Role", "admin")
		r.Header.Set("X-Forwarded-Email", "admin@corp.internal")
	}
}

func asUser(email string, groups ...string) reqOpt {
	return func(r *http.Request) {
		r.Header.Set("X-Che-Role", "user")
		r.Header.Set("X-Forwarded-Email", email)
		if len(groups) > 0 {
			r.Header.Set("X-Forwarded-Groups", strings.Join(groups, ","))
		}
	}
}

func withHeader(k, v string) reqOpt { return func(r *http.Request) { r.Header.Set(k, v) } }

func noInternalToken() reqOpt { return func(r *http.Request) { r.Header.Del("X-Che-Internal-Token") } }

// call performs an in-process request against h with the internal token set by default.
func call(t *testing.T, h http.Handler, method, path string, body any, opts ...reqOpt) *httptest.ResponseRecorder {
	t.Helper()
	var rdr *bytes.Reader
	switch v := body.(type) {
	case nil:
		rdr = bytes.NewReader(nil)
	case []byte:
		rdr = bytes.NewReader(v)
	case string:
		rdr = bytes.NewReader([]byte(v))
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, rdr)
	req.Header.Set("X-Che-Internal-Token", testInternalToken)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, o := range opts {
		o(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return out
}

func mustStatus(t *testing.T, rec *httptest.ResponseRecorder, want int) {
	t.Helper()
	if rec.Code != want {
		t.Fatalf("expected HTTP %d, got %d: %s", want, rec.Code, strings.TrimSpace(rec.Body.String()))
	}
}

func eventually(t *testing.T, d time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for: %s", d, desc)
}

func publishTemplate(t *testing.T, reg *templates.Registry, name string, groups ...string) {
	t.Helper()
	_, err := reg.Publish(templates.TemplateVersion{
		TemplateName:       name,
		Version:            "v1.0.0",
		AllowedEntraGroups: groups,
		CopilotPolicy:      "group-required",
		Active:             true,
		Presets: []templates.Preset{{
			Name: "small", Default: true,
			Parameters: map[string]string{"CPU": "2", "RAM": "4Gi", "STORAGE": "10Gi"},
		}},
	})
	if err != nil {
		t.Fatalf("publish template %s: %v", name, err)
	}
}
