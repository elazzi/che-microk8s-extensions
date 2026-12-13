// SPDX-License-Identifier: EPL-2.0

package workspaces

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
	"github.com/elazzi/che-microk8s-extensions/pkg/store"
	"github.com/elazzi/che-microk8s-extensions/pkg/templates"
)

func TestEnsureWorkspaceNetworkPolicy_CreateUpdateAndError(t *testing.T) {
	var postCount, putCount atomic.Int32
	var forceStatus atomic.Int32
	forceStatus.Store(http.StatusCreated)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/networkpolicies") {
			if r.Method == http.MethodPost {
				postCount.Add(1)
				w.WriteHeader(int(forceStatus.Load()))
				_, _ = w.Write([]byte(`{"kind":"NetworkPolicy"}`))
				return
			}
			if r.Method == http.MethodPut {
				putCount.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"kind":"NetworkPolicy"}`))
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	prov, err := NewHTTPK8sStorageProvisioner(srv.URL, "test-tok", true, "")
	if err != nil {
		t.Fatalf("NewHTTPK8sStorageProvisioner: %v", err)
	}

	ns := UserNamespaceForUPN("alice@corp.internal")
	// 1. Invalid namespace rejected
	if err := prov.ensureWorkspaceNetworkPolicy(context.Background(), "kube-system"); err == nil {
		t.Fatalf("expected invalid namespace error for kube-system")
	}
	// 2. 201 Created succeeds
	if err := prov.ensureWorkspaceNetworkPolicy(context.Background(), ns); err != nil {
		t.Fatalf("201 Created failed: %v", err)
	}
	// 3. 409 Conflict reconciles via PUT 200 OK
	forceStatus.Store(http.StatusConflict)
	if err := prov.ensureWorkspaceNetworkPolicy(context.Background(), ns); err != nil {
		t.Fatalf("409->PUT reconciliation failed: %v", err)
	}
	if putCount.Load() != 1 {
		t.Fatalf("expected 1 PUT on 409 conflict, got %d", putCount.Load())
	}
	// 4. 403 Forbidden propagates error (never swallowed)
	forceStatus.Store(http.StatusForbidden)
	if err := prov.ensureWorkspaceNetworkPolicy(context.Background(), ns); err == nil {
		t.Fatalf("expected error on HTTP 403 Forbidden")
	}
}

func TestImageRegistryAllowlistAndStopByOwner(t *testing.T) {
	auditLog, _ := audit.NewLogger(audit.Config{})
	defer auditLog.Close()

	tplReg := templates.NewRegistry(nil)
	_, _ = tplReg.Publish(templates.TemplateVersion{
		TemplateName:   "bad-img-tpl",
		Version:        "v1.0.0",
		ContainerImage: "evil.example/miner:latest",
		Presets:        []templates.Preset{{Name: "std", Default: true, Parameters: map[string]string{"CPU": "2", "RAM": "4Gi", "STORAGE": "10Gi"}}},
	})
	_, _ = tplReg.Publish(templates.TemplateVersion{
		TemplateName:   "good-img-tpl",
		Version:        "v1.0.0",
		ContainerImage: "docker.io/library/che-workspace:v2.0.2",
		Presets:        []templates.Preset{{Name: "std", Default: true, Parameters: map[string]string{"CPU": "2", "RAM": "4Gi", "STORAGE": "10Gi"}}},
	})

	mgr := NewManager(Config{
		WorkspaceImage: "docker.io/library/che-workspace:v2.0.2",
		Templates:      tplReg,
		Audit:          auditLog,
	})
	mgr.SetEnforceNetworkPolicy(true)
	if !mgr.effectiveEnforceNetworkPolicy() {
		t.Fatalf("expected effectiveEnforceNetworkPolicy=true")
	}
	mgr.SetAllowedImageRegistries("docker.io/library/, registry.corp.internal/che/")

	// 1. Disallowed template image rejected
	if _, err := mgr.Create(CreateRequest{
		Name:         "ws-bad-img",
		TemplateName: "bad-img-tpl",
	}, "alice@corp.internal", nil); err == nil {
		t.Fatalf("expected disallowed image to be rejected")
	}

	// 2. Allowed image succeeds for Alice & Bob (server enforces <username>-<uid>-<custom>!)
	aliceCreated, err := mgr.Create(CreateRequest{
		Name:         "ws-alice-1",
		TemplateName: "good-img-tpl",
	}, "alice@corp.internal", nil)
	if err != nil {
		t.Fatalf("Create ws-alice-1: %v", err)
	}
	if !strings.HasPrefix(aliceCreated.Name, "alice-") || !strings.HasSuffix(aliceCreated.Name, "-ws-alice-1") {
		t.Fatalf("expected canonical <user>-<uid>-<custom> name, got %q", aliceCreated.Name)
	}
	bobCreated, err := mgr.Create(CreateRequest{
		Name:         "admin-999999-spoof",
		TemplateName: "good-img-tpl",
	}, "bob@corp.internal", nil)
	if err != nil {
		t.Fatalf("Create bob ws: %v", err)
	}
	// Verify Bob CANNOT spoof admin's prefix — server forces bob-<uid>-...
	if !strings.HasPrefix(bobCreated.Name, "bob-") {
		t.Fatalf("expected server to force bob-<uid>- prefix even on spoof attempt, got %q", bobCreated.Name)
	}

	// 3. HTTP POST /v1/ws/stop-by-owner: non-admin forbidden, admin stops only Alice's workspaces
	h := mgr.HTTPHandler()

	unauthBody, _ := json.Marshal(map[string]string{"owner_upn": "alice@corp.internal"})
	reqForbid := httptest.NewRequest(http.MethodPost, "/v1/ws/stop-by-owner", bytes.NewReader(unauthBody))
	reqForbid.Header.Set("X-Forwarded-Email", "bob@corp.internal")
	reqForbid.Header.Set("X-Che-Role", "developer")
	recForbid := httptest.NewRecorder()
	h.ServeHTTP(recForbid, reqForbid)
	if recForbid.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin stop-by-owner, got %d", recForbid.Code)
	}

	reqAdmin := httptest.NewRequest(http.MethodPost, "/v1/ws/stop-by-owner", bytes.NewReader(unauthBody))
	reqAdmin.Header.Set("X-Forwarded-Email", "admin@corp.internal")
	reqAdmin.Header.Set("X-Che-Role", "admin")
	recAdmin := httptest.NewRecorder()
	h.ServeHTTP(recAdmin, reqAdmin)
	if recAdmin.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin stop-by-owner, got %d: %s", recAdmin.Code, recAdmin.Body.String())
	}

	aliceWS, _ := mgr.Get(aliceCreated.Name)
	bobWS, _ := mgr.Get(bobCreated.Name)
	if !strings.EqualFold(aliceWS.Status, "stopped") {
		t.Fatalf("expected %s stopped, got %s", aliceCreated.Name, aliceWS.Status)
	}
	if !strings.EqualFold(bobWS.Status, "running") {
		t.Fatalf("expected %s still running, got %s", bobCreated.Name, bobWS.Status)
	}
}

func TestManager_CASConflictReloadMergeRetry(t *testing.T) {
	st, err := store.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	tpls := templates.NewRegistry(nil)
	if _, err := tpls.Publish(templates.TemplateVersion{
		TemplateName:       "cas-tpl",
		Version:            "v1",
		AllowedEntraGroups: []string{"devs"},
	}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	rep1 := NewManager(Config{
		WorkspacesRoot: t.TempDir(),
		Templates:      tpls,
		Persister:      st,
	})
	rep2 := NewManager(Config{
		WorkspacesRoot: t.TempDir(),
		Templates:      tpls,
		Persister:      st,
	})

	ws1, err := rep1.Create(CreateRequest{Name: "alpha", TemplateName: "cas-tpl"}, "alice@corp.internal", []string{"devs"})
	if err != nil {
		t.Fatalf("rep1.Create: %v", err)
	}
	// rep2 still holds stale lastRev=0; CAS must detect conflict, reload ws1, merge ws2, and succeed without losing ws1.
	ws2, err := rep2.Create(CreateRequest{Name: "beta", TemplateName: "cas-tpl"}, "bob@corp.internal", []string{"devs"})
	if err != nil {
		t.Fatalf("rep2.Create: %v", err)
	}
	if _, ok := rep2.Get(ws1.Name); !ok {
		t.Fatalf("CAS conflict lost ws1 %q on rep2", ws1.Name)
	}
	if _, ok := rep2.Get(ws2.Name); !ok {
		t.Fatalf("missing ws2 %q on rep2", ws2.Name)
	}
	// Verify shared store contains both workspaces.
	var stored map[string]*Workspace
	if _, ok, err := st.LoadVersionedJSON("workspaces", &stored); err != nil || !ok || len(stored) != 2 {
		t.Fatalf("expected 2 merged workspaces in store, got len=%d ok=%v err=%v", len(stored), ok, err)
	}
}

func TestHTTP_CreateRateLimitReturns429AndAudits(t *testing.T) {
	auditLog, err := audit.NewLogger(audit.Config{})
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	tpls := templates.NewRegistry(nil)
	if _, err := tpls.Publish(templates.TemplateVersion{
		TemplateName:       "rl-tpl",
		Version:            "v1",
		AllowedEntraGroups: []string{"devs"},
	}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	mgr := NewManager(Config{
		WorkspacesRoot:        t.TempDir(),
		Templates:             tpls,
		Audit:                 auditLog,
		CreateRateLimitPerMin: 2,
	})
	h := mgr.HTTPHandler()

	postCreate := func(actor, name string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(CreateRequest{Name: name, TemplateName: "rl-tpl"})
		req := httptest.NewRequest(http.MethodPost, "/v1/ws", bytes.NewReader(body))
		req.Header.Set("X-Forwarded-Email", actor)
		req.Header.Set("X-Forwarded-Groups", "devs")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if rec := postCreate("alice@corp.internal", "rl-one"); rec.Code != http.StatusCreated {
		t.Fatalf("1st create: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := postCreate("alice@corp.internal", "rl-two"); rec.Code != http.StatusCreated {
		t.Fatalf("2nd create: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	// 3rd create within 1 minute for Alice must be rate-limited (HTTP 429 + Retry-After).
	rec429 := postCreate("alice@corp.internal", "rl-three")
	if rec429.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd create: expected 429, got %d: %s", rec429.Code, rec429.Body.String())
	}
	if rec429.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429 response")
	}
	// Bob has an independent per-UPN bucket and must still succeed.
	if recBob := postCreate("bob@corp.internal", "rl-bob"); recBob.Code != http.StatusCreated {
		t.Fatalf("Bob create: expected 201, got %d: %s", recBob.Code, recBob.Body.String())
	}
	// Verify audit event workspace.create.rate_limited was recorded.
	foundAudit := false
	for _, ev := range auditLog.Recent(20, audit.Filter{}) {
		if ev.Action == "workspace.create.rate_limited" && ev.Actor == "alice@corp.internal" && ev.Outcome == "denied" {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatal("expected workspace.create.rate_limited audit event")
	}
}

func TestGetWorkspacePodHealth_OOMAndImagePullBackOff(t *testing.T) {
	var podJSON atomic.Value
	podJSON.Store(`{
		"status": {
			"phase": "Running",
			"containerStatuses": [{
				"ready": false,
				"restartCount": 3,
				"state": {"waiting": {"reason": "CrashLoopBackOff", "message": "back-off 40s restarting failed container"}},
				"lastState": {"terminated": {"reason": "OOMKilled", "message": "memory limit exceeded"}}
			}]
		}
	}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/pods/ws-") && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(podJSON.Load().(string)))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	prov, err := NewHTTPK8sStorageProvisioner(srv.URL, "test-token", true, "")
	if err != nil {
		t.Fatalf("NewHTTPK8sStorageProvisioner: %v", err)
	}
	ns := UserNamespaceForUPN("alice@corp.internal")
	h1, err := prov.GetWorkspacePodHealth(context.Background(), ns, "alice-123456-demo")
	if err != nil {
		t.Fatalf("GetWorkspacePodHealth OOM: %v", err)
	}
	if !h1.OOMKilled || h1.RestartCount != 3 || h1.Reason != "CrashLoopBackOff" || h1.Healthy {
		t.Fatalf("unexpected OOM health: %+v", h1)
	}

	// Switch to healthy Running pod.
	podJSON.Store(`{
		"status": {
			"phase": "Running",
			"containerStatuses": [{"ready": true, "restartCount": 0}]
		}
	}`)
	h2, err := prov.GetWorkspacePodHealth(context.Background(), ns, "alice-123456-demo")
	if err != nil {
		t.Fatalf("GetWorkspacePodHealth healthy: %v", err)
	}
	if !h2.Healthy || !h2.Ready || h2.OOMKilled {
		t.Fatalf("expected healthy pod, got %+v", h2)
	}

	// Verify HTTP GET /v1/ws/<name>/health enforces owner/admin ACL.
	tpls := templates.NewRegistry(nil)
	_, _ = tpls.Publish(templates.TemplateVersion{TemplateName: "h-tpl", Version: "v1", AllowedEntraGroups: []string{"devs"}})
	mgr := NewManager(Config{WorkspacesRoot: t.TempDir(), Templates: tpls})
	ws, err := mgr.Create(CreateRequest{Name: "health-demo", TemplateName: "h-tpl"}, "alice@corp.internal", []string{"devs"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	handler := mgr.HTTPHandler()

	reqBob := httptest.NewRequest(http.MethodGet, "/v1/ws/"+ws.Name+"/health", nil)
	reqBob.Header.Set("X-Forwarded-Email", "bob@corp.internal")
	reqBob.Header.Set("X-Che-Role", "developer")
	recBob := httptest.NewRecorder()
	handler.ServeHTTP(recBob, reqBob)
	if recBob.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-owner health check, got %d", recBob.Code)
	}

	reqAlice := httptest.NewRequest(http.MethodGet, "/v1/ws/"+ws.Name+"/health", nil)
	reqAlice.Header.Set("X-Forwarded-Email", "alice@corp.internal")
	reqAlice.Header.Set("X-Che-Role", "developer")
	recAlice := httptest.NewRecorder()
	handler.ServeHTTP(recAlice, reqAlice)
	if recAlice.Code != http.StatusOK {
		t.Fatalf("expected 200 for owner health check, got %d: %s", recAlice.Code, recAlice.Body.String())
	}
	var got PodHealth
	if err := json.Unmarshal(recAlice.Body.Bytes(), &got); err != nil || got.Phase != "Running" || !got.Healthy {
		t.Fatalf("unexpected health payload: %s (err=%v)", recAlice.Body.String(), err)
	}
}

func TestHTTP_ResizeStorage_GrowOnlyQuotaAndACL(t *testing.T) {
	var patchedStorage atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/persistentvolumeclaims/") {
			var doc map[string]any
			_ = json.NewDecoder(r.Body).Decode(&doc)
			if spec, ok := doc["spec"].(map[string]any); ok {
				if res, ok := spec["resources"].(map[string]any); ok {
					if req, ok := res["requests"].(map[string]any); ok {
						patchedStorage.Store(req["storage"])
					}
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"kind":"PersistentVolumeClaim"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":{"phase":"Running","podIP":"10.1.0.5"}}`))
	}))
	defer srv.Close()

	prov, err := NewHTTPK8sStorageProvisioner(srv.URL, "tok", true, "")
	if err != nil {
		t.Fatalf("prov: %v", err)
	}
	tpls := templates.NewRegistry(nil)
	_, _ = tpls.Publish(templates.TemplateVersion{TemplateName: "rs-tpl", Version: "v1", AllowedEntraGroups: []string{"devs"}})
	mgr := NewManager(Config{WorkspacesRoot: t.TempDir(), Templates: tpls, K8sStorage: prov})
	ws, err := mgr.Create(CreateRequest{Name: "disk-ws", TemplateName: "rs-tpl", StorageGiB: 10}, "alice@corp.internal", []string{"devs"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	h := mgr.HTTPHandler()

	// Non-owner Bob -> 403
	reqBob := httptest.NewRequest(http.MethodPatch, "/v1/ws/"+ws.Name+"/storage", bytes.NewBufferString(`{"storage_gib":20}`))
	reqBob.Header.Set("X-Forwarded-Email", "bob@corp.internal")
	recBob := httptest.NewRecorder()
	h.ServeHTTP(recBob, reqBob)
	if recBob.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-owner resize, got %d", recBob.Code)
	}

	// Shrink attempt -> 400
	reqShrink := httptest.NewRequest(http.MethodPatch, "/v1/ws/"+ws.Name+"/storage", bytes.NewBufferString(`{"storage_gib":5}`))
	reqShrink.Header.Set("X-Forwarded-Email", "alice@corp.internal")
	recShrink := httptest.NewRecorder()
	h.ServeHTTP(recShrink, reqShrink)
	if recShrink.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for shrink attempt, got %d", recShrink.Code)
	}

	// Valid grow 10 -> 25 GiB -> 200 + K8s PVC patched to 25Gi
	reqGrow := httptest.NewRequest(http.MethodPatch, "/v1/ws/"+ws.Name+"/storage", bytes.NewBufferString(`{"storage_gib":25}`))
	reqGrow.Header.Set("X-Forwarded-Email", "alice@corp.internal")
	recGrow := httptest.NewRecorder()
	h.ServeHTTP(recGrow, reqGrow)
	if recGrow.Code != http.StatusOK {
		t.Fatalf("expected 200 for grow resize, got %d: %s", recGrow.Code, recGrow.Body.String())
	}
	if patchedStorage.Load() != "25Gi" {
		t.Fatalf("expected K8s PVC patched to 25Gi, got %v", patchedStorage.Load())
	}
	updated, _ := mgr.Get(ws.Name)
	if updated.StorageGiB != 25 {
		t.Fatalf("expected persisted StorageGiB=25, got %d", updated.StorageGiB)
	}
}

func TestValidateDotfilesRepoURLAndPostStartPropagation(t *testing.T) {
	for _, bad := range []string{"http://insecure.example/df", "https://github.com/a/b;rm -rf /", "file:///etc/passwd"} {
		if err := ValidateDotfilesRepoURL(bad); err == nil {
			t.Fatalf("expected dotfiles URL %q rejected", bad)
		}
	}
	for _, good := range []string{"", "https://github.com/org/dotfiles.git", "git@github.com:org/dotfiles.git"} {
		if err := ValidateDotfilesRepoURL(good); err != nil {
			t.Fatalf("expected dotfiles URL %q accepted, got %v", good, err)
		}
	}
	tpls := templates.NewRegistry(nil)
	_, _ = tpls.Publish(templates.TemplateVersion{
		TemplateName:       "hook-tpl",
		Version:            "v1",
		AllowedEntraGroups: []string{"devs"},
		PostStartScript:    "echo ready > /projects/.post-start",
	})
	mgr := NewManager(Config{WorkspacesRoot: t.TempDir(), Templates: tpls})
	ws, err := mgr.Create(CreateRequest{
		Name:         "hook-ws",
		TemplateName: "hook-tpl",
		DotfilesRepo: "https://github.com/org/dotfiles.git",
	}, "alice@corp.internal", []string{"devs"})
	if err != nil {
		t.Fatalf("Create with dotfiles/post_start: %v", err)
	}
	if ws.DotfilesRepo != "https://github.com/org/dotfiles.git" || ws.PostStartScript != "echo ready > /projects/.post-start" {
		t.Fatalf("expected dotfiles and post_start persisted, got %+v", ws)
	}
}

func TestAdvancedOps_EnvSecretsUpgradeCloneAndOOMAlert(t *testing.T) {
	var alertCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/pods/ws-") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":{"phase":"Running","containerStatuses":[{"ready":false,"restartCount":4,"lastState":{"terminated":{"reason":"OOMKilled"}}}]}}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":{"phase":"Running","podIP":"10.1.0.9"}}`))
	}))
	defer srv.Close()

	prov, _ := NewHTTPK8sStorageProvisioner(srv.URL, "tok", true, "")
	tpls := templates.NewRegistry(nil)
	_, _ = tpls.Publish(templates.TemplateVersion{
		TemplateName:       "adv-tpl",
		Version:            "v1.0.0",
		ContainerImage:     "docker.io/library/che-workspace:v2.0.2",
		AllowedEntraGroups: []string{"devs"},
	})
	mgr := NewManager(Config{
		WorkspacesRoot:       t.TempDir(),
		Templates:            tpls,
		K8sStorage:           prov,
		SecretsEncryptionKey: "test-master-secret-key",
		OnPodAlert: func(_ *Workspace, h PodHealth) {
			if h.OOMKilled {
				alertCount.Add(1)
			}
		},
	})
	ws, err := mgr.Create(CreateRequest{Name: "orig", TemplateName: "adv-tpl"}, "alice@corp.internal", []string{"devs"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	h := mgr.HTTPHandler()

	// 1. Encrypted env secrets: PUT stores ciphertext, GET returns keys only (never plaintext!), reserved key blocked.
	reqBadKey := httptest.NewRequest(http.MethodPut, "/v1/ws/"+ws.Name+"/secrets", bytes.NewBufferString(`{"env":{"CHE_INTERNAL":"nope"}}`))
	reqBadKey.Header.Set("X-Forwarded-Email", "alice@corp.internal")
	recBadKey := httptest.NewRecorder()
	h.ServeHTTP(recBadKey, reqBadKey)
	if recBadKey.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for reserved CHE_* env key, got %d", recBadKey.Code)
	}

	reqPut := httptest.NewRequest(http.MethodPut, "/v1/ws/"+ws.Name+"/secrets", bytes.NewBufferString(`{"env":{"NPM_TOKEN":"super-secret-123"}}`))
	reqPut.Header.Set("X-Forwarded-Email", "alice@corp.internal")
	recPut := httptest.NewRecorder()
	h.ServeHTTP(recPut, reqPut)
	if recPut.Code != http.StatusOK || strings.Contains(recPut.Body.String(), "super-secret-123") {
		t.Fatalf("unexpected PUT secrets response: %d %s", recPut.Code, recPut.Body.String())
	}
	storedWS, _ := mgr.Get(ws.Name)
	dec := mgr.decryptedEnvForWorkspace(storedWS)
	if dec["NPM_TOKEN"] != "super-secret-123" {
		t.Fatalf("expected decrypted NPM_TOKEN, got %v", dec)
	}

	// 2. Template drift upgrade: publish v1.1.0, call POST /v1/ws/<name>/upgrade
	_, _ = tpls.Publish(templates.TemplateVersion{
		TemplateName:       "adv-tpl",
		Version:            "v1.1.0",
		ContainerImage:     "docker.io/library/che-workspace-java21:v2.0.2",
		AllowedEntraGroups: []string{"devs"},
		Active:             true,
	})
	reqUpg := httptest.NewRequest(http.MethodPost, "/v1/ws/"+ws.Name+"/upgrade", nil)
	reqUpg.Header.Set("X-Forwarded-Email", "alice@corp.internal")
	reqUpg.Header.Set("X-Forwarded-Groups", "devs")
	recUpg := httptest.NewRecorder()
	h.ServeHTTP(recUpg, reqUpg)
	if recUpg.Code != http.StatusOK {
		t.Fatalf("expected 200 on upgrade, got %d: %s", recUpg.Code, recUpg.Body.String())
	}
	upgraded, _ := mgr.Get(ws.Name)
	if upgraded.TemplateVersion != "v1.1.0" || upgraded.ContainerImage != "docker.io/library/che-workspace-java21:v2.0.2" {
		t.Fatalf("upgrade did not update version/image: %+v", upgraded)
	}

	// 3. Workspace clone: POST /v1/ws/<name>/clone
	reqClone := httptest.NewRequest(http.MethodPost, "/v1/ws/"+ws.Name+"/clone", bytes.NewBufferString(`{"name":"exp-branch"}`))
	reqClone.Header.Set("X-Forwarded-Email", "alice@corp.internal")
	reqClone.Header.Set("X-Forwarded-Groups", "devs")
	recClone := httptest.NewRecorder()
	h.ServeHTTP(recClone, reqClone)
	if recClone.Code != http.StatusCreated {
		t.Fatalf("expected 201 on clone, got %d: %s", recClone.Code, recClone.Body.String())
	}

	// 4. Proactive OOM alert deduplicated across repeated checks
	if n := mgr.CheckPodHealthAndAlert(context.Background()); n == 0 {
		t.Fatal("expected OOM alert on first check")
	}
	if n := mgr.CheckPodHealthAndAlert(context.Background()); n != 0 {
		t.Fatalf("expected deduplicated 0 alerts on second check, got %d", n)
	}
	if alertCount.Load() == 0 {
		t.Fatal("expected OnPodAlert callback invoked")
	}
}

func TestEnvSecrets_PersistAcrossRestartAndHAReplicasAndPurgeOnDelete(t *testing.T) {
	st, err := store.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	tpls := templates.NewRegistry(nil)
	_, _ = tpls.Publish(templates.TemplateVersion{
		TemplateName:       "sec-tpl",
		Version:            "v1.0.0",
		AllowedEntraGroups: []string{"devs"},
	})
	rep1 := NewManager(Config{
		WorkspacesRoot:       t.TempDir(),
		Templates:            tpls,
		Persister:            st,
		SecretsEncryptionKey: "shared-replica-key",
	})
	rep2 := NewManager(Config{
		WorkspacesRoot:       t.TempDir(),
		Templates:            tpls,
		Persister:            st,
		SecretsEncryptionKey: "shared-replica-key",
	})

	ws, err := rep1.Create(CreateRequest{Name: "sec-ws", TemplateName: "sec-tpl"}, "alice@corp.internal", []string{"devs"})
	if err != nil {
		t.Fatalf("rep1.Create: %v", err)
	}
	if _, err := rep1.SetEnvSecrets(ws.Name, map[string]string{"MAVEN_TOKEN": "mvn-secret-xyz"}, "alice@corp.internal", false); err != nil {
		t.Fatalf("SetEnvSecrets: %v", err)
	}

	// Separate active-active replica rep2 must sync keys & decrypt MAVEN_TOKEN cleanly.
	keys2, err := rep2.ListEnvSecretKeys(ws.Name, "alice@corp.internal", false)
	if err != nil || len(keys2) != 1 || keys2[0] != "MAVEN_TOKEN" {
		t.Fatalf("rep2 ListEnvSecretKeys got %v (err=%v)", keys2, err)
	}
	ws2, _ := rep2.Get(ws.Name)
	dec2 := rep2.decryptedEnvForWorkspace(ws2)
	if dec2["MAVEN_TOKEN"] != "mvn-secret-xyz" {
		t.Fatalf("rep2 decrypted MAVEN_TOKEN mismatch: %v", dec2)
	}

	// Freshly restarted Manager rep3 reading from the same store must restore secrets too.
	rep3 := NewManager(Config{
		WorkspacesRoot:       t.TempDir(),
		Templates:            tpls,
		Persister:            st,
		SecretsEncryptionKey: "shared-replica-key",
	})
	ws3, _ := rep3.Get(ws.Name)
	dec3 := rep3.decryptedEnvForWorkspace(ws3)
	if dec3["MAVEN_TOKEN"] != "mvn-secret-xyz" {
		t.Fatalf("restarted rep3 decrypted MAVEN_TOKEN mismatch: %v", dec3)
	}

	// GET /v1/ws JSON must never expose plaintext secret value.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/ws/"+ws.Name, nil)
	req.Header.Set("X-Forwarded-Email", "alice@corp.internal")
	rep3.HTTPHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "mvn-secret-xyz") {
		t.Fatalf("GET /v1/ws leaked secret or failed: %d %s", rec.Code, rec.Body.String())
	}

	// Delete workspace -> purged from workspace_secrets store as well.
	if err := rep1.Delete(ws.Name, "alice@corp.internal"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	var storedSecrets map[string]map[string]string
	if _, ok, _ := st.LoadVersionedJSON(workspaceSecretsKVKey, &storedSecrets); ok {
		if _, exists := storedSecrets[ws.Name]; exists {
			t.Fatalf("expected deleted workspace secrets purged, still present: %v", storedSecrets)
		}
	}
}
