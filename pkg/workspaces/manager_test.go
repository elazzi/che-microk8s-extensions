// SPDX-License-Identifier: EPL-2.0

package workspaces

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/elazzi/che-microk8s-extensions/pkg/prebuild"
	"github.com/elazzi/che-microk8s-extensions/pkg/quotas"
	"github.com/elazzi/che-microk8s-extensions/pkg/sshrelay"
	"github.com/elazzi/che-microk8s-extensions/pkg/templates"
)

func TestWorkspaces_CreateEnforcesEntraACLQuotaAndLifecycle(t *testing.T) {
	tplReg := templates.NewRegistry(nil)
	_, _ = tplReg.Publish(templates.TemplateVersion{
		TemplateName:       "python-ds",
		Version:            "v1.0.0",
		AllowedEntraGroups: []string{"local-devs"},
		CopilotPolicy:      "group-required",
	})
	qMgr := quotas.NewManager(quotas.GroupQuota{MaxWorkspaces: 1, MaxCPU: 8, MaxMemoryGiB: 16, MaxStorageGiB: 50})
	relay := sshrelay.NewRelay()
	root := t.TempDir()

	mgr := NewManager(Config{
		WorkspacesRoot: root,
		Templates:      tplReg,
		Quotas:         qMgr,
		Relay:          relay,
	})

	// 1. Unauthorized Entra group rejected
	if _, err := mgr.Create(CreateRequest{Name: "ws-unauth", TemplateName: "python-ds"}, "guest@corp.internal", []string{"guests"}); err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("expected Entra ACL denial, got %v", err)
	}

	// 2. Authorized user creates workspace -> dir + starter hello.py + sshrelay registered
	ws, err := mgr.Create(CreateRequest{Name: "ws-python", TemplateName: "python-ds", CPU: 4, MemoryGiB: 8, StorageGiB: 30}, "alice@corp.internal", []string{"local-devs"})
	if err != nil {
		t.Fatalf("create workspace failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(ws.WorkDir, "hello.py")); err != nil {
		t.Fatalf("expected starter hello.py in %s: %v", ws.WorkDir, err)
	}
	if _, ok := relay.Lookup(ws.Name); !ok {
		t.Fatalf("expected %s registered in sshrelay", ws.Name)
	}

	// 3. Second workspace hits max_workspaces=1 quota -> rejected; after Delete -> released!
	if _, err := mgr.Create(CreateRequest{Name: "ws-second", TemplateName: "python-ds"}, "alice@corp.internal", []string{"local-devs"}); err == nil || !strings.Contains(err.Error(), "quota") {
		t.Fatalf("expected quota rejection, got %v", err)
	}
	if _, err := mgr.Stop(strings.ToUpper(ws.Name), "alice@corp.internal"); err != nil {
		t.Fatalf("case-insensitive stop failed: %v", err)
	}
	if err := mgr.Delete(strings.ToUpper(ws.Name), "alice@corp.internal"); err != nil {
		t.Fatalf("case-insensitive delete failed: %v", err)
	}
}

func TestWorkspaces_K8sNamespaceResourceQuotaDedicatedPVCAndStoppedStorage(t *testing.T) {
	var mu sync.Mutex
	calls := make([]string, 0)
	var lastQuotaHard map[string]string
	var lastPVC map[string]any
	var lastPod map[string]any
	var sawRoleBinding bool

	k8sSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rolebindings") {
			sawRoleBinding = true
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/resourcequotas") {
			var doc struct {
				Spec struct {
					Hard map[string]string `json:"hard"`
				} `json:"spec"`
			}
			_ = json.NewDecoder(r.Body).Decode(&doc)
			lastQuotaHard = doc.Spec.Hard
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/persistentvolumeclaims") {
			_ = json.NewDecoder(r.Body).Decode(&lastPVC)
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pods") {
			_ = json.NewDecoder(r.Body).Decode(&lastPod)
		}
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer k8sSrv.Close()

	prov, err := NewHTTPK8sStorageProvisioner(k8sSrv.URL, "test-k8s-tok", true, "")
	if err != nil {
		t.Fatalf("NewHTTPK8sStorageProvisioner: %v", err)
	}

	qMgr := quotas.NewManager(quotas.GroupQuota{MaxWorkspaces: 3, MaxCPU: 16, MaxMemoryGiB: 32, MaxStorageGiB: 60})
	_ = qMgr.SetUserQuota(quotas.UserQuota{UserUPN: "alice@corp.internal", MaxWorkspaces: 4, MaxCPU: 16, MaxMemoryGiB: 32, MaxStorageGiB: 120})

	mgr := NewManager(Config{
		WorkspacesRoot: t.TempDir(),
		StorageClass:   "powerstore-ext4",
		K8sStorage:     prov,
		Quotas:         qMgr,
	})

	aliceNS := UserNamespaceForUPN("alice@corp.internal")
	ws, err := mgr.Create(CreateRequest{Name: "ws-ml", CPU: 8, MemoryGiB: 16, StorageGiB: 50}, "alice@corp.internal", []string{"local-devs"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if ws.Namespace != aliceNS || ws.PVCName != "ws-"+ws.Name+"-pvc" || ws.VolumeBackend != "k8s-pvc" {
		t.Fatalf("unexpected K8s workspace metadata: %+v", ws)
	}
	if !sawRoleBinding {
		t.Fatal("expected per-namespace RoleBinding/che-workspace-manager to be created")
	}
	if lastQuotaHard["requests.storage"] != "120Gi" || lastQuotaHard["persistentvolumeclaims"] != "4" {
		t.Fatalf("expected Kubernetes ResourceQuota to reflect Alice's 120Gi per-user override, got %+v", lastQuotaHard)
	}
	specMap, _ := lastPVC["spec"].(map[string]any)
	if specMap["storageClassName"] != "powerstore-ext4" {
		t.Fatalf("expected PVC storageClassName=powerstore-ext4, got %+v", lastPVC)
	}
	podSpec, _ := lastPod["spec"].(map[string]any)
	if podSpec["automountServiceAccountToken"] != false {
		t.Fatalf("expected automountServiceAccountToken=false on workspace Pod, got %+v", podSpec)
	}
	containers, _ := podSpec["containers"].([]any)
	if len(containers) == 0 || containers[0].(map[string]any)["image"] != "busybox:1.37.0" {
		t.Fatalf("expected default workspace image busybox:1.37.0, got %+v", containers)
	}

	// Stop workspace: deletes Pod ONLY (keeps dedicated PVC) AND keeps 50 GiB counted in Quotas!
	if _, err := mgr.Stop(ws.Name, "alice@corp.internal"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	usageStopped := qMgr.Usage("alice@corp.internal", []string{"local-devs"})
	if usageStopped.CPU != 0 || usageStopped.StorageGiB != 50 || usageStopped.TotalVolumes != 1 {
		t.Fatalf("expected CPU=0 and StorageGiB=50 retained while stopped, got %+v", usageStopped)
	}

	// Delete workspace: deletes Pod + PVC AND frees 50 GiB storage!
	if err := mgr.Delete(ws.Name, "alice@corp.internal"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	usageDeleted := qMgr.Usage("alice@corp.internal", []string{"local-devs"})
	if usageDeleted.StorageGiB != 0 || usageDeleted.TotalVolumes != 0 {
		t.Fatalf("expected StorageGiB=0 after Delete, got %+v", usageDeleted)
	}
	mu.Lock()
	joined := strings.Join(calls, " | ")
	mu.Unlock()
	if !strings.Contains(joined, "DELETE /api/v1/namespaces/"+aliceNS+"/persistentvolumeclaims/ws-"+ws.Name+"-pvc") {
		t.Fatalf("expected dedicated PVC DELETE call, got: %s", joined)
	}
}

func TestWorkspaces_IDORAuthorizationCollisionAndReservedNamespaces(t *testing.T) {
	// 1. UPN collision immunity (punctuation folding & >55-char prefix collisions)
	nsDot := UserNamespaceForUPN("alice.smith@corp.internal")
	nsDash := UserNamespaceForUPN("alice-smith@corp.internal")
	if nsDot == nsDash {
		t.Fatalf("expected distinct namespaces for alice.smith vs alice-smith, both got %q", nsDot)
	}
	longPrefix := strings.Repeat("a", 60)
	if UserNamespaceForUPN(longPrefix+"1@corp.internal") == UserNamespaceForUPN(longPrefix+"2@corp.internal") {
		t.Fatal("expected distinct namespaces for >55-char UPNs sharing prefix")
	}

	// 2. Refuse reserved namespaces (kube-system, default, che-extensions, eclipse-che)
	for _, reserved := range []string{"kube-system", "kube-System-che", "kube-test-che", "default", "che-extensions", "eclipse-che", "unscoped"} {
		if err := ValidateWorkspaceNamespace(reserved); err == nil {
			t.Fatalf("expected reserved/invalid namespace %q to be rejected", reserved)
		}
	}

	// 3. Verify 409 Conflict on Namespace enforces che.microk8s.io/owner-upn match
	conflictSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces" {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"reason":"AlreadyExists"}`))
			return
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/namespaces/") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"metadata":{"annotations":{"che.microk8s.io/owner-upn":"other-owner@corp.internal"}}}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer conflictSrv.Close()

	conflictProv, _ := NewHTTPK8sStorageProvisioner(conflictSrv.URL, "tok", true, "")
	if err := conflictProv.EnsureWorkspaceVolumeAndPod(context.Background(), K8sVolumeSpec{
		OwnerUPN:  "alice@corp.internal",
		Workspace: "ws-collide",
	}); err == nil || !strings.Contains(err.Error(), "ownership mismatch") {
		t.Fatalf("expected namespace ownership mismatch failure, got %v", err)
	}

	// 4. Verify Horizontal IDOR protection across direct methods and HTTPHandler()
	root := t.TempDir()
	mgr := NewManager(Config{WorkspacesRoot: root})
	aliceWS, err := mgr.Create(CreateRequest{Name: "alice-secret-ws"}, "alice@corp.internal", nil)
	if err != nil {
		t.Fatalf("create alice ws: %v", err)
	}
	bobWS, err := mgr.Create(CreateRequest{Name: "bob-ws"}, "bob@corp.internal", nil)
	if err != nil {
		t.Fatalf("create bob ws: %v", err)
	}

	if _, err := mgr.Stop(aliceWS.Name, "bob@corp.internal"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden when Bob stops Alice's workspace, got %v", err)
	}
	if err := mgr.Delete(aliceWS.Name, "bob@corp.internal"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden when Bob deletes Alice's workspace, got %v", err)
	}

	h := mgr.HTTPHandler()

	// Bob GET /v1/ws -> sees ONLY bobWS, NOT aliceWS!
	listReq := httptest.NewRequest(http.MethodGet, "/v1/ws", nil)
	listReq.Header.Set("X-Forwarded-Email", "bob@corp.internal")
	listReq.Header.Set("X-Che-Role", "user")
	listRec := httptest.NewRecorder()
	h.ServeHTTP(listRec, listReq)
	var bobList []Workspace
	_ = json.NewDecoder(listRec.Body).Decode(&bobList)
	if len(bobList) != 1 || bobList[0].Name != bobWS.Name {
		t.Fatalf("expected Bob to see only %s, got %+v", bobWS.Name, bobList)
	}

	// Bob GET /v1/ws/<aliceWS> -> 403 Forbidden
	getReq := httptest.NewRequest(http.MethodGet, "/v1/ws/"+aliceWS.Name, nil)
	getReq.Header.Set("X-Forwarded-Email", "bob@corp.internal")
	getReq.Header.Set("X-Che-Role", "user")
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on cross-user GET, got %d", getRec.Code)
	}

	// Bob DELETE /v1/ws/<aliceWS> -> 403 Forbidden
	delReq := httptest.NewRequest(http.MethodDelete, "/v1/ws/"+aliceWS.Name, nil)
	delReq.Header.Set("X-Forwarded-Email", "bob@corp.internal")
	delReq.Header.Set("X-Che-Role", "user")
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on cross-user DELETE, got %d", delRec.Code)
	}

	// Bob POST /v1/ws/batch delete <aliceWS> -> 403 Forbidden
	batchReq := httptest.NewRequest(http.MethodPost, "/v1/ws/batch", bytes.NewBufferString(`{"action":"delete","names":["`+aliceWS.Name+`"]}`))
	batchReq.Header.Set("X-Forwarded-Email", "bob@corp.internal")
	batchReq.Header.Set("X-Che-Role", "user")
	batchRec := httptest.NewRecorder()
	h.ServeHTTP(batchRec, batchReq)
	if batchRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on cross-user batch delete, got %d", batchRec.Code)
	}

	// Platform Admin (X-Che-Role: admin) CAN stop & delete Alice's workspace
	adminStop := httptest.NewRequest(http.MethodPost, "/v1/ws/"+strings.ToUpper(aliceWS.Name)+"/stop", nil)
	adminStop.Header.Set("X-Forwarded-Email", "admin@corp.internal")
	adminStop.Header.Set("X-Che-Role", "admin")
	adminStopRec := httptest.NewRecorder()
	h.ServeHTTP(adminStopRec, adminStop)
	if adminStopRec.Code != http.StatusOK {
		t.Fatalf("expected admin case-insensitive stop 200 OK, got %d: %s", adminStopRec.Code, adminStopRec.Body.String())
	}

	// 5. Persisted state WorkDir confinement check
	stateFile := filepath.Join(t.TempDir(), "workspaces.json")
	_ = os.WriteFile(stateFile, []byte(`{
		"escaped-ws": {
			"name": "escaped-ws",
			"owner_upn": "alice@corp.internal",
			"work_dir": "/etc/shadow-dir",
			"status": "stopped"
		},
		"../invalid-name": {
			"name": "../invalid-name",
			"owner_upn": "alice@corp.internal",
			"work_dir": "/tmp/evil",
			"status": "stopped"
		}
	}`), 0o600)
	mgr2 := NewManager(Config{WorkspacesRoot: root})
	if err := mgr2.SetStateFile(stateFile); err != nil {
		t.Fatalf("SetStateFile: %v", err)
	}
	if _, ok := mgr2.Get("../invalid-name"); ok {
		t.Fatal("expected invalid workspace name dropped on load")
	}
	escWS, ok := mgr2.Get("escaped-ws")
	if !ok || !strings.HasPrefix(escWS.WorkDir, filepath.Clean(root)+string(os.PathSeparator)) {
		t.Fatalf("expected unconfined persisted WorkDir sanitized under %s, got %+v", root, escWS)
	}
}

func TestWorkspaces_50MLOC_UniqueUIDs_InPodRouting_ThinClonePrebuild_AndPagination(t *testing.T) {
	seenUIDs := make(map[int64]bool, 300)
	for i := 0; i < 300; i++ {
		uid := WorkspaceUID("dev"+strconv.Itoa(i)+"@corp.internal", "ws-monorepo-"+strconv.Itoa(i))
		if uid < 100000 || uid >= 600000 {
			t.Fatalf("UID %d outside non-root range [100000, 600000)", uid)
		}
		seenUIDs[uid] = true
	}
	if len(seenUIDs) < 295 {
		t.Fatalf("expected high UID entropy across 300 workspaces, got only %d distinct UIDs", len(seenUIDs))
	}

	var mu sync.Mutex
	var sawVSC, sawVS bool
	var pvcDataSource map[string]any
	var podLimits map[string]any
	var podUID float64

	k8sSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents":
			sawVSC = true
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/volumesnapshots"):
			sawVS = true
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/persistentvolumeclaims"):
			var doc map[string]any
			_ = json.NewDecoder(r.Body).Decode(&doc)
			if sp, ok := doc["spec"].(map[string]any); ok {
				pvcDataSource, _ = sp["dataSource"].(map[string]any)
			}
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pods"):
			var doc map[string]any
			_ = json.NewDecoder(r.Body).Decode(&doc)
			if sp, ok := doc["spec"].(map[string]any); ok {
				if sc, ok := sp["securityContext"].(map[string]any); ok {
					podUID, _ = sc["runAsUser"].(float64)
				}
				if cs, ok := sp["containers"].([]any); ok && len(cs) > 0 {
					c0 := cs[0].(map[string]any)
					if res, ok := c0["resources"].(map[string]any); ok {
						podLimits, _ = res["limits"].(map[string]any)
					}
				}
			}
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/pods/ws-"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":{"podIP":"10.220.42.88","phase":"Running","conditions":[{"type":"Ready","status":"True"}]}}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer k8sSrv.Close()

	prov, err := NewHTTPK8sStorageProvisioner(k8sSrv.URL, "tok", true, "")
	if err != nil {
		t.Fatalf("NewHTTPK8sStorageProvisioner: %v", err)
	}
	pool := prebuild.NewPool(nil, nil)
	_ = pool.Register(prebuild.GoldenSnapshot{
		TemplateName:          "cpp-50mloc",
		SnapshotName:          "golden-50mloc-snap-01",
		SnapshotClass:         "powerstore-snapclass",
		SnapshotContentHandle: "powerstore-vol-01/snap-991",
		StorageClass:          "powerstore-ext4",
		Size:                  "150Gi",
		MaxClones:             32,
	})
	relay := sshrelay.NewRelay()
	qMgr := quotas.NewManager(quotas.GroupQuota{MaxWorkspaces: 10, MaxCPU: 128, MaxMemoryGiB: 512, MaxStorageGiB: 2000})

	mgr := NewManager(Config{
		StorageClass:       "powerstore-ext4",
		LabResourceCap:     false,
		AgentExecutionMode: "in-pod",
		K8sStorage:         prov,
		Prebuilds:          pool,
		Quotas:             qMgr,
		Relay:              relay,
	})

	ws, err := mgr.Create(CreateRequest{Name: "ws-core", TemplateName: "cpp-50mloc", CPU: 16, MemoryGiB: 48, StorageGiB: 150}, "bob@corp.internal", []string{"eng"})
	if err != nil {
		t.Fatalf("Create in-pod thin-cloned workspace: %v", err)
	}
	if !sawVSC || !sawVS || pvcDataSource["name"] != "snap-"+ws.Name {
		t.Fatalf("expected cross-namespace PowerStore thin-clone VSC+VS+PVC dataSource, got vsc=%v vs=%v ds=%+v", sawVSC, sawVS, pvcDataSource)
	}
	if podLimits["cpu"] != "16" || podLimits["memory"] != "48Gi" {
		t.Fatalf("expected real 16 vCPU / 48Gi Pod limits for 50M-LOC workspace, got %+v", podLimits)
	}
	if int64(podUID) != ws.UID || ws.PodIP != "10.220.42.88" || ws.IDEPort != 3100 {
		t.Fatalf("unexpected in-pod UID/PodIP/IDEPort: podUID=%v ws=%+v", podUID, ws)
	}
	ep, ok := relay.Lookup(ws.Name)
	if !ok || ep.Host != "10.220.42.88" || ep.Port != 2222 {
		t.Fatalf("expected sshrelay pointing to in-pod 10.220.42.88:2222, got %+v (ok=%v)", ep, ok)
	}

	_, _ = mgr.Create(CreateRequest{Name: "ws-core-2", CPU: 8, MemoryGiB: 16, StorageGiB: 50}, "bob@corp.internal", []string{"eng"})
	page1, cur := mgr.ListPaginated("", 1)
	if len(page1) != 1 || cur == "" {
		t.Fatalf("expected 1 item + next cursor, got len=%d cur=%q", len(page1), cur)
	}
	page2, cur2 := mgr.ListPaginated(cur, 1)
	if len(page2) != 1 || page2[0].Name == page1[0].Name || cur2 != "" {
		t.Fatalf("unexpected page2=%+v cur2=%q", page2, cur2)
	}

	if err := mgr.Delete(ws.Name, "bob@corp.internal"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	avail := pool.Available()
	if len(avail) != 1 || avail[0].ActiveClones != 0 {
		t.Fatalf("expected thin-clone slot released back to 0 active clones, got %+v", avail)
	}
}
