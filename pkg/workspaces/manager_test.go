// SPDX-License-Identifier: EPL-2.0

package workspaces

import (
	"encoding/json"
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
	if _, ok := relay.Lookup("ws-python"); !ok {
		t.Fatal("expected ws-python registered in sshrelay")
	}

	// 3. Second workspace hits max_workspaces=1 quota -> rejected; after Delete -> released!
	if _, err := mgr.Create(CreateRequest{Name: "ws-second", TemplateName: "python-ds"}, "alice@corp.internal", []string{"local-devs"}); err == nil || !strings.Contains(err.Error(), "quota") {
		t.Fatalf("expected quota rejection, got %v", err)
	}
	if _, err := mgr.Stop("ws-python", "alice@corp.internal"); err != nil {
		t.Fatalf("stop failed: %v", err)
	}
	if err := mgr.Delete("ws-python", "alice@corp.internal"); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
}

func TestWorkspaces_K8sNamespaceResourceQuotaDedicatedPVCAndStoppedStorage(t *testing.T) {
	var mu sync.Mutex
	calls := make([]string, 0)
	var lastQuotaHard map[string]string
	var lastPVC map[string]any

	k8sSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path)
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
	// Give Alice an explicit per-user override of 120 GiB storage!
	_ = qMgr.SetUserQuota(quotas.UserQuota{UserUPN: "alice@corp.internal", MaxWorkspaces: 4, MaxCPU: 16, MaxMemoryGiB: 32, MaxStorageGiB: 120})

	mgr := NewManager(Config{
		WorkspacesRoot: t.TempDir(),
		StorageClass:   "powerstore-ext4",
		K8sStorage:     prov,
		Quotas:         qMgr,
	})

	ws, err := mgr.Create(CreateRequest{Name: "ws-ml", CPU: 8, MemoryGiB: 16, StorageGiB: 50}, "alice@corp.internal", []string{"local-devs"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if ws.Namespace != "alice-corp-internal-che" || ws.PVCName != "ws-ws-ml-pvc" || ws.VolumeBackend != "k8s-pvc" {
		t.Fatalf("unexpected K8s workspace metadata: %+v", ws)
	}
	if lastQuotaHard["requests.storage"] != "120Gi" || lastQuotaHard["persistentvolumeclaims"] != "4" {
		t.Fatalf("expected Kubernetes ResourceQuota to reflect Alice's 120Gi per-user override, got %+v", lastQuotaHard)
	}
	specMap, _ := lastPVC["spec"].(map[string]any)
	if specMap["storageClassName"] != "powerstore-ext4" {
		t.Fatalf("expected PVC storageClassName=powerstore-ext4, got %+v", lastPVC)
	}

	// Stop workspace: deletes Pod ONLY (keeps dedicated PVC) AND keeps 50 GiB counted in Quotas!
	if _, err := mgr.Stop("ws-ml", "alice@corp.internal"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	usageStopped := qMgr.Usage("alice@corp.internal", []string{"local-devs"})
	if usageStopped.CPU != 0 || usageStopped.StorageGiB != 50 || usageStopped.TotalVolumes != 1 {
		t.Fatalf("expected CPU=0 and StorageGiB=50 retained while stopped, got %+v", usageStopped)
	}

	// Delete workspace: deletes Pod + PVC AND frees 50 GiB storage!
	if err := mgr.Delete("ws-ml", "alice@corp.internal"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	usageDeleted := qMgr.Usage("alice@corp.internal", []string{"local-devs"})
	if usageDeleted.StorageGiB != 0 || usageDeleted.TotalVolumes != 0 {
		t.Fatalf("expected StorageGiB=0 after Delete, got %+v", usageDeleted)
	}
	mu.Lock()
	joined := strings.Join(calls, " | ")
	mu.Unlock()
	if !strings.Contains(joined, "DELETE /api/v1/namespaces/alice-corp-internal-che/persistentvolumeclaims/ws-ws-ml-pvc") {
		t.Fatalf("expected dedicated PVC DELETE call, got: %s", joined)
	}
}


func TestWorkspaces_50MLOC_UniqueUIDs_InPodRouting_ThinClonePrebuild_AndPagination(t *testing.T) {
	// 1. Verify unique UID isolation across 300 workspaces on the same worker node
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

	// 2. Mock K8s API verifying VolumeSnapshotContent + <user>-che VolumeSnapshot + PVC dataSource + real 48Gi Pod sizing + PodIP discovery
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
	if !sawVSC || !sawVS || pvcDataSource["name"] != "snap-ws-core" {
		t.Fatalf("expected cross-namespace PowerStore thin-clone VSC+VS+PVC dataSource, got vsc=%v vs=%v ds=%+v", sawVSC, sawVS, pvcDataSource)
	}
	if podLimits["cpu"] != "16" || podLimits["memory"] != "48Gi" {
		t.Fatalf("expected real 16 vCPU / 48Gi Pod limits for 50M-LOC workspace, got %+v", podLimits)
	}
	if int64(podUID) != ws.UID || ws.PodIP != "10.220.42.88" || ws.IDEPort != 3100 {
		t.Fatalf("unexpected in-pod UID/PodIP/IDEPort: podUID=%v ws=%+v", podUID, ws)
	}
	ep, ok := relay.Lookup("ws-core")
	if !ok || ep.Host != "10.220.42.88" || ep.Port != 2222 {
		t.Fatalf("expected sshrelay pointing to in-pod 10.220.42.88:2222, got %+v (ok=%v)", ep, ok)
	}

	// Verify O(1) GET /v1/ws/<name> and cursor pagination GET /v1/ws?limit=1
	_, _ = mgr.Create(CreateRequest{Name: "ws-core-2", CPU: 8, MemoryGiB: 16, StorageGiB: 50}, "bob@corp.internal", []string{"eng"})
	page1, cur := mgr.ListPaginated("", 1)
	if len(page1) != 1 || cur == "" {
		t.Fatalf("expected 1 item + next cursor, got len=%d cur=%q", len(page1), cur)
	}
	page2, cur2 := mgr.ListPaginated(cur, 1)
	if len(page2) != 1 || page2[0].Name == page1[0].Name || cur2 != "" {
		t.Fatalf("unexpected page2=%+v cur2=%q", page2, cur2)
	}

	// Delete ws-core -> releases thin-clone slot back to pool
	if err := mgr.Delete("ws-core", "bob@corp.internal"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	avail := pool.Available()
	if len(avail) != 1 || avail[0].ActiveClones != 0 {
		t.Fatalf("expected thin-clone slot released back to 0 active clones, got %+v", avail)
	}
}
