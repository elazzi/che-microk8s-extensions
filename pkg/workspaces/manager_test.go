// SPDX-License-Identifier: EPL-2.0

package workspaces

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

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
