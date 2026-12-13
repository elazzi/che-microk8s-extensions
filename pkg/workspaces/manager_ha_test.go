// SPDX-License-Identifier: EPL-2.0

package workspaces

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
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
	"github.com/elazzi/che-microk8s-extensions/pkg/buildlog"
	"github.com/elazzi/che-microk8s-extensions/pkg/prebuild"
	"github.com/elazzi/che-microk8s-extensions/pkg/quotas"
	"github.com/elazzi/che-microk8s-extensions/pkg/sshrelay"
	"github.com/elazzi/che-microk8s-extensions/pkg/templates"
)

type memWSPersister struct {
	mu   sync.Mutex
	data map[string][]byte
	revs map[string]uint64
}

func newMemWSPersister() *memWSPersister {
	return &memWSPersister{
		data: make(map[string][]byte),
		revs: make(map[string]uint64),
	}
}

func (p *memWSPersister) LoadJSON(key string, dst any) (bool, error) {
	_, ok, err := p.LoadVersionedJSON(key, dst)
	return ok, err
}

func (p *memWSPersister) SaveJSON(key string, val any) error {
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

func (p *memWSPersister) PeekRevision(key string) (uint64, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rev, ok := p.revs[key]
	return rev, ok, nil
}

func (p *memWSPersister) LoadVersionedJSON(key string, dst any) (uint64, bool, error) {
	p.mu.Lock()
	raw, ok := p.data[key]
	rev := p.revs[key]
	p.mu.Unlock()
	if !ok {
		return 0, false, nil
	}
	return rev, true, json.Unmarshal(raw, dst)
}

func TestWorkspaces_HAStartStopBatchDynamicStorageQuotaSyncAndActivity(t *testing.T) {
	var k8sMu sync.Mutex
	existingNS := make(map[string]string) // ns -> owner-upn
	existingQuotas := make(map[string]map[string]string)
	var lastPVCStorageClass, lastSnapClass string

	k8sSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k8sMu.Lock()
		defer k8sMu.Unlock()

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces":
			var doc struct {
				Metadata struct {
					Name        string            `json:"name"`
					Annotations map[string]string `json:"annotations"`
				} `json:"metadata"`
			}
			_ = json.NewDecoder(r.Body).Decode(&doc)
			if _, exists := existingNS[doc.Metadata.Name]; exists {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"reason":"AlreadyExists"}`))
				return
			}
			existingNS[doc.Metadata.Name] = doc.Metadata.Annotations["che.microk8s.io/owner-upn"]
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
			return

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/namespaces/") && !strings.Contains(strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/"), "/"):
			ns := strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/")
			owner, ok := existingNS[ns]
			if !ok {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{
					"name":        ns,
					"annotations": map[string]string{"che.microk8s.io/owner-upn": owner},
				},
			})
			return

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/resourcequotas"):
			parts := strings.Split(r.URL.Path, "/")
			ns := parts[4]
			if _, exists := existingQuotas[ns]; exists {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"reason":"AlreadyExists"}`))
				return
			}
			var doc struct {
				Spec struct {
					Hard map[string]string `json:"hard"`
				} `json:"spec"`
			}
			_ = json.NewDecoder(r.Body).Decode(&doc)
			existingQuotas[ns] = doc.Spec.Hard
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
			return

		case r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/resourcequotas/user-storage-quota"):
			parts := strings.Split(r.URL.Path, "/")
			ns := parts[4]
			var doc struct {
				Spec struct {
					Hard map[string]string `json:"hard"`
				} `json:"spec"`
			}
			_ = json.NewDecoder(r.Body).Decode(&doc)
			existingQuotas[ns] = doc.Spec.Hard
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
			return

		case r.Method == http.MethodPost && r.URL.Path == "/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents":
			var doc map[string]any
			_ = json.NewDecoder(r.Body).Decode(&doc)
			if sp, ok := doc["spec"].(map[string]any); ok {
				lastSnapClass, _ = sp["volumeSnapshotClassName"].(string)
			}
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/persistentvolumeclaims"):
			var doc map[string]any
			_ = json.NewDecoder(r.Body).Decode(&doc)
			if sp, ok := doc["spec"].(map[string]any); ok {
				lastPVCStorageClass, _ = sp["storageClassName"].(string)
			}
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/pods/ws-"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":{"podIP":"10.220.11.44","phase":"Running","conditions":[{"type":"Ready","status":"True"}]}}`))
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

	persister := newMemWSPersister()
	qMgr := quotas.NewManager(quotas.GroupQuota{MaxWorkspaces: 5, MaxCPU: 32, MaxMemoryGiB: 64, MaxStorageGiB: 300})
	tplReg := templates.NewRegistry(nil)
	_, _ = tplReg.Publish(templates.TemplateVersion{
		TemplateName:  "go-preset-tpl",
		Version:       "v1.2.0",
		CopilotPolicy: "allowed",
		Presets: []templates.Preset{
			{Name: "medium", Default: true, Parameters: map[string]string{"CPU": "6", "RAM": "12Gi", "STORAGE": "40Gi"}},
		},
	})
	pool := prebuild.NewPool(nil, nil)
	_ = pool.Register(prebuild.GoldenSnapshot{
		TemplateName:          "go-preset-tpl",
		SnapshotName:          "golden-go-snap",
		SnapshotClass:         "default-snapclass",
		SnapshotContentHandle: "ps-vol/handle-77",
		MaxClones:             16,
	})
	auditLog, _ := audit.NewLogger(audit.Config{})
	defer auditLog.Close()
	bLogs := buildlog.NewStore(100, nil)
	relayA := sshrelay.NewRelay()
	relayB := sshrelay.NewRelay()

	var changeEvents atomic.Int32
	var activityCalls atomic.Int32

	mgrA := NewManager(Config{
		StorageClass:       "initial-sc",
		LabResourceCap:     true,
		AgentExecutionMode: "in-pod",
		K8sStorage:         prov,
		Prebuilds:          pool,
		Templates:          tplReg,
		Quotas:             qMgr,
		Relay:              relayA,
		BuildLogs:          bLogs,
		Audit:              auditLog,
		Persister:          persister,
		IsTeamLeaderOf: func(leader, member string) bool {
			return strings.EqualFold(leader, "lead@corp.internal") && strings.EqualFold(member, "alice@corp.internal")
		},
		OnChange: func(_ string, _ *Workspace) {
			changeEvents.Add(1)
		},
	})
	if err := mgrA.SetStateFile(filepath.Join(t.TempDir(), "ws-a.json")); err != nil {
		t.Fatalf("mgrA SetStateFile: %v", err)
	}
	mgrA.SetDynamicStorageConfig(func() (string, string) {
		return "powerstore-nvme", "powerstore-snap-v2"
	})
	mgrA.SetOnActivity(func(owner, workspace, template, ideType string, copilot, prebuildUsed bool, mins float64) {
		if owner != "" && workspace != "" && template == "go-preset-tpl" && ideType == "windows-vscode-ssh" && copilot && prebuildUsed && mins > 0 {
			activityCalls.Add(1)
		}
	})

	// Before Alice creates any workspace, her namespace doesn't exist -> SyncUserResourceQuota returns nil cleanly!
	if err := mgrA.SyncUserResourceQuota(context.Background(), ""); err != nil {
		t.Fatalf("empty owner SyncUserResourceQuota: %v", err)
	}
	if err := mgrA.SyncUserResourceQuota(context.Background(), "alice@corp.internal"); err != nil {
		t.Fatalf("non-existent namespace SyncUserResourceQuota expected nil, got %v", err)
	}

	// Create workspace using preset defaults + dynamic StorageClass/SnapshotClass
	ws, err := mgrA.Create(CreateRequest{Name: "ws-dyn-ha", TemplateName: "go-preset-tpl"}, "alice@corp.internal", nil)
	if err != nil {
		t.Fatalf("Create ws-dyn-ha: %v", err)
	}
	if ws.CPU != 6 || ws.MemoryGiB != 12 || ws.StorageGiB != 40 || ws.StorageClass != "powerstore-nvme" {
		t.Fatalf("unexpected resolved preset/storage fields: %+v", ws)
	}
	k8sMu.Lock()
	gotSC, gotSnap := lastPVCStorageClass, lastSnapClass
	k8sMu.Unlock()
	if gotSC != "powerstore-nvme" || gotSnap != "powerstore-snap-v2" {
		t.Fatalf("expected dynamic storage/snap classes applied, got sc=%q snap=%q", gotSC, gotSnap)
	}
	if activityCalls.Load() != 1 {
		t.Fatalf("expected onActivity fired on Create, got %d", activityCalls.Load())
	}

	// Now Alice's namespace exists -> updating per-user quota + calling SyncUserResourceQuota patches K8s ResourceQuota live!
	_ = qMgr.SetUserQuota(quotas.UserQuota{
		UserUPN: "alice@corp.internal", MaxWorkspaces: 8, MaxCPU: 48, MaxMemoryGiB: 96, MaxStorageGiB: 500,
	})
	if err := mgrA.SyncUserResourceQuota(nil, "alice@corp.internal"); err != nil {
		t.Fatalf("live SyncUserResourceQuota failed: %v", err)
	}
	aliceNS := UserNamespaceForUPN("alice@corp.internal")
	k8sMu.Lock()
	patchedHard := existingQuotas[aliceNS]
	k8sMu.Unlock()
	if patchedHard["requests.storage"] != "500Gi" || patchedHard["limits.cpu"] != "48" {
		t.Fatalf("expected K8s ResourceQuota patched to 500Gi / 48 CPU, got %+v", patchedHard)
	}

	// Replica B joins sharing persister: sees ws-dyn-ha via syncFromPersister and NewManager hydration!
	mgrB := NewManager(Config{
		AgentExecutionMode: "in-pod",
		K8sStorage:         prov,
		Quotas:             qMgr,
		Relay:              relayB,
		Persister:          persister,
	})
	if _, ok := mgrB.Get(ws.Name); !ok {
		t.Fatalf("expected replica B to hydrate %s from persister", ws.Name)
	}

	// Stop on Replica A -> Start on Replica A (unauthorized user denied, Team Leader permitted!)
	if _, err := mgrA.Stop(ws.Name, "alice@corp.internal"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if _, err := mgrA.Start(ws.Name, "intruder@corp.internal", nil); err == nil {
		t.Fatalf("expected ErrForbidden when intruder starts Alice's workspace")
	}
	if _, err := mgrA.Start("no-such-ws", "alice@corp.internal", nil); err == nil {
		t.Fatalf("expected ErrNotFound starting missing workspace")
	}
	restarted, err := mgrA.Start(ws.Name, "lead@corp.internal", nil)
	if err != nil || restarted.Status != "running" || restarted.PodIP != "10.220.11.44" {
		t.Fatalf("Team Leader Start failed: ws=%+v err=%v", restarted, err)
	}
	if activityCalls.Load() != 2 {
		t.Fatalf("expected onActivity fired on Start too, got %d", activityCalls.Load())
	}

	// Wait >120ms and verify Replica B syncs mutation via syncFromPersister
	time.Sleep(140 * time.Millisecond)
	if list := mgrB.List(); len(list) != 1 || list[0].Status != "running" {
		t.Fatalf("expected replica B syncFromPersister to reflect running state, got %+v", list)
	}

	// HTTPHandler full matrix: pagination, POST /v1/ws, /v1/ws/<name>/stop, /v1/ws/<name>/start, /v1/ws/batch (stop, start, unsupported, delete)
	ws2, _ := mgrA.Create(CreateRequest{Name: "ws-dyn-ha-2", CPU: 2, MemoryGiB: 4, StorageGiB: 20}, "alice@corp.internal", nil)
	h := mgrA.HTTPHandler()
	doHTTP := func(method, path, body, email, role string) *httptest.ResponseRecorder {
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, path, bytes.NewBufferString(body))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		if email != "" {
			r.Header.Set("X-Forwarded-Email", email)
		}
		if role != "" {
			r.Header.Set("X-Che-Role", role)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}

	pageRec := doHTTP(http.MethodGet, "/v1/ws?limit=1", "", "alice@corp.internal", "user")
	if pageRec.Code != http.StatusOK || pageRec.Header().Get("X-Next-Cursor") == "" {
		t.Fatalf("expected paginated /v1/ws with X-Next-Cursor, got %d hdr=%q", pageRec.Code, pageRec.Header().Get("X-Next-Cursor"))
	}
	if rec := doHTTP(http.MethodPut, "/v1/ws", "", "alice@corp.internal", "user"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on PUT /v1/ws, got %d", rec.Code)
	}
	if rec := doHTTP(http.MethodPost, "/v1/ws", "{bad", "alice@corp.internal", "user"); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad JSON POST /v1/ws, got %d", rec.Code)
	}
	recCreate3 := doHTTP(http.MethodPost, "/v1/ws", `{"name":"ws-http-3","cpu":2,"memory_gib":4,"storage_gib":20}`, "alice@corp.internal", "user")
	if recCreate3.Code != http.StatusCreated {
		t.Fatalf("expected 201 on POST /v1/ws, got %d: %s", recCreate3.Code, recCreate3.Body.String())
	}
	var ws3 Workspace
	_ = json.Unmarshal(recCreate3.Body.Bytes(), &ws3)
	if rec := doHTTP(http.MethodPost, "/v1/ws/"+ws3.Name+"/stop", "", "alice@corp.internal", "user"); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on POST /v1/ws/%s/stop, got %d", ws3.Name, rec.Code)
	}
	if rec := doHTTP(http.MethodPost, "/v1/ws/"+ws3.Name+"/start", "", "alice@corp.internal", "user"); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on POST /v1/ws/%s/start, got %d: %s", ws3.Name, rec.Code, rec.Body.String())
	}
	if rec := doHTTP(http.MethodPatch, "/v1/ws/"+ws3.Name+"/unknown", "", "alice@corp.internal", "user"); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown sub-action, got %d", rec.Code)
	}

	// Batch operations
	if rec := doHTTP(http.MethodGet, "/v1/ws/batch", "", "alice@corp.internal", "user"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /v1/ws/batch, got %d", rec.Code)
	}
	if rec := doHTTP(http.MethodPost, "/v1/ws/batch", fmt.Sprintf(`{"action":"stop","names":[%q]}`, ws3.Name), "", "user"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on anonymous non-admin batch call, got %d", rec.Code)
	}
	if rec := doHTTP(http.MethodPost, "/v1/ws/batch", fmt.Sprintf(`{"action":"stop","names":[%q,%q]}`, ws3.Name, ws2.Name), "alice@corp.internal", "user"); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on batch stop, got %d", rec.Code)
	}
	if rec := doHTTP(http.MethodPost, "/v1/ws/batch", fmt.Sprintf(`{"action":"start","names":[%q,%q]}`, ws3.Name, ws2.Name), "alice@corp.internal", "user"); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on batch start, got %d", rec.Code)
	}
	if rec := doHTTP(http.MethodPost, "/v1/ws/batch", fmt.Sprintf(`{"action":"bogus","names":[%q]}`, ws3.Name), "alice@corp.internal", "user"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "unsupported batch action") {
		t.Fatalf("expected unsupported batch action result, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doHTTP(http.MethodPost, "/v1/ws/batch", fmt.Sprintf(`{"action":"delete","names":[%q,%q]}`, ws3.Name, ws2.Name), "alice@corp.internal", "user"); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on batch delete, got %d", rec.Code)
	}
	if rec := doHTTP(http.MethodDelete, "/v1/ws/"+ws.Name, "", "alice@corp.internal", "user"); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on single DELETE, got %d", rec.Code)
	}
	if changeEvents.Load() == 0 {
		t.Fatalf("expected OnChange events")
	}
}

func TestWorkspaces_LocalProcessSpawnEnsureAgentAndK8sTLSCA(t *testing.T) {
	dir := t.TempDir()
	dummyAgent := filepath.Join(dir, "dummy-agent.sh")
	if err := os.WriteFile(dummyAgent, []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
		t.Fatalf("write dummy agent: %v", err)
	}
	caPub := filepath.Join(dir, "ca.pub")
	_ = os.WriteFile(caPub, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest"), 0o600)

	wsRoot := filepath.Join(dir, "wsroot")
	relay := sshrelay.NewRelay()
	stateFile := filepath.Join(dir, "local-ws.json")

	mgr := NewManager(Config{
		WorkspacesRoot:     wsRoot,
		AgentBin:           dummyAgent,
		CAPubKeyFile:       caPub,
		LifecycleURL:       "http://127.0.0.1:18090",
		AgentExecutionMode: "local-process",
		Relay:              relay,
	})
	if err := mgr.SetStateFile(stateFile); err != nil {
		t.Fatalf("SetStateFile: %v", err)
	}
	// SyncUserResourceQuota in local-process mode (K8sStorage == nil) returns nil
	if err := mgr.SyncUserResourceQuota(context.Background(), "local@corp.internal"); err != nil {
		t.Fatalf("expected nil SyncUserResourceQuota in local-process mode, got %v", err)
	}

	ws, err := mgr.Create(CreateRequest{Name: "ws-local-proc"}, "local@corp.internal", nil)
	if err != nil {
		t.Fatalf("Create local-process ws: %v", err)
	}
	if ws.AgentMode != "local-process" || ws.SSHPort <= 0 {
		t.Fatalf("unexpected local-process workspace: %+v", ws)
	}

	// Stop kills the spawned process; Start respawns via ensureAgentLocked!
	if _, err := mgr.Stop(ws.Name, "local@corp.internal"); err != nil {
		t.Fatalf("Stop local-process ws: %v", err)
	}
	if _, err := mgr.Start(ws.Name, "local@corp.internal", nil); err != nil {
		t.Fatalf("Start local-process ws: %v", err)
	}

	// Also test ensureAgentLocked fast-path when SSHPort already has an active listener
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		defer ln.Close()
		livePort := ln.Addr().(*net.TCPAddr).Port
		mgr.mu.Lock()
		mgr.ensureAgentLocked(&Workspace{Name: "ws-prebound", OwnerUPN: "local@corp.internal", SSHPort: livePort, Status: "running"})
		mgr.mu.Unlock()
	}

	if err := mgr.Delete(ws.Name, "local@corp.internal"); err != nil {
		t.Fatalf("Delete local-process ws: %v", err)
	}

	// Test NewHTTPK8sStorageProvisioner CA certificate loading & validation
	if _, err := NewHTTPK8sStorageProvisioner("", "", false, ""); err == nil {
		t.Fatalf("expected error on empty baseURL")
	}
	if _, err := NewHTTPK8sStorageProvisioner("https://127.0.0.1:6443", "tok", false, filepath.Join(dir, "missing.crt")); err == nil {
		t.Fatalf("expected error on missing CA file")
	}
	badCA := filepath.Join(dir, "bad.crt")
	_ = os.WriteFile(badCA, []byte("not-a-pem"), 0o600)
	if _, err := NewHTTPK8sStorageProvisioner("https://127.0.0.1:6443", "tok", false, badCA); err == nil {
		t.Fatalf("expected error on invalid CA PEM")
	}

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	goodCA := filepath.Join(dir, "good.crt")
	_ = os.WriteFile(goodCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	if _, err := NewHTTPK8sStorageProvisioner("https://127.0.0.1:6443", "tok", false, goodCA); err != nil {
		t.Fatalf("expected valid CA PEM to succeed: %v", err)
	}
	if res := PodContainerResources(0, 0, true); res["limits"].(map[string]string)["cpu"] != "2000m" || res["limits"].(map[string]string)["memory"] != "2Gi" {
		t.Fatalf("expected lab resource cap 500m, got %+v", res)
	}
	if res := PodContainerResources(0, 0, false); res["limits"].(map[string]string)["cpu"] != "4" {
		t.Fatalf("expected default 4 CPU when labCap=false, got %+v", res)
	}
	if res := PodContainerResources(1, 1, false); res["requests"].(map[string]string)["cpu"] != "1" {
		t.Fatalf("expected minimum 1 CPU / 1Gi request floor, got %+v", res)
	}
}

func TestWorkspaces_K8sStorageEdgeCasesAndErrorBranches(t *testing.T) {
	errMode := atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch errMode.Load() {
		case 1:
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		case 2:
			if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/namespaces/") {
				_, _ = w.Write([]byte(`{"metadata":{"annotations":{"che.microk8s.io/owner-upn":"other@corp.internal"}}}`))
				return
			}
		}
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/pods/") {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"metadata":{"annotations":{"che.microk8s.io/owner-upn":"alice@corp.internal"}}}`))
	}))
	defer srv.Close()

	prov, err := NewHTTPK8sStorageProvisioner(srv.URL, "tok", true, "")
	if err != nil {
		t.Fatalf("NewHTTPK8sStorageProvisioner: %v", err)
	}

	// Long namespace + workspace (>63 chars VSC hash truncation) and SnapshotName-only branch
	longNS := strings.Repeat("a", 46) + "-12345678-che"
	if err := prov.EnsureWorkspaceVolumeAndPod(context.Background(), K8sVolumeSpec{
		Namespace:             longNS,
		OwnerUPN:              "alice@corp.internal",
		Workspace:             "ws-long-vsc-handle-name",
		SnapshotContentHandle: "ps/handle-long",
	}); err != nil {
		t.Fatalf("EnsureWorkspaceVolumeAndPod long VSC: %v", err)
	}
	if err := prov.EnsureWorkspaceVolumeAndPod(context.Background(), K8sVolumeSpec{
		Namespace:    longNS,
		OwnerUPN:     "alice@corp.internal",
		Workspace:    "ws-local-snap",
		SnapshotName: "existing-snap",
	}); err != nil {
		t.Fatalf("EnsureWorkspaceVolumeAndPod SnapshotName: %v", err)
	}
	if ip, ready, err := prov.GetWorkspacePodEndpoint(context.Background(), longNS, "ws-missing"); err != nil || ip != "" || ready {
		t.Fatalf("expected 404 pod endpoint to return empty nil, got ip=%q ready=%v err=%v", ip, ready, err)
	}
	if err := prov.DeleteWorkspacePodAndPVC(context.Background(), longNS, "ws-long-vsc-handle-name", ""); err != nil {
		t.Fatalf("DeleteWorkspacePodAndPVC empty pvcName + long VSC: %v", err)
	}

	// Validation & HTTP 500 error branches
	if _, _, err := prov.GetWorkspacePodEndpoint(context.Background(), "default", "ws"); err == nil {
		t.Fatal("expected reserved namespace error")
	}
	if err := prov.StopWorkspacePodKeepPVC(context.Background(), "default", "ws"); err == nil {
		t.Fatal("expected reserved namespace error on Stop")
	}
	if err := prov.DeleteWorkspacePodAndPVC(context.Background(), "default", "ws", ""); err == nil {
		t.Fatal("expected reserved namespace error on Delete")
	}
	if err := prov.SyncNamespaceResourceQuota(context.Background(), "", "", quotas.GroupQuota{}); err != nil {
		t.Fatalf("expected nil on empty namespace+owner: %v", err)
	}
	if err := prov.SyncNamespaceResourceQuota(context.Background(), "default", "alice@corp.internal", quotas.GroupQuota{}); err == nil {
		t.Fatal("expected reserved namespace error on SyncNamespaceResourceQuota")
	}
	errMode.Store(2)
	if err := prov.SyncNamespaceResourceQuota(context.Background(), "", "alice@corp.internal", quotas.GroupQuota{}); err == nil || !strings.Contains(err.Error(), "ownership mismatch") {
		t.Fatalf("expected ownership mismatch on SyncNamespaceResourceQuota, got %v", err)
	}
	errMode.Store(1)
	if _, _, err := prov.GetWorkspacePodEndpoint(context.Background(), longNS, "ws-1"); err == nil {
		t.Fatal("expected 500 error on GetWorkspacePodEndpoint")
	}
	if err := prov.StopWorkspacePodKeepPVC(context.Background(), longNS, "ws-1"); err == nil {
		t.Fatal("expected 500 error on StopWorkspacePodKeepPVC")
	}
	if err := prov.DeleteWorkspacePodAndPVC(context.Background(), longNS, "ws-1", "ws-ws-1-pvc"); err == nil {
		t.Fatal("expected 500 error on DeleteWorkspacePodAndPVC")
	}
	if err := prov.SyncNamespaceResourceQuota(context.Background(), longNS, "alice@corp.internal", quotas.GroupQuota{}); err == nil {
		t.Fatal("expected 500 error on SyncNamespaceResourceQuota")
	}

	// Manager validation & HTTP 404/403 status mapping branches
	mgr := NewManager(Config{WorkspacesRoot: t.TempDir()})
	if _, err := mgr.Create(CreateRequest{Name: "x"}, "alice@corp.internal", nil); err == nil {
		t.Fatal("expected invalid short workspace name error")
	}
	badState := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(badState, []byte("{bad"), 0o600)
	if err := mgr.SetStateFile(badState); err == nil {
		t.Fatal("expected SetStateFile JSON decode error")
	}
	h := mgr.HTTPHandler()
	for _, tc := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/v1/ws/missing", http.StatusNotFound},
		{http.MethodPost, "/v1/ws/missing/stop", http.StatusNotFound},
		{http.MethodPost, "/v1/ws/missing/start", http.StatusNotFound},
		{http.MethodDelete, "/v1/ws/missing", http.StatusNotFound},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.Header.Set("X-Forwarded-User", "alice@corp.internal")
		r.Header.Set("X-Che-Role", "user")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != tc.want {
			t.Fatalf("%s %s expected %d, got %d", tc.method, tc.path, tc.want, rec.Code)
		}
	}
}
