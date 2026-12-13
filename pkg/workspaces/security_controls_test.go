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
