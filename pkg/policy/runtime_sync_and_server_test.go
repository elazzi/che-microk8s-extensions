// SPDX-License-Identifier: EPL-2.0

package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
)

func TestPolicy_RuntimePolicyHotSyncReloadAndBlockThirdPartyAIToggle(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "policy.yaml")
	initialYAML := `requireCatalogTemplate: true
copilotProxyURL: "http://che-copilot-proxy.che-extensions.svc:3128"
copilotEntraGroups:
  - "local-copilot"
templates:
  go-microservices-cdp:
    copilotPolicy: "group-required"
    parameters:
      GO_VERSION:
        type: "string"
        default: "1.26"
`
	if err := os.WriteFile(yamlPath, []byte(initialYAML), 0o600); err != nil {
		t.Fatalf("write policy.yaml: %v", err)
	}

	store, err := NewFileConfigStore(yamlPath)
	if err != nil {
		t.Fatalf("NewFileConfigStore: %v", err)
	}
	engine, err := NewEngine(store, WithRequireCatalogTemplate(true), WithStampSecret([]byte("shared-test-stamp-secret-32bytes")))
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Before control-plane sync, UI-published template "eval-tpl-check" is denied under RequireCatalogTemplate!
	makeReq := func(tplName string, withOpenAIKey bool, groups []string) *AdmissionRequest {
		var envs []DevfileEnv
		if withOpenAIKey {
			envs = append(envs, DevfileEnv{Name: "OPENAI_API_KEY", Value: "sk-test"})
		}
		dw := DevWorkspace{
			Metadata: ObjectMeta{
				Name:        "ws-rt",
				Namespace:   "alice-che",
				Annotations: map[string]string{AnnotationTemplateName: tplName},
			},
			Spec: DevWorkspaceSpec{
				Template: DevWorkspaceTemplateSpec{
					Components: []DevfileComponent{
						{Name: "dev", Container: &DevfileContainer{Image: "busybox:1.37.0", Env: envs}},
					},
				},
			},
		}
		raw, _ := json.Marshal(dw)
		return &AdmissionRequest{
			UID:       "req-rt-1",
			Operation: "CREATE",
			UserInfo:  UserInfo{Username: "entra:alice@corp.internal", Groups: groups},
			Object:    raw,
		}
	}

	if resp := engine.Validate(makeReq("eval-tpl-check", false, []string{"payments-platform"})); resp.Allowed {
		t.Fatal("expected eval-tpl-check denied before runtime policy sync")
	}

	// Control-plane server serving GET /v1/internal/runtime-policy
	var mu sync.Mutex
	blockAI := false
	useMapTemplates := false
	cpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Che-Internal-Token") != "cp-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		b := blockAI
		asMap := useMapTemplates
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if asMap {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"templates": map[string]any{
					"go-microservices-cdp": map[string]any{"copilotPolicy": "group-required"},
					"eval-tpl-check":       map[string]any{"allowedEntraGroups": []string{"payments-platform"}, "copilotPolicy": "allowed"},
				},
				"copilot_groups": []string{"payments-platform"},
				"deployment_settings": map[string]any{
					"block_third_party_ai":    b,
					"copilot_enterprise_host": "corp.ghe.com",
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(RuntimePolicySnapshot{
			Templates: []RuntimeTemplateSpec{
				{TemplateName: "go-microservices-cdp", CopilotPolicy: "group-required"},
				{TemplateName: "eval-tpl-check", AllowedEntraGroups: []string{"payments-platform"}, CopilotPolicy: "allowed"},
			},
			CopilotGroups: []string{"payments-platform"},
			DeploymentSettings: &RuntimeDeploymentSettings{
				BlockThirdPartyAI:     &b,
				CopilotEnterpriseHost: "corp.ghe.com",
			},
		})
	}))
	defer cpSrv.Close()

	// Sync once (block_third_party_ai = false, eval-tpl-check published)
	if err := engine.SyncControlPlaneOnce(context.Background(), "", "cp-secret"); err != nil {
		t.Fatalf("empty URL SyncControlPlaneOnce: %v", err)
	}
	if err := engine.SyncControlPlaneOnce(context.Background(), cpSrv.URL, "wrong"); err == nil {
		t.Fatal("expected error with wrong internal token")
	}
	if err := engine.SyncControlPlaneOnce(context.Background(), cpSrv.URL, "cp-secret"); err != nil {
		t.Fatalf("SyncControlPlaneOnce: %v", err)
	}

	// Now eval-tpl-check IS admitted for payments-platform AND OPENAI_API_KEY is permitted while block_third_party_ai=false!
	if resp := engine.Mutate(makeReq("eval-tpl-check", true, []string{"payments-platform"})); !resp.Allowed {
		t.Fatalf("expected eval-tpl-check + OPENAI_API_KEY allowed when block_third_party_ai=false, got %+v", resp.Status)
	}
	// Reloading YAML from disk MUST preserve runtime-synced eval-tpl-check AND static GO_VERSION parameter!
	if err := store.Reload(); err != nil {
		t.Fatalf("store.Reload: %v", err)
	}
	if _, ok := store.Get().Templates["eval-tpl-check"]; !ok {
		t.Fatal("expected store.Reload to preserve runtime-synced eval-tpl-check")
	}
	if _, ok := store.Get().Templates["go-microservices-cdp"].Parameters["GO_VERSION"]; !ok {
		t.Fatal("expected static GO_VERSION parameter schema preserved across runtime sync")
	}

	// Flip block_third_party_ai = true & object-map format and verify StartControlPlaneSync background loop updates it!
	mu.Lock()
	blockAI = true
	useMapTemplates = true
	mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	engine.StartControlPlaneSync(ctx, "", "cp-secret", time.Second)
	engine.StartControlPlaneSync(ctx, cpSrv.URL, "cp-secret", 20*time.Millisecond)
	deadline := time.Now().Add(400 * time.Millisecond)
	for time.Now().Before(deadline) {
		if len(store.Get().ForbiddenEnvVars) > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()

	if resp := engine.Validate(makeReq("eval-tpl-check", true, []string{"payments-platform"})); resp.Allowed {
		t.Fatal("expected OPENAI_API_KEY blocked once block_third_party_ai flipped back to true")
	}

	// Config validation & Set branches
	if err := NormalizeAndValidateConfig(nil); err == nil {
		t.Fatal("expected error on nil PolicyConfig")
	}
	minV, maxV := 10.0, 2.0
	for _, badCfg := range []*PolicyConfig{
		{Templates: map[string]TemplateRule{"t": {CopilotPolicy: "bogus"}}},
		{Templates: map[string]TemplateRule{"t": {Parameters: map[string]ParameterSchema{"p": {Type: "float"}}}}},
		{Templates: map[string]TemplateRule{"t": {Parameters: map[string]ParameterSchema{"p": {Type: "number", Min: &minV, Max: &maxV}}}}},
		{Templates: map[string]TemplateRule{"t": {Parameters: map[string]ParameterSchema{"p": {Regex: "["}}}}},
	} {
		if _, err := NewConfigStore(badCfg); err == nil {
			t.Fatalf("expected validation failure for %+v", badCfg)
		}
		if err := store.Set(badCfg); err == nil {
			t.Fatalf("expected store.Set failure for %+v", badCfg)
		}
	}
	if err := store.Set(&PolicyConfig{Templates: map[string]TemplateRule{"ok": {CopilotPolicy: "allowed"}}}); err != nil {
		t.Fatalf("store.Set valid: %v", err)
	}
}

func TestPolicy_ServerHTTPHandlerLowercaseProxyAndOverrideSecurity(t *testing.T) {
	t.Setenv("CHE_INTERNAL_API_TOKEN", "policy-int-tok")
	auditLog, err := audit.NewLogger(audit.Config{})
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	defer auditLog.Close()

	store, err := NewConfigStore(&PolicyConfig{
		CopilotProxyURL:    "http://proxy:3128",
		CopilotEntraGroups: []string{"local-copilot"},
		Templates: map[string]TemplateRule{
			"std-tpl": {CopilotPolicy: "allowed"},
		},
	})
	if err != nil {
		t.Fatalf("NewConfigStore: %v", err)
	}
	engine, err := NewEngine(store, WithAuditRecorder(auditLog))
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	srv := NewServer(engine, auditLog)
	h := srv.Handler()

	// Health, Metrics, and internal-token-guarded /v1/audit
	for _, path := range []string{"/healthz", "/readyz", "/metrics"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", path, rec.Code)
		}
	}
	unauthAudit := httptest.NewRecorder()
	h.ServeHTTP(unauthAudit, httptest.NewRequest(http.MethodGet, "/v1/audit", nil))
	if unauthAudit.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /v1/audit, got %d", unauthAudit.Code)
	}
	authAudit := httptest.NewRecorder()
	auditReq := httptest.NewRequest(http.MethodGet, "/v1/audit", nil)
	auditReq.Header.Set("Authorization", "Bearer policy-int-tok")
	h.ServeHTTP(authAudit, auditReq)
	if authAudit.Code != http.StatusOK {
		t.Fatalf("expected 200 on Bearer-authenticated /v1/audit, got %d", authAudit.Code)
	}

	// Admission HTTP error branches (405, 400 malformed, 400 nil request, 413 payload > 4MiB)
	rec405 := httptest.NewRecorder()
	h.ServeHTTP(rec405, httptest.NewRequest(http.MethodGet, "/validate", nil))
	if rec405.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec405.Code)
	}
	rec400 := httptest.NewRecorder()
	h.ServeHTTP(rec400, httptest.NewRequest(http.MethodPost, "/validate", bytes.NewBufferString("{bad")))
	if rec400.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad JSON, got %d", rec400.Code)
	}
	recNilReq := httptest.NewRecorder()
	h.ServeHTTP(recNilReq, httptest.NewRequest(http.MethodPost, "/validate", bytes.NewBufferString(`{"apiVersion":"admission.k8s.io/v1"}`)))
	if recNilReq.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on nil AdmissionReview.request, got %d", recNilReq.Code)
	}
	rec413 := httptest.NewRecorder()
	h.ServeHTTP(rec413, httptest.NewRequest(http.MethodPost, "/mutate", bytes.NewReader(make([]byte, maxAdmissionBodyBytes+10))))
	if rec413.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized body, got %d", rec413.Code)
	}

	// Pod mutation stripping lowercase http_proxy + DevWorkspace lowercase proxy stripping & /validate rejection
	podObj := `{"apiVersion":"v1","kind":"Pod","metadata":{"generateName":"ws-pod-"},"spec":{"containers":[{"name":"dev","image":"busybox:1.37.0","env":[{"name":"http_proxy","value":"http://bypass:8080"},{"name":"KEEP_ME","value":"1"}],"envFrom":[{"secretRef":{"name":"devworkspace-secret"}}]}]}}`
	podRev, _ := json.Marshal(AdmissionReview{
		Request: &AdmissionRequest{
			UID:       "pod-1",
			Kind:      GroupVersionKind{Kind: "Pod"},
			Operation: "CREATE",
			Namespace: "alice-che",
			Object:    json.RawMessage(podObj),
		},
	})
	podMutRec := httptest.NewRecorder()
	h.ServeHTTP(podMutRec, httptest.NewRequest(http.MethodPost, "/mutate", bytes.NewReader(podRev)))
	if podMutRec.Code != http.StatusOK || !strings.Contains(podMutRec.Body.String(), `"allowed":true`) {
		t.Fatalf("expected Pod /mutate allowed, got %d: %s", podMutRec.Code, podMutRec.Body.String())
	}

	// DevWorkspace with lowercase https_proxy: /validate denies bypass, /mutate strips it & merges proxy vars!
	dwObj := `{"metadata":{"generateName":"dw-gen-","labels":{"rbac.che.eclipse.org/template-name":"std-tpl"}},"spec":{"template":{"attributes":{"controller.devfile.io/pod-overrides":{"spec":{"containers":[{"name":"c","env":[{"name":"no_proxy","value":"*"}]}]}}},"components":[{"name":"dev","container":{"image":"busybox","env":[{"name":"https_proxy","value":"http://evil"}],"envFrom":[{"configMapRef":{"name":"che-ssh-ca-pub"}}]}}]}}}`
	dwRev, _ := json.Marshal(AdmissionReview{
		Request: &AdmissionRequest{
			UID:       "dw-1",
			Operation: "CREATE",
			Namespace: "alice-che",
			UserInfo:  UserInfo{Username: "alice@corp.internal", Groups: []string{"local-copilot"}},
			Object:    json.RawMessage(dwObj),
		},
	})
	valRec := httptest.NewRecorder()
	h.ServeHTTP(valRec, httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(dwRev)))
	if strings.Contains(valRec.Body.String(), `"allowed":true`) {
		t.Fatalf("expected /validate to reject unstripped lowercase proxy bypass, got %s", valRec.Body.String())
	}
	mutRec := httptest.NewRecorder()
	h.ServeHTTP(mutRec, httptest.NewRequest(http.MethodPost, "/mutate", bytes.NewReader(dwRev)))
	if !strings.Contains(mutRec.Body.String(), `"allowed":true`) {
		t.Fatalf("expected /mutate to strip lowercase proxy and admit, got %s", mutRec.Body.String())
	}

	// Container securityContext escalation checks (allowPrivilegeEscalation, runAsNonRoot=false, runAsUser=0)
	for _, scJSON := range []string{
		`{"allowPrivilegeEscalation":true}`,
		`{"runAsNonRoot":false}`,
		`{"runAsUser":0}`,
	} {
		escDW := `{"metadata":{"name":"dw-esc","annotations":{"che.eclipse.org/template-name":"std-tpl"}},"spec":{"template":{"attributes":{"controller.devfile.io/container-overrides":{"securityContext":` + scJSON + `}}}}}`
		resp := engine.Validate(&AdmissionRequest{UID: "esc", Operation: "CREATE", Object: json.RawMessage(escDW)})
		if resp.Allowed {
			t.Fatalf("expected container-overrides %s to be denied", scJSON)
		}
	}
	if _, ok := asInt64(int64(5)); !ok {
		t.Fatal("expected asInt64(int64) true")
	}
	if _, ok := asInt64(int(5)); !ok {
		t.Fatal("expected asInt64(int) true")
	}
	if _, ok := asInt64(json.Number("5")); !ok {
		t.Fatal("expected asInt64(json.Number) true")
	}
	if _, ok := asInt64("not-a-number"); ok {
		t.Fatal("expected asInt64(string) false")
	}

	// Additional engine edge branches: nil request, DELETE operation passthrough, empty object, nil Engine methods
	var nilEngine *Engine
	if err := nilEngine.ApplyRuntimePolicy(RuntimePolicySnapshot{}); err == nil {
		t.Fatal("expected error on nil Engine.ApplyRuntimePolicy")
	}
	if err := nilEngine.SyncControlPlaneOnce(context.Background(), "http://127.0.0.1:9", ""); err == nil {
		t.Fatal("expected error on nil Engine.SyncControlPlaneOnce")
	}
	nilEngine.StartControlPlaneSync(context.Background(), "http://127.0.0.1:9", "", time.Second)
	if resp := engine.Validate(nil); resp.Allowed {
		t.Fatal("expected nil AdmissionRequest denied")
	}
	if resp := engine.Validate(&AdmissionRequest{UID: "del-1", Operation: "DELETE"}); !resp.Allowed {
		t.Fatal("expected DELETE operation allowed")
	}
	if resp := engine.Validate(&AdmissionRequest{UID: "empty-1", Operation: "CREATE"}); resp.Allowed {
		t.Fatal("expected empty object denied")
	}
	// Forbidden envFrom prefix (OPENAI_) and non-system secretRef on Pod
	badEnvFromPod := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"busybox","envFrom":[{"prefix":"OPENAI_","secretRef":{"name":"devworkspace-ok"}}]}]}}`
	if resp := engine.Validate(&AdmissionRequest{UID: "ef-1", Kind: GroupVersionKind{Kind: "Pod"}, Operation: "CREATE", Object: json.RawMessage(badEnvFromPod)}); resp.Allowed {
		t.Fatal("expected OPENAI_ prefix in envFrom to be denied")
	}
	badSecretPod := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"busybox","envFrom":[{"secretRef":{"name":"user-byo-keys"}}]}]}}`
	if resp := engine.Validate(&AdmissionRequest{UID: "ef-2", Kind: GroupVersionKind{Kind: "Pod"}, Operation: "CREATE", Object: json.RawMessage(badSecretPod)}); resp.Allowed {
		t.Fatal("expected unauthorized user secretRef in envFrom to be denied")
	}
}

func TestDecodeRuntimePolicySnapshot_SSHDeploymentSettings(t *testing.T) {
	// Standard array-templates JSON payload.
	raw := []byte(`{
		"templates": [{"template_name": "go-dev", "copilot_policy": "allowed"}],
		"ssh_cert_ttl": "8h",
		"routable_ipv4_cidr": "10.50.0.0/16",
		"ssh_relay_default": true,
		"deployment_settings": {
			"copilot_enterprise_host": "github.corp.example",
			"block_third_party_ai": true,
			"ssh_cert_ttl": "8h",
			"routable_ipv4_cidr": "10.50.0.0/16",
			"ssh_relay_default": true
		}
	}`)
	snap, err := decodeRuntimePolicySnapshotJSON(raw)
	if err != nil {
		t.Fatalf("decode standard snapshot: %v", err)
	}
	if snap.SSHCertTTL != "8h" || snap.RoutableIPv4CIDR != "10.50.0.0/16" || snap.SSHRelayDefault == nil || !*snap.SSHRelayDefault {
		t.Fatalf("unexpected top-level SSH fields: %+v", snap)
	}
	if snap.DeploymentSettings == nil || snap.DeploymentSettings.SSHCertTTL != "8h" || snap.DeploymentSettings.RoutableIPv4CIDR != "10.50.0.0/16" || snap.DeploymentSettings.SSHRelayDefault == nil || !*snap.DeploymentSettings.SSHRelayDefault {
		t.Fatalf("unexpected deployment_settings SSH fields: %+v", snap.DeploymentSettings)
	}

	// Map-encoded templates fallback payload.
	altRaw := []byte(`{
		"templates": {"go-dev": {"copilotPolicy": "allowed"}},
		"ssh_cert_ttl": "4h",
		"routable_ipv4_cidr": "10.60.0.0/16",
		"ssh_relay_default": false,
		"deployment_settings": {
			"ssh_cert_ttl": "4h",
			"routable_ipv4_cidr": "10.60.0.0/16",
			"ssh_relay_default": false
		}
	}`)
	altSnap, err := decodeRuntimePolicySnapshotJSON(altRaw)
	if err != nil {
		t.Fatalf("decode alt snapshot: %v", err)
	}
	if altSnap.SSHCertTTL != "4h" || altSnap.RoutableIPv4CIDR != "10.60.0.0/16" || altSnap.SSHRelayDefault == nil || *altSnap.SSHRelayDefault {
		t.Fatalf("unexpected alt top-level SSH fields: %+v", altSnap)
	}

	store, err := NewConfigStore(&PolicyConfig{})
	if err != nil {
		t.Fatalf("NewConfigStore: %v", err)
	}
	if err := store.ApplyRuntimePolicy(snap); err != nil {
		t.Fatalf("ApplyRuntimePolicy: %v", err)
	}
}
