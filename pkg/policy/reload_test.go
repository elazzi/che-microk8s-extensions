// SPDX-License-Identifier: EPL-2.0

package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestFileConfigStore_HotReloadGrantsNewEntraGroupWithoutRestart(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "policy.yaml")
	initialYAML := `
requireCatalogTemplate: true
templates:
  data-science:
    allowedEntraGroups:
      - "entra-group:aaa"
    copilotPolicy: "denied"
`
	if err := os.WriteFile(cfgPath, []byte(initialYAML), 0o600); err != nil {
		t.Fatalf("write initial policy: %v", err)
	}

	store, err := NewFileConfigStore(cfgPath)
	if err != nil {
		t.Fatalf("NewFileConfigStore: %v", err)
	}
	engine, err := NewEngine(store)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	dwObj, _ := json.Marshal(map[string]any{
		"apiVersion": "workspace.devfile.io/v1alpha2",
		"kind":       "DevWorkspace",
		"metadata": map[string]any{
			"name":      "ds-ws",
			"namespace": "carol-che",
			"annotations": map[string]any{
				AnnotationTemplateName: "data-science",
			},
		},
		"spec": map[string]any{"started": true},
	})
	req := &AdmissionRequest{
		UID:       "reload-1",
		Operation: "CREATE",
		Namespace: "carol-che",
		Name:      "ds-ws",
		UserInfo: UserInfo{
			Username: "entra:carol@corp.example",
			Groups:   []string{"entra-group:bbb"},
		},
		Object: dwObj,
	}

	// Before reload: group bbb is denied.
	if resp := engine.Validate(req); resp.Allowed {
		t.Fatalf("expected carol (group bbb) denied before hot-reload")
	}

	// Simulate Kubernetes ConfigMap projection update granting group bbb.
	updatedYAML := `
requireCatalogTemplate: true
templates:
  data-science:
    allowedEntraGroups:
      - "entra-group:aaa"
      - "entra-group:bbb"
    copilotPolicy: "denied"
`
	if err := os.WriteFile(cfgPath, []byte(updatedYAML), 0o600); err != nil {
		t.Fatalf("write updated policy: %v", err)
	}
	if err := store.Reload(); err != nil {
		t.Fatalf("store.Reload: %v", err)
	}

	// After reload: group bbb is admitted immediately with zero restart.
	if resp := engine.Validate(req); !resp.Allowed {
		t.Fatalf("expected carol (group bbb) admitted after hot-reload, got %+v", resp.Status)
	}
}
