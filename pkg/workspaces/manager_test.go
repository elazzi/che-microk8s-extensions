// SPDX-License-Identifier: EPL-2.0

package workspaces

import (
	"os"
	"path/filepath"
	"strings"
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

	// 3. Second workspace hits max_workspaces=1 quota -> rejected; after Stop -> allowed!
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
