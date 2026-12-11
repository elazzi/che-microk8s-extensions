// SPDX-License-Identifier: EPL-2.0

package quotas

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestQuotas_EntraGroupResolutionEnforcementAndPersistence(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "quotas.json")
	mgr := NewManager(GroupQuota{MaxWorkspaces: 1, MaxCPU: 4, MaxMemoryGiB: 8, MaxStorageGiB: 30})
	if err := mgr.SetStateFile(statePath); err != nil {
		t.Fatalf("set state file: %v", err)
	}
	if err := mgr.SetGroupQuota(GroupQuota{
		EntraGroup:    "grp-platform",
		MaxWorkspaces: 2,
		MaxCPU:        16,
		MaxMemoryGiB:  32,
		MaxStorageGiB: 100,
	}); err != nil {
		t.Fatalf("set group quota: %v", err)
	}

	// First workspace succeeds
	sum, err := mgr.CheckAndAllocate(Allocation{
		Workspace: "ws-1", OwnerUPN: "alice@corp.example", CPU: 8, MemoryGiB: 16, StorageGiB: 40,
	}, []string{"grp-platform"})
	if err != nil {
		t.Fatalf("first allocation failed: %v", err)
	}
	if sum.CPU != 8 || sum.Workspaces != 1 {
		t.Fatalf("unexpected usage summary: %+v", sum)
	}

	// Second workspace exceeding CPU limit (8+12 > 16) is denied
	if _, err := mgr.CheckAndAllocate(Allocation{
		Workspace: "ws-2", OwnerUPN: "alice@corp.example", CPU: 12, MemoryGiB: 8, StorageGiB: 20,
	}, []string{"grp-platform"}); err == nil || !strings.Contains(err.Error(), "CPU") {
		t.Fatalf("expected CPU quota error, got: %v", err)
	}

	// Reload from disk and verify persisted quota + allocation survive restart
	mgr2 := NewManager(GroupQuota{})
	if err := mgr2.SetStateFile(statePath); err != nil {
		t.Fatalf("reload state file: %v", err)
	}
	if len(mgr2.ListQuotas()) != 1 {
		t.Fatalf("expected 1 persisted quota, got %d", len(mgr2.ListQuotas()))
	}
	if _, err := mgr2.CheckAndAllocate(Allocation{
		Workspace: "ws-2", OwnerUPN: "alice@corp.example", CPU: 8, MemoryGiB: 16, StorageGiB: 40,
	}, []string{"grp-platform"}); err != nil {
		t.Fatalf("valid second allocation after reload failed: %v", err)
	}
}
