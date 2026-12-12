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
	if sum.CPU != 8 || sum.Workspaces != 1 || sum.StorageGiB != 40 {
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

func TestQuotas_StoppedWorkspaceRetainsStorageAndPerUserOverride(t *testing.T) {
	mgr := NewManager(GroupQuota{MaxWorkspaces: 3, MaxCPU: 8, MaxMemoryGiB: 16, MaxStorageGiB: 60})

	// 1. Allocate ws-1 (8 CPU, 40 GiB storage) -> uses 100% of CPU and 40/60 GiB storage
	if _, err := mgr.CheckAndAllocate(Allocation{
		Workspace: "ws-1", OwnerUPN: "bob@corp.internal", CPU: 8, MemoryGiB: 16, StorageGiB: 40,
	}, nil); err != nil {
		t.Fatalf("ws-1 alloc: %v", err)
	}

	// 2. SuspendCompute("ws-1"): frees all 8 CPU, while keeping 40 GiB storage allocated!
	mgr.SuspendCompute("bob@corp.internal", "ws-1")
	u := mgr.Usage("bob@corp.internal", nil)
	if u.CPU != 0 || u.Workspaces != 0 || u.TotalVolumes != 1 || u.StorageGiB != 40 {
		t.Fatalf("expected CPU=0, Workspaces=0, TotalVolumes=1, StorageGiB=40 while stopped, got %+v", u)
	}

	// 3. Bob tries to create ws-2 requesting 30 GiB storage -> DENIED (40 + 30 = 70 > 60 GiB)!
	if _, err := mgr.CheckAndAllocate(Allocation{
		Workspace: "ws-2", OwnerUPN: "bob@corp.internal", CPU: 4, MemoryGiB: 8, StorageGiB: 30,
	}, nil); err == nil || !strings.Contains(err.Error(), "storage") {
		t.Fatalf("expected storage quota rejection while ws-1 is stopped, got: %v", err)
	}

	// 4. Grant Bob an individual per-user quota override of 200 GiB storage -> ws-2 now SUCCEEDS!
	if err := mgr.SetUserQuota(UserQuota{
		UserUPN: "bob@corp.internal", MaxWorkspaces: 4, MaxCPU: 16, MaxMemoryGiB: 32, MaxStorageGiB: 200,
	}); err != nil {
		t.Fatalf("SetUserQuota: %v", err)
	}
	sum, err := mgr.CheckAndAllocate(Allocation{
		Workspace: "ws-2", OwnerUPN: "bob@corp.internal", CPU: 4, MemoryGiB: 8, StorageGiB: 30,
	}, nil)
	if err != nil {
		t.Fatalf("expected per-user quota override to permit ws-2, got: %v", err)
	}
	if sum.StorageGiB != 70 || sum.TotalVolumes != 2 || sum.Workspaces != 1 {
		t.Fatalf("unexpected post-override usage: %+v", sum)
	}
}
