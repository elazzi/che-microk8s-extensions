// SPDX-License-Identifier: EPL-2.0

package lifecycle

import (
	"context"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
)

type fakeDormancyActions struct {
	marked    []string
	snapshots []string
	deleted   []string
}

func (f *fakeDormancyActions) MarkDormant(_ context.Context, ns, name string, _ time.Time) error {
	f.marked = append(f.marked, ns+"/"+name)
	return nil
}

func (f *fakeDormancyActions) CreatePowerStoreSnapshot(_ context.Context, ns, name, snap string) error {
	f.snapshots = append(f.snapshots, ns+"/"+name+":"+snap)
	return nil
}

func (f *fakeDormancyActions) DeleteWorkspace(_ context.Context, ns, name string) error {
	f.deleted = append(f.deleted, ns+"/"+name)
	return nil
}

func TestDormancyReconciler_TwoStageWithPowerStoreBackup(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	actions := &fakeDormancyActions{}
	auditLog, err := audit.NewLogger(audit.Config{RingCapacity: 32})
	if err != nil {
		t.Fatalf("new audit logger: %v", err)
	}

	rec, err := NewDormancyReconciler(
		DormancyConfig{
			TimeTilDormant:       14 * 24 * time.Hour,
			DeleteGracePeriod:    7 * 24 * time.Hour,
			SnapshotBeforeDelete: true,
		},
		actions,
		auditLog,
		func() time.Time { return now },
	)
	if err != nil {
		t.Fatalf("NewDormancyReconciler: %v", err)
	}

	ws := &DormancyRecord{
		Workspace:      "old-java-ws",
		Namespace:      "alice-che",
		Owner:          "alice@corp.example",
		LastActivityAt: now.Add(-10 * 24 * time.Hour),
	}

	// Day 10: still active, no dormancy action.
	if err := rec.Evaluate(context.Background(), ws); err != nil {
		t.Fatalf("day 10 eval: %v", err)
	}
	if ws.DormantSince != nil || len(actions.marked) != 0 {
		t.Fatalf("expected no dormancy at day 10")
	}

	// Day 15: marked dormant with 7-day grace period.
	now = now.Add(5 * 24 * time.Hour)
	if err := rec.Evaluate(context.Background(), ws); err != nil {
		t.Fatalf("day 15 eval: %v", err)
	}
	if ws.DormantSince == nil || len(actions.marked) != 1 || len(actions.deleted) != 0 {
		t.Fatalf("expected dormant mark only at day 15, got marked=%v deleted=%v", actions.marked, actions.deleted)
	}

	// Day 23 (past 7-day grace): takes PowerStore CSI snapshot then deletes workspace.
	now = now.Add(8 * 24 * time.Hour)
	if err := rec.Evaluate(context.Background(), ws); err != nil {
		t.Fatalf("day 23 eval: %v", err)
	}
	if !ws.Deleted || len(actions.snapshots) != 1 || len(actions.deleted) != 1 {
		t.Fatalf("expected PowerStore snapshot + delete at day 23, got snaps=%v deleted=%v", actions.snapshots, actions.deleted)
	}

	evts := auditLog.Recent(10, audit.Filter{})
	if len(evts) != 2 {
		t.Fatalf("expected 2 audit events (dormant + autodelete), got %d", len(evts))
	}
}
