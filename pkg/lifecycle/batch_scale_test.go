// SPDX-License-Identifier: EPL-2.0

package lifecycle

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

type countingPersister struct {
	saves atomic.Int64
	loads atomic.Int64
}

func (p *countingPersister) LoadJSON(_ string, _ any) (bool, error) {
	p.loads.Add(1)
	return false, nil
}

func (p *countingPersister) SaveJSON(_ string, _ any) error {
	p.saves.Add(1)
	return nil
}

// TestRecordActivityBatch_400WorkspacesSingleFlush proves that polling 400 concurrent
// workspaces writes lifecycle_state to the HA store exactly ONCE per cycle instead of 400x.
func TestRecordActivityBatch_400WorkspacesSingleFlush(t *testing.T) {
	cp := &countingPersister{}
	ctrl, err := NewController(Config{
		DefaultIdleTTL:     30 * time.Minute,
		DefaultMaxLifetime: 12 * time.Hour,
		Patcher:            &DryRunPatcher{},
	})
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	ctrl.SetPersister(cp)

	const n = 400
	batch := make([]ActivityHeartbeat, 0, n)
	now := time.Now().UTC()
	for i := 0; i < n; i++ {
		batch = append(batch, ActivityHeartbeat{
			Workspace:         fmt.Sprintf("ws-user-%03d", i),
			Namespace:         fmt.Sprintf("user-%03d-che", i),
			Actor:             fmt.Sprintf("user%03d@corp.internal", i),
			Source:            "in-pod-agent",
			ActiveConnections: 1,
			LastActivity:      now,
			Timestamp:         now,
		})
	}

	got := ctrl.RecordActivityBatch(batch)
	if got != n {
		t.Fatalf("expected %d recorded heartbeats, got %d", n, got)
	}
	if saves := cp.saves.Load(); saves != 1 {
		t.Fatalf("expected exactly 1 HA SaveJSON flush for 400 workspaces, got %d", saves)
	}
	if len(ctrl.Workspaces()) != n {
		t.Fatalf("expected %d workspace states tracked, got %d", n, len(ctrl.Workspaces()))
	}
}
