// SPDX-License-Identifier: EPL-2.0

package prebuild

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
)

func TestPool_AtomicClaimAndPowerStorePVCManifest(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	auditLog, _ := audit.NewLogger(audit.Config{RingCapacity: 16})
	pool := NewPool(auditLog, func() time.Time { return now })

	// Register one expired snapshot and two fresh snapshots.
	_ = pool.Register(GoldenSnapshot{
		TemplateName: "java-backend-copilot",
		SnapshotName: "java-warm-expired",
		CreatedAt:    now.Add(-30 * time.Hour),
		ExpiresAt:    now.Add(-1 * time.Hour),
	})
	_ = pool.Register(GoldenSnapshot{
		TemplateName: "java-backend-copilot",
		SnapshotName: "java-warm-v1",
		CreatedAt:    now.Add(-2 * time.Hour),
		ExpiresAt:    now.Add(12 * time.Hour),
	})
	_ = pool.Register(GoldenSnapshot{
		TemplateName: "java-backend-copilot",
		SnapshotName: "java-warm-v2-freshest",
		CreatedAt:    now.Add(-10 * time.Minute),
		ExpiresAt:    now.Add(12 * time.Hour),
	})

	if got := len(pool.Available()); got != 2 {
		t.Fatalf("expected 2 fresh available snapshots, got %d", got)
	}

	// Concurrent claims must never double-allocate the same PowerStore snapshot.
	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		claimed   []string
		claimErrs int
	)
	for _, user := range []string{"alice@corp.example", "bob@corp.example", "carol@corp.example"} {
		wg.Add(1)
		go func(u string) {
			defer wg.Done()
			res, err := pool.Claim(context.Background(), ClaimRequest{
				TemplateName:    "java-backend-copilot",
				TargetNamespace: "dev-che",
				TargetPVCName:   "claim-" + u,
				Actor:           u,
			})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				claimErrs++
				return
			}
			claimed = append(claimed, res.Snapshot.SnapshotName)
			spec := res.PVCManifest["spec"].(map[string]any)
			ds := spec["dataSource"].(map[string]string)
			if ds["kind"] != "VolumeSnapshot" || ds["apiGroup"] != "snapshot.storage.k8s.io" {
				t.Errorf("unexpected PowerStore VolumeSnapshot dataSource: %+v", ds)
			}
		}(user)
	}
	wg.Wait()

	if len(claimed) != 2 || claimErrs != 1 {
		t.Fatalf("expected 2 unique claims and 1 exhausted error, got claimed=%v errs=%d", claimed, claimErrs)
	}
	if claimed[0] == claimed[1] {
		t.Fatalf("double-claimed snapshot: %v", claimed)
	}
}


func TestPool_300ConcurrentThinClonesAcrossBoundedLineages(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	pool := NewPool(nil, func() time.Time { return now })

	// Register 10 golden 50M-LOC snapshots, each allowing up to 32 PowerStore thin clones (320 total capacity).
	for i := 0; i < 10; i++ {
		if err := pool.Register(GoldenSnapshot{
			TemplateName:          "monorepo-50mloc",
			SnapshotName:          "monorepo-golden-" + time.Duration(i).String(),
			SnapshotContentHandle: "vol-50m/snap-" + time.Duration(i).String(),
			MaxClones:             32,
			CreatedAt:             now.Add(time.Duration(i) * time.Minute),
			ExpiresAt:             now.Add(12 * time.Hour),
		}); err != nil {
			t.Fatalf("Register: %v", err)
		}
	}

	var wg sync.WaitGroup
	errs := make(chan error, 300)
	ids := make(chan string, 300)
	for u := 0; u < 300; u++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res, err := pool.Claim(context.Background(), ClaimRequest{
				TemplateName:    "monorepo-50mloc",
				TargetNamespace: "user-che",
				TargetPVCName:   "ws-pvc",
				Actor:           "dev@corp.internal",
			})
			if err != nil {
				errs <- err
				return
			}
			ids <- res.Snapshot.ID
		}(u)
	}
	wg.Wait()
	close(errs)
	close(ids)

	for err := range errs {
		t.Fatalf("unexpected thin-clone claim failure under 300-user load: %v", err)
	}
	count := 0
	for id := range ids {
		count++
		pool.ReleaseClone(id)
	}
	if count != 300 {
		t.Fatalf("expected 300 thin-clone claims, got %d", count)
	}
}
