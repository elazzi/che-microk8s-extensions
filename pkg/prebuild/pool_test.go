// SPDX-License-Identifier: EPL-2.0

package prebuild

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
	"github.com/elazzi/che-microk8s-extensions/pkg/store"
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

func TestPool_MultiReplicaHASyncDeleteAndHTTPHandler(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	haStore, _ := store.NewFileStore("")

	// Auto-migrate local prebuilds.json into HA store
	stateFile := filepath.Join(t.TempDir(), "prebuilds.json")
	seed := NewPool(nil, clock)
	_ = seed.SetStateFile(stateFile)
	_ = seed.Register(GoldenSnapshot{
		ID:                    "pb-seed-1",
		TemplateName:          "go-microservices-cdp",
		SnapshotName:          "snap-go-v1",
		SnapshotContentHandle: "vol-123/snap-456",
		MaxClones:             4,
	})

	rep1 := NewPool(nil, clock)
	rep1.SetOnChange(func() {})
	if err := rep1.SetPersister(haStore); err != nil {
		t.Fatalf("rep1 SetPersister: %v", err)
	}
	if err := rep1.SetStateFile(stateFile); err != nil {
		t.Fatalf("rep1 SetStateFile: %v", err)
	}

	rep2 := NewPool(nil, clock)
	if err := rep2.SetPersister(haStore); err != nil {
		t.Fatalf("rep2 SetPersister: %v", err)
	}
	avail := rep2.Available()
	if len(avail) != 1 || avail[0].SnapshotContentHandle != "vol-123/snap-456" {
		t.Fatalf("expected rep2 to see migrated prebuild with SnapshotContentHandle, got %+v", avail)
	}

	// Register via HTTP POST on rep1
	h1 := rep1.HTTPHandler()
	h2 := rep2.HTTPHandler()

	postBody := `{"id":"pb-http-2","template_name":"python-data-ml","snapshot_name":"snap-py-v1","snapshot_content_handle":"ps-handle-99"}`
	postRec := httptest.NewRecorder()
	h1.ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/v1/prebuilds", bytes.NewBufferString(postBody)))
	if postRec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/prebuilds failed: %d %s", postRec.Code, postRec.Body.String())
	}

	// Claim via HTTP POST on rep2!
	claimBody := `{"template_name":"python-data-ml","target_namespace":"alice-che","target_pvc_name":"ws-ml-pvc","actor":"alice@corp"}`
	claimRec := httptest.NewRecorder()
	h2.ServeHTTP(claimRec, httptest.NewRequest(http.MethodPost, "/v1/prebuilds/claim", bytes.NewBufferString(claimBody)))
	if claimRec.Code != http.StatusOK {
		t.Fatalf("POST /v1/prebuilds/claim on rep2 failed: %d %s", claimRec.Code, claimRec.Body.String())
	}
	// Release single-clone snapshot & verify available again
	rep1.ReleaseClone("pb-http-2")
	rep1.ReleaseClone("")

	// Delete via HTTP DELETE ?id=pb-http-2 on rep2 -> vanishes on rep1
	delRec := httptest.NewRecorder()
	h2.ServeHTTP(delRec, httptest.NewRequest(http.MethodDelete, "/v1/prebuilds?id=pb-http-2", nil))
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/prebuilds?id=pb-http-2 failed: %d %s", delRec.Code, delRec.Body.String())
	}
	time.Sleep(130 * time.Millisecond)
	getRec := httptest.NewRecorder()
	h1.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/v1/prebuilds", nil))
	var list []GoldenSnapshot
	_ = json.Unmarshal(getRec.Body.Bytes(), &list)
	if len(list) != 1 || list[0].ID != "pb-seed-1" {
		t.Fatalf("expected only pb-seed-1 remaining across HA replicas, got %+v", list)
	}

	// Delete via path /v1/prebuilds/pb-seed-1 + error branches (400, 404, 405)
	pathDel := httptest.NewRecorder()
	h1.ServeHTTP(pathDel, httptest.NewRequest(http.MethodDelete, "/v1/prebuilds/pb-seed-1", nil))
	if pathDel.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/prebuilds/pb-seed-1 failed: %d", pathDel.Code)
	}

	for _, tc := range []struct {
		method string
		target string
		body   string
		want   int
	}{
		{http.MethodPost, "/v1/prebuilds", `{bad`, http.StatusBadRequest},
		{http.MethodPost, "/v1/prebuilds", `{"template_name":""}`, http.StatusBadRequest},
		{http.MethodDelete, "/v1/prebuilds", ``, http.StatusBadRequest},
		{http.MethodDelete, "/v1/prebuilds?id=missing", ``, http.StatusNotFound},
		{http.MethodPut, "/v1/prebuilds", ``, http.StatusMethodNotAllowed},
		{http.MethodGet, "/v1/prebuilds/claim", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/prebuilds/claim", `{bad`, http.StatusBadRequest},
		{http.MethodPost, "/v1/prebuilds/claim", `{"template_name":"none","target_namespace":"n","target_pvc_name":"p"}`, http.StatusNotFound},
		{http.MethodGet, "/v1/prebuilds/other", ``, http.StatusNotFound},
	} {
		rec := httptest.NewRecorder()
		h1.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.target, bytes.NewBufferString(tc.body)))
		if rec.Code != tc.want {
			t.Fatalf("%s %s: expected %d, got %d (%s)", tc.method, tc.target, tc.want, rec.Code, rec.Body.String())
		}
	}

	if err := rep1.Delete(""); err == nil {
		t.Fatal("expected empty Delete error")
	}
	if _, err := rep1.Claim(context.Background(), ClaimRequest{}); err == nil {
		t.Fatal("expected empty ClaimRequest error")
	}
	corrupt := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(corrupt, []byte("{bad"), 0o600)
	if err := NewPool(nil, nil).SetStateFile(corrupt); err == nil {
		t.Fatal("expected corrupt stateFile error")
	}
}

func TestPool_SetDefaultMaxClones(t *testing.T) {
	p := NewPool(nil, nil)
	if got := p.DefaultMaxClones(); got != DefaultMaxClonesPerSnapshot {
		t.Fatalf("DefaultMaxClones = %d, want %d", got, DefaultMaxClonesPerSnapshot)
	}
	p.SetDefaultMaxClones(0) // ignored
	p.SetDefaultMaxClones(16)
	if got := p.DefaultMaxClones(); got != 16 {
		t.Fatalf("DefaultMaxClones after Set = %d, want 16", got)
	}
	if err := p.Register(GoldenSnapshot{TemplateName: "go", SnapshotName: "snap-16"}); err != nil {
		t.Fatal(err)
	}
	if len(p.items) != 1 || p.items[0].MaxClones != 16 {
		t.Fatalf("registered snapshot MaxClones = %+v, want 16", p.items)
	}
}
