// SPDX-License-Identifier: EPL-2.0

package prebuild

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
)

// GoldenSnapshot represents a warm, pre-built Dell PowerStore CSI VolumeSnapshot
// ready to be thin-cloned into a developer's per-workspace PVC in seconds.
type GoldenSnapshot struct {
	ID                string    `json:"id"`
	TemplateName      string    `json:"template_name"`
	SnapshotName      string    `json:"snapshot_name"`
	SnapshotNamespace string    `json:"snapshot_namespace"`
	SnapshotClass     string    `json:"snapshot_class"`
	StorageClass      string    `json:"storage_class"`
	Size              string    `json:"size"`
	CreatedAt         time.Time `json:"created_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	ClaimedBy         string    `json:"claimed_by,omitempty"`
}

// ClaimRequest asks the pool for a warm PowerStore VolumeSnapshot PVC spec for a user workspace.
type ClaimRequest struct {
	TemplateName    string `json:"template_name"`
	TargetNamespace string `json:"target_namespace"`
	TargetPVCName   string `json:"target_pvc_name"`
	Actor           string `json:"actor"`
}

// ClaimResponse returns the claimed GoldenSnapshot and the ready-to-apply Kubernetes PVC manifest
// backed by PowerStore CSI thin-clone (`dataSource.kind: VolumeSnapshot`).
type ClaimResponse struct {
	Snapshot    GoldenSnapshot `json:"snapshot"`
	PVCManifest map[string]any `json:"pvc_manifest"`
}

// Pool manages warm Dell PowerStore CSI VolumeSnapshots per DevWorkspace template.
type Pool struct {
	mu    sync.Mutex
	items []*GoldenSnapshot
	audit audit.Recorder
	clock func() time.Time
}

// NewPool constructs a PowerStore CSI prebuild snapshot Pool.
func NewPool(auditRec audit.Recorder, clock func() time.Time) *Pool {
	if clock == nil {
		clock = time.Now
	}
	return &Pool{
		audit: auditRec,
		clock: clock,
	}
}

// Register adds a ready golden PowerStore CSI VolumeSnapshot into the pool.
func (p *Pool) Register(snap GoldenSnapshot) error {
	if strings.TrimSpace(snap.TemplateName) == "" || strings.TrimSpace(snap.SnapshotName) == "" {
		return fmt.Errorf("template_name and snapshot_name are required")
	}
	if strings.TrimSpace(snap.StorageClass) == "" {
		snap.StorageClass = "powerstore-ext4"
	}
	if strings.TrimSpace(snap.SnapshotClass) == "" {
		snap.SnapshotClass = "powerstore-snapclass"
	}
	if strings.TrimSpace(snap.Size) == "" {
		snap.Size = "30Gi"
	}
	now := p.clock().UTC()
	if snap.CreatedAt.IsZero() {
		snap.CreatedAt = now
	}
	if snap.ExpiresAt.IsZero() {
		snap.ExpiresAt = now.Add(24 * time.Hour)
	}
	if snap.ID == "" {
		snap.ID = fmt.Sprintf("%s-%d", snap.SnapshotName, now.UnixNano())
	}

	p.mu.Lock()
	copySnap := snap
	p.items = append(p.items, &copySnap)
	p.mu.Unlock()
	return nil
}

// Claim atomically claims the freshest unexpired PowerStore VolumeSnapshot for req.TemplateName
// and returns a Kubernetes PVC manifest configured to thin-clone from it.
func (p *Pool) Claim(_ context.Context, req ClaimRequest) (*ClaimResponse, error) {
	if strings.TrimSpace(req.TemplateName) == "" || strings.TrimSpace(req.TargetNamespace) == "" || strings.TrimSpace(req.TargetPVCName) == "" {
		return nil, fmt.Errorf("template_name, target_namespace, and target_pvc_name are required")
	}
	now := p.clock().UTC()

	p.mu.Lock()
	var chosen *GoldenSnapshot
	for _, s := range p.items {
		if s.TemplateName != req.TemplateName || s.ClaimedBy != "" || !now.Before(s.ExpiresAt) {
			continue
		}
		if chosen == nil || s.CreatedAt.After(chosen.CreatedAt) {
			chosen = s
		}
	}
	if chosen == nil {
		p.mu.Unlock()
		return nil, fmt.Errorf("no fresh warm PowerStore prebuild snapshot available for template %q", req.TemplateName)
	}
	chosen.ClaimedBy = req.Actor
	claimedCopy := *chosen
	p.mu.Unlock()

	pvc := BuildClonedPVCManifest(req.TargetNamespace, req.TargetPVCName, claimedCopy)

	if p.audit != nil {
		_ = p.audit.Record(audit.Event{
			Action:    "prebuild.claimed",
			Actor:     req.Actor,
			Workspace: req.TargetPVCName,
			Namespace: req.TargetNamespace,
			Outcome:   "allowed",
			Reason:    fmt.Sprintf("claimed PowerStore VolumeSnapshot %s", claimedCopy.SnapshotName),
			Details: map[string]any{
				"template":      claimedCopy.TemplateName,
				"snapshot_name": claimedCopy.SnapshotName,
				"storage_class": claimedCopy.StorageClass,
			},
		})
	}

	return &ClaimResponse{
		Snapshot:    claimedCopy,
		PVCManifest: pvc,
	}, nil
}

// BuildClonedPVCManifest builds a Kubernetes PersistentVolumeClaim manifest that thin-clones
// a PowerStore CSI VolumeSnapshot into targetNamespace/targetPVCName.
func BuildClonedPVCManifest(targetNamespace, targetPVCName string, snap GoldenSnapshot) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "PersistentVolumeClaim",
		"metadata": map[string]any{
			"name":      targetPVCName,
			"namespace": targetNamespace,
			"labels": map[string]string{
				"app.kubernetes.io/part-of":        "che-microk8s-extensions",
				"prebuild.che.eclipse.org/template": snap.TemplateName,
			},
		},
		"spec": map[string]any{
			"storageClassName": snap.StorageClass,
			"accessModes":      []string{"ReadWriteOnce"},
			"resources": map[string]any{
				"requests": map[string]string{
					"storage": snap.Size,
				},
			},
			"dataSource": map[string]string{
				"apiGroup": "snapshot.storage.k8s.io",
				"kind":     "VolumeSnapshot",
				"name":     snap.SnapshotName,
			},
		},
	}
}

// Available returns all currently unclaimed, unexpired snapshots.
func (p *Pool) Available() []GoldenSnapshot {
	now := p.clock().UTC()
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]GoldenSnapshot, 0, len(p.items))
	for _, s := range p.items {
		if s.ClaimedBy == "" && now.Before(s.ExpiresAt) {
			out = append(out, *s)
		}
	}
	return out
}

// HTTPHandler exposes GET /v1/prebuilds, POST /v1/prebuilds, and POST /v1/prebuilds/claim.
func (p *Pool) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/prebuilds", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(p.Available())
		case http.MethodPost:
			var snap GoldenSnapshot
			if err := json.NewDecoder(r.Body).Decode(&snap); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if err := p.Register(snap); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "registered"})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/v1/prebuilds/claim", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req ClaimRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := p.Claim(r.Context(), req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	return mux
}
