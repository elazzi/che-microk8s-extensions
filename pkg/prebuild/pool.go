// SPDX-License-Identifier: EPL-2.0

package prebuild

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
)

// GoldenSnapshot represents a warm, pre-built Dell PowerStore CSI VolumeSnapshot
// ready to be thin-cloned into a developer's per-workspace PVC in seconds.
// For 300-user x 50M-LOC monorepos, setting MaxClones (e.g. 32) allows up to MaxClones
// workspaces to thin-clone the same golden snapshot concurrently while respecting
// Dell PowerStore's per-snapshot thin-clone family fan-out cap.
type GoldenSnapshot struct {
	ID                    string    `json:"id"`
	TemplateName          string    `json:"template_name"`
	SnapshotName          string    `json:"snapshot_name"`
	SnapshotNamespace     string    `json:"snapshot_namespace"`
	SnapshotClass         string    `json:"snapshot_class"`
	SnapshotContentHandle string    `json:"snapshot_content_handle,omitempty"`
	StorageClass          string    `json:"storage_class"`
	Size                  string    `json:"size"`
	MaxClones             int       `json:"max_clones,omitempty"`
	ActiveClones          int       `json:"active_clones,omitempty"`
	CreatedAt             time.Time `json:"created_at"`
	ExpiresAt             time.Time `json:"expires_at"`
	ClaimedBy             string    `json:"claimed_by,omitempty"`
}

func (s *GoldenSnapshot) effectiveMaxClones() int {
	if s.MaxClones > 1 {
		return s.MaxClones
	}
	return 1
}

func (s *GoldenSnapshot) hasCapacity() bool {
	if s.MaxClones > 1 {
		return s.ActiveClones < s.MaxClones
	}
	return s.ClaimedBy == "" && s.ActiveClones < 1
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
	mu        sync.Mutex
	items     []*GoldenSnapshot
	audit     audit.Recorder
	clock     func() time.Time
	stateFile string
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

// SetStateFile loads persisted prebuilds and saves future mutations atomically.
func (p *Pool) SetStateFile(path string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stateFile = strings.TrimSpace(path)
	if p.stateFile == "" {
		return nil
	}
	raw, err := os.ReadFile(p.stateFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var loaded []*GoldenSnapshot
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return err
	}
	p.items = loaded
	return nil
}

func (p *Pool) persistLocked() {
	if p.stateFile == "" {
		return
	}
	if dir := filepath.Dir(p.stateFile); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o750)
	}
	raw, err := json.MarshalIndent(p.items, "", "  ")
	if err != nil {
		return
	}
	tmp := p.stateFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o640) == nil {
		_ = os.Rename(tmp, p.stateFile)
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
	p.mu.Lock()
	if snap.ID == "" {
		snap.ID = fmt.Sprintf("%s-%d-%d", snap.SnapshotName, now.UnixNano(), len(p.items)+1)
	}
	copySnap := snap
	p.items = append(p.items, &copySnap)
	p.persistLocked()
	p.mu.Unlock()
	return nil
}

// Claim atomically claims or leases a thin-clone slot on the freshest unexpired
// PowerStore VolumeSnapshot with remaining capacity for req.TemplateName.
func (p *Pool) Claim(_ context.Context, req ClaimRequest) (*ClaimResponse, error) {
	if strings.TrimSpace(req.TemplateName) == "" || strings.TrimSpace(req.TargetNamespace) == "" || strings.TrimSpace(req.TargetPVCName) == "" {
		return nil, fmt.Errorf("template_name, target_namespace, and target_pvc_name are required")
	}
	now := p.clock().UTC()

	p.mu.Lock()
	var chosen *GoldenSnapshot
	for _, s := range p.items {
		if s.TemplateName != req.TemplateName || !s.hasCapacity() || !now.Before(s.ExpiresAt) {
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
	chosen.ActiveClones++
	if chosen.effectiveMaxClones() == 1 {
		chosen.ClaimedBy = req.Actor
	}
	claimedCopy := *chosen
	p.persistLocked()
	p.mu.Unlock()

	pvc := BuildClonedPVCManifest(req.TargetNamespace, req.TargetPVCName, claimedCopy)

	if p.audit != nil {
		_ = p.audit.Record(audit.Event{
			Action:    "prebuild.claimed",
			Actor:     req.Actor,
			Workspace: req.TargetPVCName,
			Namespace: req.TargetNamespace,
			Outcome:   "allowed",
			Reason:    fmt.Sprintf("claimed PowerStore VolumeSnapshot %s (%d/%d clones)", claimedCopy.SnapshotName, claimedCopy.ActiveClones, claimedCopy.effectiveMaxClones()),
			Details: map[string]any{
				"template":      claimedCopy.TemplateName,
				"snapshot_name": claimedCopy.SnapshotName,
				"storage_class": claimedCopy.StorageClass,
				"active_clones": claimedCopy.ActiveClones,
				"max_clones":    claimedCopy.effectiveMaxClones(),
			},
		})
	}

	return &ClaimResponse{
		Snapshot:    claimedCopy,
		PVCManifest: pvc,
	}, nil
}

// ReleaseClone decrements ActiveClones when a thin-cloned workspace PVC is deleted.
func (p *Pool) ReleaseClone(snapshotIDOrName string) {
	key := strings.TrimSpace(snapshotIDOrName)
	if key == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.items {
		if s.ID == key || s.SnapshotName == key {
			if s.ActiveClones > 0 {
				s.ActiveClones--
			}
			if s.ActiveClones == 0 && s.effectiveMaxClones() == 1 {
				s.ClaimedBy = ""
			}
			p.persistLocked()
			return
		}
	}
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
				"app.kubernetes.io/part-of":         "che-microk8s-extensions",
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

// Available returns all currently unexpired snapshots that still have thin-clone capacity.
func (p *Pool) Available() []GoldenSnapshot {
	now := p.clock().UTC()
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]GoldenSnapshot, 0, len(p.items))
	for _, s := range p.items {
		if s.hasCapacity() && now.Before(s.ExpiresAt) {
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
