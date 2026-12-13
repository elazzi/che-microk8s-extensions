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

// KeyValuePersister abstracts pluggable HA state persistence (FileStore or PostgresStore).
type KeyValuePersister interface {
	LoadJSON(key string, dst any) (bool, error)
	SaveJSON(key string, val any) error
}

type versionedKeyValuePersister interface {
	PeekRevision(key string) (uint64, bool, error)
	LoadVersionedJSON(key string, dst any) (uint64, bool, error)
}

// DefaultMaxClonesPerSnapshot is the default PowerStore CSI thin-clone fan-out cap per golden snapshot.
const DefaultMaxClonesPerSnapshot = 32

// Pool manages warm Dell PowerStore CSI VolumeSnapshots per DevWorkspace template.
type Pool struct {
	mu              sync.Mutex
	items           []*GoldenSnapshot
	defaultMaxClone int
	audit           audit.Recorder
	clock           func() time.Time
	stateFile       string
	persister       KeyValuePersister
	lastRev         uint64
	lastSync        time.Time
	onChange        func()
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

// SetDefaultMaxClones dynamically updates the default thin-clone fan-out cap for newly registered snapshots.
func (p *Pool) SetDefaultMaxClones(n int) {
	if n < 1 {
		return
	}
	p.mu.Lock()
	p.defaultMaxClone = n
	p.mu.Unlock()
}

// DefaultMaxClones returns the current default thin-clone fan-out cap.
func (p *Pool) DefaultMaxClones() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.defaultMaxClone > 0 {
		return p.defaultMaxClone
	}
	return DefaultMaxClonesPerSnapshot
}

// SetOnChange registers an optional callback invoked after prebuild pool mutations.
func (p *Pool) SetOnChange(fn func()) {
	p.mu.Lock()
	p.onChange = fn
	p.mu.Unlock()
}

// SetPersister attaches an HA Store (e.g. PostgresStore) using key "prebuilds".
func (p *Pool) SetPersister(persister KeyValuePersister) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.persister = persister
	p.lastRev = 0
	p.lastSync = time.Time{}
	if persister == nil {
		return nil
	}
	var loaded []*GoldenSnapshot
	if vp, isVP := persister.(versionedKeyValuePersister); isVP {
		rev, ok, err := vp.LoadVersionedJSON("prebuilds", &loaded)
		if err != nil {
			return err
		}
		if ok {
			p.items = loaded
			p.lastRev = rev
			p.lastSync = time.Now()
			return nil
		}
	} else {
		ok, err := persister.LoadJSON("prebuilds", &loaded)
		if err != nil {
			return err
		}
		if ok {
			p.items = loaded
			p.lastSync = time.Now()
			return nil
		}
	}
	if len(p.items) > 0 {
		_ = persister.SaveJSON("prebuilds", p.items)
		if vp, isVP := persister.(versionedKeyValuePersister); isVP {
			if rev, found, err := vp.PeekRevision("prebuilds"); err == nil && found {
				p.lastRev = rev
				p.lastSync = time.Now()
			}
		}
	}
	return nil
}

// SetStateFile loads persisted prebuilds and saves future mutations atomically.
// When an HA Persister is attached and already holds "prebuilds", PostgreSQL remains authoritative.
func (p *Pool) SetStateFile(path string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stateFile = strings.TrimSpace(path)
	if p.persister != nil {
		if vp, isVP := p.persister.(versionedKeyValuePersister); isVP {
			if _, found, err := vp.PeekRevision("prebuilds"); err == nil && found {
				return nil
			}
		} else {
			var existing []*GoldenSnapshot
			if ok, err := p.persister.LoadJSON("prebuilds", &existing); err == nil && ok {
				return nil
			}
		}
	}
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
	if p.persister != nil {
		_ = p.persister.SaveJSON("prebuilds", p.items)
		if vp, isVP := p.persister.(versionedKeyValuePersister); isVP {
			if rev, found, err := vp.PeekRevision("prebuilds"); err == nil && found {
				p.lastRev = rev
				p.lastSync = time.Now()
			}
		}
	}
	return nil
}

func (p *Pool) persistLocked() {
	if p.persister != nil {
		_ = p.persister.SaveJSON("prebuilds", p.items)
		if vp, ok := p.persister.(versionedKeyValuePersister); ok {
			if rev, found, err := vp.PeekRevision("prebuilds"); err == nil && found {
				p.lastRev = rev
				p.lastSync = time.Now()
			}
		}
	}
	if p.onChange != nil {
		go p.onChange()
	}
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

func (p *Pool) syncFromPersister(force bool) {
	p.mu.Lock()
	persister := p.persister
	lastRev := p.lastRev
	recent := !force && !p.lastSync.IsZero() && time.Since(p.lastSync) < 120*time.Millisecond
	p.mu.Unlock()
	if persister == nil || recent {
		return
	}
	vp, ok := persister.(versionedKeyValuePersister)
	if !ok {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.lastSync = time.Now()
		var loaded []*GoldenSnapshot
		if okLoad, err := persister.LoadJSON("prebuilds", &loaded); err == nil && okLoad {
			p.items = loaded
		}
		return
	}
	rev, found, err := vp.PeekRevision("prebuilds")
	if err != nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lastSync = time.Now()
	if !found || (rev == p.lastRev && rev == lastRev) {
		return
	}
	var loaded []*GoldenSnapshot
	loadedRev, okLoad, lerr := vp.LoadVersionedJSON("prebuilds", &loaded)
	if lerr != nil || !okLoad {
		return
	}
	p.items = loaded
	p.lastRev = loadedRev
}

// Register adds a ready golden PowerStore CSI VolumeSnapshot into the pool.
func (p *Pool) Register(snap GoldenSnapshot) error {
	p.syncFromPersister(true)
	if strings.TrimSpace(snap.TemplateName) == "" || strings.TrimSpace(snap.SnapshotName) == "" {
		return fmt.Errorf("template_name and snapshot_name are required")
	}
	snap.TemplateName = strings.TrimSpace(snap.TemplateName)
	snap.SnapshotName = strings.TrimSpace(snap.SnapshotName)
	snap.SnapshotContentHandle = strings.TrimSpace(snap.SnapshotContentHandle)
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
	if snap.MaxClones <= 0 && p.defaultMaxClone > 0 {
		snap.MaxClones = p.defaultMaxClone
	}
	if snap.ID == "" {
		snap.ID = fmt.Sprintf("%s-%d-%d", snap.SnapshotName, now.UnixNano(), len(p.items)+1)
	}
	copySnap := snap
	p.items = append(p.items, &copySnap)
	p.persistLocked()
	p.mu.Unlock()
	return nil
}

// Delete removes a prebuild snapshot by ID (or SnapshotName) and persists the deletion.
func (p *Pool) Delete(id string) error {
	p.syncFromPersister(true)
	key := strings.TrimSpace(id)
	if key == "" {
		return fmt.Errorf("prebuild id is required")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	idx := -1
	for i, s := range p.items {
		if s != nil && (s.ID == key || s.SnapshotName == key) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("prebuild %q not found", key)
	}
	p.items = append(p.items[:idx], p.items[idx+1:]...)
	p.persistLocked()
	return nil
}

// Claim atomically claims or leases a thin-clone slot on the freshest unexpired
// PowerStore VolumeSnapshot with remaining capacity for req.TemplateName.
func (p *Pool) Claim(_ context.Context, req ClaimRequest) (*ClaimResponse, error) {
	p.syncFromPersister(true)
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
	p.syncFromPersister(true)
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
	p.syncFromPersister(false)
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

// HTTPHandler exposes GET/POST/DELETE /v1/prebuilds and POST /v1/prebuilds/claim.
func (p *Pool) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	handleDelete := func(w http.ResponseWriter, id string) {
		id = strings.TrimSpace(id)
		if id == "" {
			http.Error(w, "id query parameter is required", http.StatusBadRequest)
			return
		}
		if err := p.Delete(id); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "deleted", "id": id})
	}

	mux.HandleFunc("/v1/prebuilds", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(p.Available())
		case http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
			var snap GoldenSnapshot
			if err := json.NewDecoder(r.Body).Decode(&snap); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if snap.ID == "" && strings.TrimSpace(snap.SnapshotName) != "" {
				snap.ID = fmt.Sprintf("%s-%d", strings.TrimSpace(snap.SnapshotName), p.clock().UTC().UnixNano())
			}
			if err := p.Register(snap); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "registered", "id": snap.ID})
		case http.MethodDelete:
			handleDelete(w, r.URL.Query().Get("id"))
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/v1/prebuilds/claim", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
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
	mux.HandleFunc("/v1/prebuilds/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			handleDelete(w, strings.TrimPrefix(r.URL.Path, "/v1/prebuilds/"))
			return
		}
		http.NotFound(w, r)
	})
	return mux
}
