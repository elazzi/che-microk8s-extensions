// SPDX-License-Identifier: EPL-2.0

package lifecycle

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
)

const (
	// AnnotationDormant marks a workspace as dormant pending auto-deletion.
	AnnotationDormant = "controller.devfile.io/dormant"
	// AnnotationDeletingAt records the RFC3339 timestamp when a dormant workspace will be deleted.
	AnnotationDeletingAt = "controller.devfile.io/deleting-at"
)

// DormancyConfig configures two-stage FinOps dormancy and optional pre-delete PowerStore snapshot backup.
type DormancyConfig struct {
	TimeTilDormant      time.Duration
	DeleteGracePeriod   time.Duration
	SnapshotBeforeDelete bool
}

// DormancyActions abstracts cluster mutations for dormancy marking, snapshot backup, and deletion.
type DormancyActions interface {
	MarkDormant(ctx context.Context, namespace, name string, deletingAt time.Time) error
	CreatePowerStoreSnapshot(ctx context.Context, namespace, name, snapshotName string) error
	DeleteWorkspace(ctx context.Context, namespace, name string) error
}

// DormancyRecord tracks a workspace's dormancy & deletion timeline.
type DormancyRecord struct {
	Workspace      string     `json:"workspace"`
	Namespace      string     `json:"namespace"`
	Owner          string     `json:"owner"`
	LastActivityAt time.Time  `json:"last_activity_at"`
	DormantSince   *time.Time `json:"dormant_since,omitempty"`
	DeletingAt     *time.Time `json:"deleting_at,omitempty"`
	SnapshotTaken  string     `json:"snapshot_taken,omitempty"`
	Deleted        bool       `json:"deleted"`
}

// DormancyReconciler enforces two-stage workspace dormancy -> optional PowerStore CSI snapshot -> auto-delete.
type DormancyReconciler struct {
	mu      sync.RWMutex
	cfg     DormancyConfig
	actions DormancyActions
	audit   audit.Recorder
	clock   func() time.Time
}

// NewDormancyReconciler creates a DormancyReconciler.
func NewDormancyReconciler(cfg DormancyConfig, actions DormancyActions, auditRec audit.Recorder, clock func() time.Time) (*DormancyReconciler, error) {
	if actions == nil {
		return nil, fmt.Errorf("dormancy actions implementation is required")
	}
	if cfg.TimeTilDormant <= 0 {
		cfg.TimeTilDormant = 14 * 24 * time.Hour
	}
	if cfg.DeleteGracePeriod <= 0 {
		cfg.DeleteGracePeriod = 7 * 24 * time.Hour
	}
	if clock == nil {
		clock = time.Now
	}
	return &DormancyReconciler{
		cfg:     cfg,
		actions: actions,
		audit:   auditRec,
		clock:   clock,
	}, nil
}

// Config returns a thread-safe snapshot of the active DormancyConfig.
func (r *DormancyReconciler) Config() DormancyConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg
}

// SetSnapshotBeforeDelete dynamically toggles PowerStore VolumeSnapshot backup before dormancy deletion.
func (r *DormancyReconciler) SetSnapshotBeforeDelete(enabled bool) {
	r.mu.Lock()
	r.cfg.SnapshotBeforeDelete = enabled
	r.mu.Unlock()
}

// SetConfig dynamically updates DormancyConfig at runtime.
func (r *DormancyReconciler) SetConfig(cfg DormancyConfig) {
	r.mu.Lock()
	if cfg.TimeTilDormant > 0 {
		r.cfg.TimeTilDormant = cfg.TimeTilDormant
	}
	if cfg.DeleteGracePeriod > 0 {
		r.cfg.DeleteGracePeriod = cfg.DeleteGracePeriod
	}
	r.cfg.SnapshotBeforeDelete = cfg.SnapshotBeforeDelete
	r.mu.Unlock()
}

// Evaluate checks one workspace record and transitions it through:
//
//	Active -> Dormant (stamps deleting-at) -> [Optional PowerStore VolumeSnapshot] -> Deleted
func (r *DormancyReconciler) Evaluate(ctx context.Context, rec *DormancyRecord) error {
	if rec == nil || rec.Deleted {
		return nil
	}
	cfg := r.Config()
	now := r.clock().UTC()

	// Stage 1: Mark Dormant when idle exceeds TimeTilDormant.
	if rec.DormantSince == nil {
		if now.Sub(rec.LastActivityAt) < cfg.TimeTilDormant {
			return nil
		}
		deletingAt := now.Add(cfg.DeleteGracePeriod)
		if err := r.actions.MarkDormant(ctx, rec.Namespace, rec.Workspace, deletingAt); err != nil {
			return fmt.Errorf("mark dormant %s/%s: %w", rec.Namespace, rec.Workspace, err)
		}
		rec.DormantSince = &now
		rec.DeletingAt = &deletingAt
		r.emit(audit.Event{
			Action:    "workspace.dormant",
			Actor:     "che-lifecycle-controller",
			Workspace: rec.Workspace,
			Namespace: rec.Namespace,
			Outcome:   "allowed",
			Reason:    fmt.Sprintf("idle for %s (>= %s)", now.Sub(rec.LastActivityAt).Round(time.Second), cfg.TimeTilDormant),
			Details: map[string]any{
				"owner":       rec.Owner,
				"deleting_at": deletingAt.Format(time.RFC3339),
			},
		})
		return nil
	}

	// Stage 2: Past DeletingAt grace period -> optional PowerStore CSI snapshot -> auto-delete.
	if rec.DeletingAt != nil && !now.Before(*rec.DeletingAt) {
		if cfg.SnapshotBeforeDelete && rec.SnapshotTaken == "" {
			snapName := fmt.Sprintf("%s-predelete-%s", rec.Workspace, now.Format("20060102-150405"))
			if err := r.actions.CreatePowerStoreSnapshot(ctx, rec.Namespace, rec.Workspace, snapName); err != nil {
				return fmt.Errorf("pre-delete PowerStore snapshot %s/%s: %w", rec.Namespace, rec.Workspace, err)
			}
			rec.SnapshotTaken = snapName
		}
		if err := r.actions.DeleteWorkspace(ctx, rec.Namespace, rec.Workspace); err != nil {
			return fmt.Errorf("auto-delete dormant workspace %s/%s: %w", rec.Namespace, rec.Workspace, err)
		}
		rec.Deleted = true
		r.emit(audit.Event{
			Action:    "workspace.autodelete",
			Actor:     "che-lifecycle-controller",
			Workspace: rec.Workspace,
			Namespace: rec.Namespace,
			Outcome:   "allowed",
			Reason:    "dormancy grace period expired",
			Details: map[string]any{
				"owner":          rec.Owner,
				"snapshot_taken": rec.SnapshotTaken,
			},
		})
	}
	return nil
}

func (r *DormancyReconciler) emit(evt audit.Event) {
	if r.audit != nil {
		_ = r.audit.Record(evt)
	}
}
