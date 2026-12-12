// SPDX-License-Identifier: EPL-2.0

// Package store provides a dual-backend persistence and HA coordination boundary
// supporting zero-setup atomic file storage (--database-mode file) for local/lab
// deployments and multi-replica PostgreSQL HA storage (--database-mode postgres)
// with optimistic CompareAndSwap revisions, distributed TTL leader leases, and
// non-blocking SSE delta fan-out for 300+ concurrent developer browser sessions.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrConflict is returned by CompareAndSwapJSON when expectedRev does not match the current record revision.
var ErrConflict = errors.New("store: optimistic concurrency revision conflict")

// LeaseInfo describes the current holder and expiration of a named distributed leader lease.
type LeaseInfo struct {
	LeaseName string    `json:"lease_name"`
	HolderID  string    `json:"holder_id"`
	ExpiresAt time.Time `json:"expires_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Active    bool      `json:"active"`
}

// LeaseInspector is implemented by Store backends that can inspect the active leaseholder
// across replicas without mutating the lease.
type LeaseInspector interface {
	GetLease(ctx context.Context, leaseName string) (LeaseInfo, bool, error)
	PeekRevision(key string) (uint64, bool, error)
}

// KeyDeleter is optionally implemented by Store backends supporting key removal.
type KeyDeleter interface {
	DeleteKey(key string) error
}

// Store defines the HA control-plane persistence and leader-lease contract.
type Store interface {
	Mode() string
	PeekRevision(key string) (uint64, bool, error)
	LoadJSON(key string, dst any) (bool, error)
	SaveJSON(key string, val any) error
	LoadVersionedJSON(key string, dst any) (rev uint64, found bool, err error)
	CompareAndSwapJSON(key string, expectedRev uint64, val any) (newRev uint64, err error)
	TryAcquireLease(ctx context.Context, leaseName, holderID string, ttl time.Duration) (bool, error)
	AppendAudit(actor, action, workspace, outcome, reason string, rawJSON []byte) error
	QueryAudit(ctx context.Context, limit int) ([]json.RawMessage, error)
	Close() error
}

// Config configures Open(). When Mode is "postgres", DSN is mandatory and Open
// fails closed without falling back to local files.
type Config struct {
	Mode     string // "file" (default) | "postgres"
	StateDir string
	DSN      string
}

// Open initializes the requested Store implementation, failing closed if PostgreSQL
// mode is explicitly requested and unreachable.
func Open(cfg Config) (Store, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	switch mode {
	case "", "file":
		return NewFileStore(cfg.StateDir)
	case "postgres", "postgresql":
		if strings.TrimSpace(cfg.DSN) == "" {
			return nil, fmt.Errorf("database-mode=postgres requires --database-url / CHE_DATABASE_URL (fail-closed)")
		}
		return NewPostgresStore(cfg.DSN)
	default:
		return nil, fmt.Errorf("unsupported database mode %q (expected file or postgres)", cfg.Mode)
	}
}
