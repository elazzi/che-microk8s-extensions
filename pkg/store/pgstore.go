// SPDX-License-Identifier: EPL-2.0

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	_ "github.com/lib/pq"
)

// PostgresStore implements Store backed by PostgreSQL for multi-replica HA deployments
// (300+ concurrent developers across 3+ active-active che-lifecycle-controller & che-console pods).
type PostgresStore struct {
	db *sql.DB
}

const postgresSchemaSQL = `
CREATE TABLE IF NOT EXISTS che_kv_state (
	state_key   TEXT PRIMARY KEY,
	revision    BIGINT NOT NULL DEFAULT 1,
	payload     JSONB NOT NULL,
	updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS che_leader_leases (
	lease_name  TEXT PRIMARY KEY,
	holder_id   TEXT NOT NULL,
	expires_at  TIMESTAMPTZ NOT NULL,
	updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS che_audit_events (
	id          BIGSERIAL PRIMARY KEY,
	created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	actor       TEXT NOT NULL,
	action      TEXT NOT NULL,
	workspace   TEXT NOT NULL DEFAULT '',
	outcome     TEXT NOT NULL DEFAULT '',
	reason      TEXT NOT NULL DEFAULT '',
	payload     JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_che_audit_created_at ON che_audit_events (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_che_audit_action ON che_audit_events (action);
`

// NewPostgresStore connects to PostgreSQL, configures connection pooling for 300-user scale,
// and executes idempotent schema migrations. Fails closed if unreachable.
func NewPostgresStore(dsn string) (*PostgresStore, error) {
	return openPostgresStore("postgres", dsn)
}

func openPostgresStore(driverName, dsn string) (*PostgresStore, error) {
	db, err := sql.Open(driverName, dsn)
	if err != nil {
		return nil, fmt.Errorf("open postgres connection: %w", err)
	}
	maxOpen := 64
	if raw := strings.TrimSpace(os.Getenv("CHE_PG_MAX_OPEN_CONNS")); raw != "" {
		if n, convErr := strconv.Atoi(raw); convErr == nil && n >= 8 && n <= 500 {
			maxOpen = n
		}
	}
	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxOpen / 2)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping postgres (fail-closed): %w", err)
	}
	if _, err := db.ExecContext(ctx, postgresSchemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate postgres schema: %w", err)
	}
	return &PostgresStore{db: db}, nil
}

func (p *PostgresStore) Mode() string { return "postgres" }

func (p *PostgresStore) PeekRevision(key string) (uint64, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var rev uint64
	err := p.db.QueryRowContext(ctx, `SELECT revision FROM che_kv_state WHERE state_key = $1`, key).Scan(&rev)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, false, nil
		}
		return 0, false, err
	}
	return rev, true, nil
}

func (p *PostgresStore) GetLease(ctx context.Context, leaseName string) (LeaseInfo, bool, error) {
	qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var info LeaseInfo
	err := p.db.QueryRowContext(qctx, `
		SELECT lease_name, holder_id, expires_at, updated_at, (expires_at >= NOW()) AS active
		FROM che_leader_leases
		WHERE lease_name = $1
	`, leaseName).Scan(&info.LeaseName, &info.HolderID, &info.ExpiresAt, &info.UpdatedAt, &info.Active)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return LeaseInfo{}, false, nil
		}
		return LeaseInfo{}, false, err
	}
	return info, true, nil
}

func (p *PostgresStore) LoadVersionedJSON(key string, dst any) (uint64, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var rev uint64
	var raw []byte
	err := p.db.QueryRowContext(ctx, `SELECT revision, payload FROM che_kv_state WHERE state_key = $1`, key).Scan(&rev, &raw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, false, nil
		}
		return 0, false, err
	}
	if dst != nil {
		if err := json.Unmarshal(raw, dst); err != nil {
			return 0, false, err
		}
	}
	return rev, true, nil
}

func (p *PostgresStore) LoadJSON(key string, dst any) (bool, error) {
	_, ok, err := p.LoadVersionedJSON(key, dst)
	return ok, err
}

func (p *PostgresStore) SaveJSON(key string, val any) error {
	raw, err := json.Marshal(val)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = p.db.ExecContext(ctx, `
		INSERT INTO che_kv_state (state_key, revision, payload, updated_at)
		VALUES ($1, 1, $2::jsonb, NOW())
		ON CONFLICT (state_key) DO UPDATE
		SET revision = che_kv_state.revision + 1,
		    payload = EXCLUDED.payload,
		    updated_at = NOW()
	`, key, string(raw))
	return err
}

func (p *PostgresStore) CompareAndSwapJSON(key string, expectedRev uint64, val any) (uint64, error) {
	raw, err := json.Marshal(val)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if expectedRev == 0 {
		var newRev uint64
		err := p.db.QueryRowContext(ctx, `
			INSERT INTO che_kv_state (state_key, revision, payload, updated_at)
			VALUES ($1, 1, $2::jsonb, NOW())
			ON CONFLICT (state_key) DO NOTHING
			RETURNING revision
		`, key, string(raw)).Scan(&newRev)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrConflict
		}
		return newRev, err
	}

	var newRev uint64
	err = p.db.QueryRowContext(ctx, `
		UPDATE che_kv_state
		SET revision = revision + 1,
		    payload = $2::jsonb,
		    updated_at = NOW()
		WHERE state_key = $1 AND revision = $3
		RETURNING revision
	`, key, string(raw), expectedRev).Scan(&newRev)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrConflict
	}
	return newRev, err
}

// TryAcquireLease atomically acquires or renews a named leader lease across replicas.
func (p *PostgresStore) TryAcquireLease(ctx context.Context, leaseName, holderID string, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	ms := ttl.Milliseconds()
	var acquiredHolder string
	err := p.db.QueryRowContext(ctx, `
		INSERT INTO che_leader_leases (lease_name, holder_id, expires_at, updated_at)
		VALUES ($1, $2, NOW() + ($3 * INTERVAL '1 millisecond'), NOW())
		ON CONFLICT (lease_name) DO UPDATE
		SET holder_id = EXCLUDED.holder_id,
		    expires_at = EXCLUDED.expires_at,
		    updated_at = NOW()
		WHERE che_leader_leases.expires_at < NOW()
		   OR che_leader_leases.holder_id = EXCLUDED.holder_id
		RETURNING holder_id
	`, leaseName, holderID, ms).Scan(&acquiredHolder)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return acquiredHolder == holderID, nil
}

func (p *PostgresStore) DeleteKey(key string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := p.db.ExecContext(ctx, `DELETE FROM che_kv_state WHERE state_key = $1`, key)
	return err
}

func (p *PostgresStore) AppendAudit(actor, action, workspace, outcome, reason string, rawJSON []byte) error {
	if len(rawJSON) == 0 {
		rawJSON = []byte(`{}`)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := p.db.ExecContext(ctx, `
		INSERT INTO che_audit_events (actor, action, workspace, outcome, reason, payload)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb)
	`, actor, action, workspace, outcome, reason, string(rawJSON))
	return err
}

// QueryAudit returns up to limit audit event JSON payloads ordered newest-first.
func (p *PostgresStore) QueryAudit(ctx context.Context, limit int) ([]json.RawMessage, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 100
	}
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := p.db.QueryContext(qctx, `SELECT payload FROM che_audit_events ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]json.RawMessage, 0, limit)
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		out = append(out, json.RawMessage(append([]byte(nil), raw...)))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *PostgresStore) Close() error {
	if p.db != nil {
		return p.db.Close()
	}
	return nil
}
