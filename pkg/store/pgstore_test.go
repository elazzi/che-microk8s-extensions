// SPDX-License-Identifier: EPL-2.0

package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

type mockKVRow struct {
	rev       uint64
	payload   string
	updatedAt time.Time
}

type mockLeaseRow struct {
	holderID  string
	expiresAt time.Time
	updatedAt time.Time
}

type mockAuditRow struct {
	id      int64
	payload string
}

type mockPGBackend struct {
	mu          sync.Mutex
	failPing    bool
	failMigrate bool
	failQuery   bool
	failExec    bool
	kv          map[string]mockKVRow
	leases      map[string]mockLeaseRow
	audits      []mockAuditRow
	nextAuditID int64
}

var (
	mockPGRegistryMu sync.Mutex
	mockPGRegistry   = map[string]*mockPGBackend{}
	mockPGDriverOnce sync.Once
)

func registerMockPGBackend(name string, b *mockPGBackend) string {
	mockPGDriverOnce.Do(func() {
		sql.Register("che_mock_pg", &mockPGDriver{})
	})
	mockPGRegistryMu.Lock()
	mockPGRegistry[name] = b
	mockPGRegistryMu.Unlock()
	return name
}

type mockPGDriver struct{}

func (d *mockPGDriver) Open(name string) (driver.Conn, error) {
	if name == "bad-open" {
		return nil, errors.New("driver open failed")
	}
	mockPGRegistryMu.Lock()
	b := mockPGRegistry[name]
	mockPGRegistryMu.Unlock()
	if b == nil {
		return nil, fmt.Errorf("unknown mock backend %q", name)
	}
	return &mockPGConn{b: b}, nil
}

type mockPGConn struct {
	b *mockPGBackend
}

func (c *mockPGConn) Prepare(query string) (driver.Stmt, error) {
	return &mockPGStmt{c: c, q: query}, nil
}
func (c *mockPGConn) Close() error              { return nil }
func (c *mockPGConn) Begin() (driver.Tx, error) { return nil, errors.New("not supported") }

func (c *mockPGConn) Ping(_ context.Context) error {
	c.b.mu.Lock()
	defer c.b.mu.Unlock()
	if c.b.failPing {
		return errors.New("mock ping error")
	}
	return nil
}

func (c *mockPGConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.b.mu.Lock()
	defer c.b.mu.Unlock()
	q := strings.TrimSpace(query)
	if strings.Contains(q, "CREATE TABLE IF NOT EXISTS che_kv_state") {
		if c.b.failMigrate {
			return nil, errors.New("mock schema migration error")
		}
		return driver.RowsAffected(0), nil
	}
	if c.b.failExec {
		return nil, errors.New("mock exec error")
	}
	switch {
	case strings.HasPrefix(q, "INSERT INTO che_kv_state") && strings.Contains(q, "DO UPDATE"):
		key := args[0].Value.(string)
		payload := args[1].Value.(string)
		cur := c.b.kv[key]
		c.b.kv[key] = mockKVRow{rev: cur.rev + 1, payload: payload, updatedAt: time.Now().UTC()}
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "DELETE FROM che_kv_state"):
		key := args[0].Value.(string)
		delete(c.b.kv, key)
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "INSERT INTO che_audit_events"):
		payload := args[5].Value.(string)
		c.b.nextAuditID++
		c.b.audits = append(c.b.audits, mockAuditRow{id: c.b.nextAuditID, payload: payload})
		return driver.RowsAffected(1), nil
	default:
		return nil, fmt.Errorf("unexpected ExecContext query: %s", q)
	}
}

func (c *mockPGConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.b.mu.Lock()
	defer c.b.mu.Unlock()
	if c.b.failQuery {
		return nil, errors.New("mock query error")
	}
	q := strings.TrimSpace(query)
	switch {
	case strings.HasPrefix(q, "SELECT revision FROM che_kv_state"):
		key := args[0].Value.(string)
		row, ok := c.b.kv[key]
		if !ok {
			return &mockPGRows{cols: []string{"revision"}}, nil
		}
		return &mockPGRows{
			cols: []string{"revision"},
			data: [][]driver.Value{{int64(row.rev)}},
		}, nil

	case strings.HasPrefix(q, "SELECT revision, payload FROM che_kv_state"):
		key := args[0].Value.(string)
		row, ok := c.b.kv[key]
		if !ok {
			return &mockPGRows{cols: []string{"revision", "payload"}}, nil
		}
		return &mockPGRows{
			cols: []string{"revision", "payload"},
			data: [][]driver.Value{{int64(row.rev), []byte(row.payload)}},
		}, nil

	case strings.Contains(q, "FROM che_leader_leases"):
		name := args[0].Value.(string)
		rec, ok := c.b.leases[name]
		if !ok {
			return &mockPGRows{cols: []string{"lease_name", "holder_id", "expires_at", "updated_at", "active"}}, nil
		}
		active := !rec.expiresAt.Before(time.Now().UTC())
		return &mockPGRows{
			cols: []string{"lease_name", "holder_id", "expires_at", "updated_at", "active"},
			data: [][]driver.Value{{name, rec.holderID, rec.expiresAt, rec.updatedAt, active}},
		}, nil

	case strings.HasPrefix(q, "INSERT INTO che_kv_state") && strings.Contains(q, "DO NOTHING"):
		key := args[0].Value.(string)
		payload := args[1].Value.(string)
		if _, exists := c.b.kv[key]; exists {
			return &mockPGRows{cols: []string{"revision"}}, nil
		}
		c.b.kv[key] = mockKVRow{rev: 1, payload: payload, updatedAt: time.Now().UTC()}
		return &mockPGRows{
			cols: []string{"revision"},
			data: [][]driver.Value{{int64(1)}},
		}, nil

	case strings.HasPrefix(q, "UPDATE che_kv_state"):
		key := args[0].Value.(string)
		payload := args[1].Value.(string)
		expected := toUint64(args[2].Value)
		cur, ok := c.b.kv[key]
		if !ok || cur.rev != expected {
			return &mockPGRows{cols: []string{"revision"}}, nil
		}
		nextRev := cur.rev + 1
		c.b.kv[key] = mockKVRow{rev: nextRev, payload: payload, updatedAt: time.Now().UTC()}
		return &mockPGRows{
			cols: []string{"revision"},
			data: [][]driver.Value{{int64(nextRev)}},
		}, nil

	case strings.HasPrefix(q, "INSERT INTO che_leader_leases"):
		leaseName := args[0].Value.(string)
		holderID := args[1].Value.(string)
		ms := args[2].Value.(int64)
		now := time.Now().UTC()
		cur, exists := c.b.leases[leaseName]
		if exists && cur.holderID != holderID && !cur.expiresAt.Before(now) {
			return &mockPGRows{cols: []string{"holder_id"}}, nil
		}
		c.b.leases[leaseName] = mockLeaseRow{
			holderID:  holderID,
			expiresAt: now.Add(time.Duration(ms) * time.Millisecond),
			updatedAt: now,
		}
		return &mockPGRows{
			cols: []string{"holder_id"},
			data: [][]driver.Value{{holderID}},
		}, nil

	case strings.HasPrefix(q, "SELECT payload FROM che_audit_events"):
		limit := int(args[0].Value.(int64))
		var rows [][]driver.Value
		for i := len(c.b.audits) - 1; i >= 0 && len(rows) < limit; i-- {
			rows = append(rows, []driver.Value{[]byte(c.b.audits[i].payload)})
		}
		return &mockPGRows{
			cols: []string{"payload"},
			data: rows,
		}, nil

	default:
		return nil, fmt.Errorf("unexpected QueryContext query: %s", q)
	}
}

func toUint64(v any) uint64 {
	switch n := v.(type) {
	case uint64:
		return n
	case int64:
		return uint64(n)
	default:
		return 0
	}
}

type mockPGStmt struct {
	c *mockPGConn
	q string
}

func (s *mockPGStmt) Close() error  { return nil }
func (s *mockPGStmt) NumInput() int { return -1 }
func (s *mockPGStmt) Exec(args []driver.Value) (driver.Result, error) {
	nv := make([]driver.NamedValue, len(args))
	for i, a := range args {
		nv[i] = driver.NamedValue{Ordinal: i + 1, Value: a}
	}
	return s.c.ExecContext(context.Background(), s.q, nv)
}
func (s *mockPGStmt) Query(args []driver.Value) (driver.Rows, error) {
	nv := make([]driver.NamedValue, len(args))
	for i, a := range args {
		nv[i] = driver.NamedValue{Ordinal: i + 1, Value: a}
	}
	return s.c.QueryContext(context.Background(), s.q, nv)
}

type mockPGRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *mockPGRows) Columns() []string { return r.cols }
func (r *mockPGRows) Close() error      { return nil }
func (r *mockPGRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

func TestPostgresStore_FullLifecycleWithMockDriver(t *testing.T) {
	backend := &mockPGBackend{
		kv:     make(map[string]mockKVRow),
		leases: make(map[string]mockLeaseRow),
	}
	dsn := registerMockPGBackend("pg-full", backend)

	pg, err := openPostgresStore("che_mock_pg", dsn)
	if err != nil {
		t.Fatalf("openPostgresStore: %v", err)
	}
	defer pg.Close()

	if pg.Mode() != "postgres" {
		t.Fatalf("expected mode=postgres, got %q", pg.Mode())
	}

	// 1. PeekRevision & LoadJSON on missing key
	if rev, found, err := pg.PeekRevision("templates"); err != nil || found || rev != 0 {
		t.Fatalf("expected missing key on initial PeekRevision, got rev=%d found=%v err=%v", rev, found, err)
	}
	var dst map[string]string
	if ok, err := pg.LoadJSON("templates", &dst); err != nil || ok {
		t.Fatalf("expected LoadJSON ok=false, got ok=%v err=%v", ok, err)
	}

	// 2. SaveJSON & LoadVersionedJSON
	if err := pg.SaveJSON("templates", map[string]string{"active": "v1"}); err != nil {
		t.Fatalf("SaveJSON v1: %v", err)
	}
	if err := pg.SaveJSON("templates", map[string]string{"active": "v2"}); err != nil {
		t.Fatalf("SaveJSON v2: %v", err)
	}
	rev, found, err := pg.LoadVersionedJSON("templates", &dst)
	if err != nil || !found || rev != 2 || dst["active"] != "v2" {
		t.Fatalf("unexpected LoadVersionedJSON: rev=%d found=%v dst=%v err=%v", rev, found, dst, err)
	}
	if rev2, found2, err2 := pg.PeekRevision("templates"); err2 != nil || !found2 || rev2 != 2 {
		t.Fatalf("unexpected PeekRevision: rev=%d found=%v err=%v", rev2, found2, err2)
	}
	// LoadVersionedJSON with nil dst and unmarshal error
	if _, ok, err := pg.LoadVersionedJSON("templates", nil); err != nil || !ok {
		t.Fatalf("LoadVersionedJSON nil dst: ok=%v err=%v", ok, err)
	}
	var badDst int
	if _, _, err := pg.LoadVersionedJSON("templates", &badDst); err == nil {
		t.Fatal("expected unmarshal error into wrong type")
	}
	// Unmarshalable value in SaveJSON & CompareAndSwapJSON
	if err := pg.SaveJSON("bad", make(chan int)); err == nil {
		t.Fatal("expected marshal error in SaveJSON")
	}
	if _, err := pg.CompareAndSwapJSON("bad", 0, make(chan int)); err == nil {
		t.Fatal("expected marshal error in CompareAndSwapJSON")
	}

	// 3. CompareAndSwapJSON (expectedRev=0 and expectedRev>0 + conflicts)
	casRev1, err := pg.CompareAndSwapJSON("quotas", 0, map[string]int{"cpu": 16})
	if err != nil || casRev1 != 1 {
		t.Fatalf("CAS rev=0 failed: rev=%d err=%v", casRev1, err)
	}
	if _, err := pg.CompareAndSwapJSON("quotas", 0, map[string]int{"cpu": 32}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate CAS rev=0, got %v", err)
	}
	if _, err := pg.CompareAndSwapJSON("quotas", 99, map[string]int{"cpu": 32}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on mismatched rev=99, got %v", err)
	}
	casRev2, err := pg.CompareAndSwapJSON("quotas", 1, map[string]int{"cpu": 64})
	if err != nil || casRev2 != 2 {
		t.Fatalf("CAS rev=1->2 failed: rev=%d err=%v", casRev2, err)
	}

	// 4. DeleteKey
	if err := pg.DeleteKey("quotas"); err != nil {
		t.Fatalf("DeleteKey: %v", err)
	}
	if _, found, _ := pg.PeekRevision("quotas"); found {
		t.Fatal("expected deleted key absent")
	}

	// 5. Distributed Leader Leases (GetLease + TryAcquireLease)
	if _, found, err := pg.GetLease(context.Background(), "che-leader"); err != nil || found {
		t.Fatalf("expected missing lease initially, got found=%v err=%v", found, err)
	}
	acq1, err := pg.TryAcquireLease(context.Background(), "che-leader", "rep-1", 0) // tests default TTL <= 0
	if err != nil || !acq1 {
		t.Fatalf("rep-1 acquire failed: acq=%v err=%v", acq1, err)
	}
	info, found, err := pg.GetLease(context.Background(), "che-leader")
	if err != nil || !found || info.HolderID != "rep-1" || !info.Active {
		t.Fatalf("unexpected GetLease: info=%+v found=%v err=%v", info, found, err)
	}
	if acq2, err := pg.TryAcquireLease(context.Background(), "che-leader", "rep-2", 5*time.Second); err != nil || acq2 {
		t.Fatalf("expected rep-2 blocked while rep-1 active, got acq=%v err=%v", acq2, err)
	}
	// Renew with tiny TTL, let expire, verify takeover
	if renew, err := pg.TryAcquireLease(context.Background(), "che-leader", "rep-1", 20*time.Millisecond); err != nil || !renew {
		t.Fatalf("rep-1 renew failed: %v %v", renew, err)
	}
	time.Sleep(35 * time.Millisecond)
	if acq3, err := pg.TryAcquireLease(context.Background(), "che-leader", "rep-2", 5*time.Second); err != nil || !acq3 {
		t.Fatalf("expected rep-2 takeover after expiry, got acq=%v err=%v", acq3, err)
	}

	// 6. AppendAudit & QueryAudit (newest-first ordering)
	if err := pg.AppendAudit("sys", "init", "", "ok", "", nil); err != nil {
		t.Fatalf("AppendAudit empty payload: %v", err)
	}
	for i := 1; i <= 3; i++ {
		raw, _ := json.Marshal(map[string]any{"seq": i, "action": fmt.Sprintf("evt-%d", i)})
		if err := pg.AppendAudit("alice", fmt.Sprintf("evt-%d", i), "ws-1", "allowed", "", raw); err != nil {
			t.Fatalf("AppendAudit %d: %v", i, err)
		}
	}
	rows, err := pg.QueryAudit(nil, 2)
	if err != nil || len(rows) != 2 {
		t.Fatalf("QueryAudit limit=2: len=%d err=%v", len(rows), err)
	}
	if !strings.Contains(string(rows[0]), `"evt-3"`) || !strings.Contains(string(rows[1]), `"evt-2"`) {
		t.Fatalf("expected newest-first audit order [evt-3, evt-2], got [%s, %s]", rows[0], rows[1])
	}
	allRows, err := pg.QueryAudit(context.Background(), 0)
	if err != nil || len(allRows) != 4 {
		t.Fatalf("QueryAudit default limit: len=%d err=%v", len(allRows), err)
	}

	// 7. Query/Exec error branches
	backend.mu.Lock()
	backend.failQuery = true
	backend.failExec = true
	backend.mu.Unlock()

	if _, _, err := pg.PeekRevision("templates"); err == nil {
		t.Fatal("expected PeekRevision error")
	}
	if _, _, err := pg.GetLease(context.Background(), "che-leader"); err == nil {
		t.Fatal("expected GetLease error")
	}
	if _, _, err := pg.LoadVersionedJSON("templates", &dst); err == nil {
		t.Fatal("expected LoadVersionedJSON error")
	}
	if _, err := pg.TryAcquireLease(context.Background(), "che-leader", "rep-1", time.Second); err == nil {
		t.Fatal("expected TryAcquireLease error")
	}
	if _, err := pg.QueryAudit(context.Background(), 10); err == nil {
		t.Fatal("expected QueryAudit error")
	}
	if err := pg.SaveJSON("templates", map[string]int{"x": 1}); err == nil {
		t.Fatal("expected SaveJSON error")
	}
}

func TestPostgresStore_FailClosedErrors(t *testing.T) {
	if _, err := openPostgresStore("unknown_driver_xyz", "dsn"); err == nil {
		t.Fatal("expected unknown driver error")
	}
	pingFailDSN := registerMockPGBackend("pg-ping-fail", &mockPGBackend{failPing: true})
	if _, err := openPostgresStore("che_mock_pg", pingFailDSN); err == nil {
		t.Fatal("expected ping fail-closed error")
	}
	migFailDSN := registerMockPGBackend("pg-mig-fail", &mockPGBackend{failMigrate: true})
	if _, err := openPostgresStore("che_mock_pg", migFailDSN); err == nil {
		t.Fatal("expected migration fail-closed error")
	}
	// Real NewPostgresStore with unreachable localhost port fails closed
	if _, err := Open(Config{Mode: "postgres", DSN: "postgres://che:che@127.0.0.1:1/che?connect_timeout=1&sslmode=disable"}); err == nil {
		t.Fatal("expected fail-closed error on unreachable postgres port")
	}
	if _, err := Open(Config{Mode: "invalid-mode"}); err == nil {
		t.Fatal("expected unsupported database mode error")
	}
	var nilPG PostgresStore
	if err := nilPG.Close(); err != nil {
		t.Fatalf("nil PostgresStore.Close: %v", err)
	}
}
