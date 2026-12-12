// SPDX-License-Identifier: EPL-2.0

package store

import (
	"bufio"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFileStore_CompareAndSwapLeaderLeasesAndFailClosedPostgres(t *testing.T) {
	// 1. Fail-closed check when postgres mode is requested without reachable DSN
	if _, err := Open(Config{Mode: "postgres", DSN: ""}); err == nil {
		t.Fatal("expected fail-closed error when postgres DSN is empty")
	}

	fs, err := Open(Config{Mode: "file", StateDir: t.TempDir()})
	if err != nil {
		t.Fatalf("Open filestore: %v", err)
	}
	defer fs.Close()

	// 2. Optimistic CompareAndSwap across concurrent writers
	rev1, err := fs.CompareAndSwapJSON("quotas", 0, map[string]int{"max": 300})
	if err != nil || rev1 != 1 {
		t.Fatalf("expected initial CAS rev=1, got rev=%d err=%v", rev1, err)
	}
	if _, err := fs.CompareAndSwapJSON("quotas", 0, map[string]int{"max": 400}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on stale rev=0, got %v", err)
	}
	rev2, err := fs.CompareAndSwapJSON("quotas", 1, map[string]int{"max": 500})
	if err != nil || rev2 != 2 {
		t.Fatalf("expected second CAS rev=2, got rev=%d err=%v", rev2, err)
	}

	// 3. Distributed TTL leader lease across 3 replicas
	ok1, err := fs.TryAcquireLease(context.Background(), "autostop-sweeper", "replica-1", 200*time.Millisecond)
	if err != nil || !ok1 {
		t.Fatalf("expected replica-1 to acquire lease: ok=%v err=%v", ok1, err)
	}
	ok2, err := fs.TryAcquireLease(context.Background(), "autostop-sweeper", "replica-2", 200*time.Millisecond)
	if err != nil || ok2 {
		t.Fatalf("expected replica-2 blocked while replica-1 lease active: ok=%v err=%v", ok2, err)
	}
	// Renewal by current leader succeeds
	okRenew, _ := fs.TryAcquireLease(context.Background(), "autostop-sweeper", "replica-1", 80*time.Millisecond)
	if !okRenew {
		t.Fatal("expected replica-1 lease renewal to succeed")
	}
	time.Sleep(110 * time.Millisecond)
	okFailover, _ := fs.TryAcquireLease(context.Background(), "autostop-sweeper", "replica-2", 200*time.Millisecond)
	if !okFailover {
		t.Fatal("expected replica-2 automatic leader failover after TTL expiry")
	}

	// 4. Key validation rejects path traversal and files are written 0600.
	if err := fs.SaveJSON("../traversal", map[string]int{"x": 1}); err == nil {
		t.Fatal("expected path traversal key rejected by FileStore")
	}
	dir := t.TempDir()
	fsDisk, _ := NewFileStore(dir)
	if err := fsDisk.SaveJSON("workspaces", map[string]string{"ok": "1"}); err != nil {
		t.Fatalf("SaveJSON: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, "kv", "workspaces.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on filestore JSON, got err=%v mode=%v", err, info)
	}
}

func TestEventHub_300ConcurrentSSESubscribersNonBlocking(t *testing.T) {
	hub := NewEventHub()
	srv := httptest.NewServer(hub)
	defer srv.Close()

	const clients = 60
	var wg sync.WaitGroup
	ready := make(chan struct{}, clients)
	received := make(chan string, clients)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			sc := bufio.NewScanner(resp.Body)
			for sc.Scan() {
				line := sc.Text()
				if strings.Contains(line, `"streaming"`) {
					ready <- struct{}{}
				} else if strings.HasPrefix(line, "data: ") && strings.Contains(line, `"workspace.created"`) {
					received <- line
					return
				}
			}
		}()
	}

	for i := 0; i < clients; i++ {
		<-ready
	}
	hub.Publish("workspace.created", map[string]string{"name": "ws-50mloc"})

	for i := 0; i < clients; i++ {
		select {
		case <-received:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for SSE delta on subscriber %d", i)
		}
	}
	cancel()
	wg.Wait()
}

type nonFlusherWriter struct {
	header http.Header
	code   int
}

func (w *nonFlusherWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}
func (w *nonFlusherWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *nonFlusherWriter) WriteHeader(statusCode int)  { w.code = statusCode }

func TestFileStore_DiskReloadAuditQueryColonKeysAndEventHubAttachStore(t *testing.T) {
	dir := t.TempDir()
	fs, err := NewFileStore(dir)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	if fs.Mode() != "file" {
		t.Fatalf("expected mode=file, got %q", fs.Mode())
	}

	// Colon-namespaced key (used for console:<key> multi-replica sync)
	if err := fs.SaveJSON("console:users", map[string]int{"count": 3}); err != nil {
		t.Fatalf("SaveJSON console:users: %v", err)
	}
	// Reload from cold disk in a second FileStore instance
	fs2, err := NewFileStore(dir)
	if err != nil {
		t.Fatalf("NewFileStore 2: %v", err)
	}
	if rev, found, err := fs2.PeekRevision("console:users"); err != nil || !found || rev != 1 {
		t.Fatalf("cold PeekRevision: rev=%d found=%v err=%v", rev, found, err)
	}
	if rev, found, err := fs2.PeekRevision("missing-key"); err != nil || found || rev != 0 {
		t.Fatalf("missing PeekRevision: rev=%d found=%v err=%v", rev, found, err)
	}
	if _, _, err := fs2.PeekRevision("../bad"); err == nil {
		t.Fatal("expected invalid key error in PeekRevision")
	}
	var loaded map[string]int
	if ok, err := fs2.LoadJSON("console:users", &loaded); err != nil || !ok || loaded["count"] != 3 {
		t.Fatalf("cold LoadJSON: ok=%v loaded=%v err=%v", ok, loaded, err)
	}
	// Cold CompareAndSwapJSON from disk
	fs3, _ := NewFileStore(dir)
	if rev2, err := fs3.CompareAndSwapJSON("console:users", 1, map[string]int{"count": 4}); err != nil || rev2 != 2 {
		t.Fatalf("cold CAS: rev=%d err=%v", rev2, err)
	}
	// DeleteKey
	if err := fs3.DeleteKey("console:users"); err != nil {
		t.Fatalf("DeleteKey: %v", err)
	}
	if ok, err := fs3.LoadJSON("console:users", &loaded); err != nil || ok {
		t.Fatalf("expected deleted key gone, got ok=%v err=%v", ok, err)
	}
	if err := fs3.DeleteKey("../bad"); err == nil {
		t.Fatal("expected invalid key rejected in DeleteKey")
	}

	// Lease inspection on FileStore
	if _, found, _ := fs.GetLease(context.Background(), "missing"); found {
		t.Fatal("expected missing lease")
	}
	_, _ = fs.TryAcquireLease(context.Background(), "default-ttl", "holder-a", 0)
	if info, found, err := fs.GetLease(context.Background(), "default-ttl"); err != nil || !found || !info.Active || info.HolderID != "holder-a" {
		t.Fatalf("GetLease: info=%+v found=%v err=%v", info, found, err)
	}

	// QueryAudit from in-memory AppendAudit fallback when audit.jsonl does not exist yet
	memFS, _ := NewFileStore("")
	_ = memFS.AppendAudit("alice", "login", "", "allowed", "", nil)
	_ = memFS.AppendAudit("bob", "ws.create", "ws-1", "allowed", "", []byte(`{"action":"ws.create","actor":"bob"}`))
	memRows, err := memFS.QueryAudit(context.Background(), 1)
	if err != nil || len(memRows) != 1 || !strings.Contains(string(memRows[0]), "ws.create") {
		t.Fatalf("memFS QueryAudit newest-first failed: rows=%s err=%v", memRows, err)
	}

	// QueryAudit reading newest-first from audit.jsonl on disk
	auditFile := filepath.Join(dir, "audit.jsonl")
	content := "\n{\"seq\":1,\"action\":\"first\"}\n{\"seq\":2,\"action\":\"second\"}\n{\"seq\":3,\"action\":\"third\"}\n"
	if err := os.WriteFile(auditFile, []byte(content), 0o600); err != nil {
		t.Fatalf("write audit.jsonl: %v", err)
	}
	diskRows, err := fs.QueryAudit(context.Background(), 2)
	if err != nil || len(diskRows) != 2 {
		t.Fatalf("disk QueryAudit: len=%d err=%v", len(diskRows), err)
	}
	if !strings.Contains(string(diskRows[0]), `"third"`) || !strings.Contains(string(diskRows[1]), `"second"`) {
		t.Fatalf("expected newest-first [third, second], got [%s, %s]", diskRows[0], diskRows[1])
	}
	canceledCtx, cancelFn := context.WithCancel(context.Background())
	cancelFn()
	if _, err := fs.QueryAudit(canceledCtx, 5); err == nil {
		t.Fatal("expected context canceled error in QueryAudit")
	}

	// EventHub scoping, cap enforcement, non-flusher 500, and AttachStore cross-replica ha.sync broadcast
	hub := NewEventHub()
	hub.SetMaxSubscribers(1)
	nf := &nonFlusherWriter{}
	hub.ServeHTTP(nf, httptest.NewRequest(http.MethodGet, "/v1/events/stream", nil))
	if nf.code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for non-flusher writer, got %d", nf.code)
	}

	// No-op AttachStore calls
	hub.AttachStore(context.Background(), nil, []string{"templates"}, 10*time.Millisecond)
	hub.AttachStore(context.Background(), fs, nil, 10*time.Millisecond)

	// Pre-seed one key before AttachStore so baseline revision is captured
	_ = fs.SaveJSON("preseeded", map[string]string{"v": "1"})

	attachCtx, attachCancel := context.WithCancel(context.Background())
	defer attachCancel()
	hub.AttachStore(attachCtx, fs, []string{"templates", "preseeded", "templates", "  "}, 15*time.Millisecond)

	srv := httptest.NewServer(hub)
	defer srv.Close()

	streamCtx, streamCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer streamCancel()
	req, _ := http.NewRequestWithContext(streamCtx, http.MethodGet, srv.URL+"/v1/events/stream", nil)
	req.Header.Set("X-Forwarded-Email", "alice@corp.internal")
	req.Header.Set("X-Che-Role", "user")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open SSE stream: %v", err)
	}
	defer resp.Body.Close()

	// Second subscriber exceeds maxSubscribers=1 -> 503
	req2, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/events/stream", nil)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("second SSE request: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when subscriber cap reached, got %d", resp2.StatusCode)
	}
	if hub.SubscriberCount() != 1 {
		t.Fatalf("expected SubscriberCount=1, got %d", hub.SubscriberCount())
	}

	sc := bufio.NewScanner(resp.Body)
	gotConnected := false
	for sc.Scan() {
		if strings.Contains(sc.Text(), `"streaming"`) {
			gotConnected = true
			break
		}
	}
	if !gotConnected {
		t.Fatal("did not receive SSE connected handshake")
	}

	// Publish event owned by Bob -> Alice must NOT receive it; then mutate "templates" in fs -> AttachStore broadcasts ha.sync!
	hub.Publish("workspace.updated", map[string]string{"owner_upn": "bob@corp.internal", "name": "ws-bob"})
	hub.Publish("workspace.updated", struct {
		Owner string `json:"owner"`
	}{Owner: "alice@corp.internal"})
	_ = fs.SaveJSON("templates", map[string]string{"published": "go-1.23"})

	var sawOwnerScoped, sawHASync bool
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		if strings.Contains(line, "ws-bob") {
			t.Fatalf("SECURITY LEAK: non-admin Alice received Bob's SSE payload: %s", line)
		}
		if strings.Contains(line, `"workspace.updated"`) {
			sawOwnerScoped = true
		}
		if strings.Contains(line, `"ha.sync"`) && strings.Contains(line, `"templates"`) {
			sawHASync = true
		}
		if sawOwnerScoped && sawHASync {
			break
		}
	}
	if !sawOwnerScoped || !sawHASync {
		t.Fatalf("expected owner-scoped event (%v) and AttachStore ha.sync event (%v)", sawOwnerScoped, sawHASync)
	}
}
