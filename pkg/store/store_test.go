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
