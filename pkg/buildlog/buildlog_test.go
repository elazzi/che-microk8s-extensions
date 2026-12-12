// SPDX-License-Identifier: EPL-2.0

package buildlog

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/store"
)

func TestBuildLog_AppendListAndSSEStreaming(t *testing.T) {
	store := NewStore(100, func() time.Time { return time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC) })
	srv := httptest.NewServer(store.HTTPHandler())
	defer srv.Close()

	// 1. Append initial log line via HTTP POST
	body, _ := json.Marshal(Entry{Workspace: "ws-go", Stage: "prebuild", Message: "cloned PowerStore snapshot"})
	resp, err := http.Post(srv.URL+"/v1/builds/log", "application/json", bytes.NewReader(body))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("post log failed: status=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// 2. Open SSE stream and confirm replay + live push
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/builds/stream?workspace=ws-go", nil)
	sResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer sResp.Body.Close()

	go func() {
		time.Sleep(40 * time.Millisecond)
		_, _ = store.Append(Entry{Workspace: "ws-go", Stage: "agent", Message: "SSH ready on 10.244.0.15:2222"})
	}()

	scanner := bufio.NewScanner(sResp.Body)
	var seen []string
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data: ") {
			seen = append(seen, strings.TrimPrefix(line, "data: "))
			if len(seen) == 2 {
				cancel()
				break
			}
		}
	}
	if len(seen) != 2 || !strings.Contains(seen[0], "PowerStore") || !strings.Contains(seen[1], "SSH ready") {
		t.Fatalf("unexpected SSE stream events: %v", seen)
	}
}

type nonFlusherBuildWriter struct {
	hdr  http.Header
	code int
}

func (w *nonFlusherBuildWriter) Header() http.Header {
	if w.hdr == nil {
		w.hdr = make(http.Header)
	}
	return w.hdr
}
func (w *nonFlusherBuildWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *nonFlusherBuildWriter) WriteHeader(code int)        { w.code = code }

func TestBuildLog_MultiReplicaHASyncAuthorizerAndCrossReplicaSSE(t *testing.T) {
	haStore, err := store.NewFileStore("")
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}

	// Seed local buildlogs.json with maxLines=3 and auto-migrate into HA store
	localFile := filepath.Join(t.TempDir(), "buildlogs.json")
	seed := NewStore(3, nil)
	_ = seed.SetStateFile(localFile)
	for i := 0; i < 4; i++ {
		_, _ = seed.Append(Entry{Workspace: "ws-ha", Message: "boot-step"})
	}

	rep1 := NewStore(50, nil)
	rep1.SetOnChange(func() {})
	if err := rep1.SetPersister(haStore); err != nil {
		t.Fatalf("rep1 SetPersister: %v", err)
	}
	if err := rep1.SetStateFile(localFile); err != nil {
		t.Fatalf("rep1 SetStateFile auto-migrate: %v", err)
	}

	rep2 := NewStore(50, nil)
	if err := rep2.SetPersister(haStore); err != nil {
		t.Fatalf("rep2 SetPersister: %v", err)
	}
	rep2.SetAuthorizer(func(workspace, callerUPN, callerRole string) bool {
		return callerRole == "admin" || (workspace == "ws-ha" && callerUPN == "alice@corp")
	})

	// 1. Direct Subscribe + double unsubscribe
	ch, unsub := rep1.Subscribe("ws-ha")
	if ch == nil {
		t.Fatal("expected Subscribe channel")
	}
	unsub()
	unsub()

	// 2. Owner authorization on GET /v1/builds/logs: Bob -> 403, Alice -> 200 (sees 3 migrated entries)
	srv2 := httptest.NewServer(rep2.HTTPHandler())
	defer srv2.Close()

	bobReq, _ := http.NewRequest(http.MethodGet, srv2.URL+"/v1/builds/logs?workspace=ws-ha", nil)
	bobReq.Header.Set("X-Forwarded-Email", "bob@corp")
	bobResp, _ := http.DefaultClient.Do(bobReq)
	bobResp.Body.Close()
	if bobResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-owner Bob, got %d", bobResp.StatusCode)
	}

	aliceReq, _ := http.NewRequest(http.MethodGet, srv2.URL+"/v1/builds/logs?workspace=ws-ha", nil)
	aliceReq.Header.Set("X-Forwarded-Email", "alice@corp")
	aliceResp, _ := http.DefaultClient.Do(aliceReq)
	var entries []Entry
	_ = json.NewDecoder(aliceResp.Body).Decode(&entries)
	aliceResp.Body.Close()
	if aliceResp.StatusCode != http.StatusOK || len(entries) != 3 {
		t.Fatalf("expected 200 with 3 migrated entries for owner Alice, got %d len=%d", aliceResp.StatusCode, len(entries))
	}

	// 3. Cross-replica live SSE: open /v1/builds/stream on rep2 while appending new log on rep1!
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	sseReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv2.URL+"/v1/builds/stream?workspace=ws-ha", nil)
	sseReq.Header.Set("X-Forwarded-Email", "alice@corp")
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("open rep2 SSE stream: %v", err)
	}
	defer sseResp.Body.Close()

	go func() {
		time.Sleep(160 * time.Millisecond)
		_, _ = rep1.Append(Entry{Workspace: "ws-ha", Stage: "ide", Message: "CROSS_REPLICA_READY"})
	}()

	sc := bufio.NewScanner(sseResp.Body)
	sawCrossReplica := false
	for sc.Scan() {
		line := sc.Text()
		if strings.Contains(line, "CROSS_REPLICA_READY") {
			sawCrossReplica = true
			cancel()
			break
		}
	}
	if !sawCrossReplica {
		t.Fatal("expected rep2 SSE stream to push log line appended on rep1 via shared HA store")
	}

	// 4. Browser user injection block on POST /v1/builds/log + error/405 branches
	h1 := rep1.HTTPHandler()
	h2 := rep2.HTTPHandler()

	injReq := httptest.NewRequest(http.MethodPost, "/v1/builds/log", bytes.NewBufferString(`{"workspace":"ws-ha","message":"spoof"}`))
	injReq.Header.Set("X-Forwarded-Email", "bob@corp")
	injReq.Header.Set("X-Che-Role", "user")
	injRec := httptest.NewRecorder()
	h1.ServeHTTP(injRec, injReq)
	if injRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when non-admin browser session posts build log, got %d", injRec.Code)
	}

	nf := &nonFlusherBuildWriter{}
	nfReq := httptest.NewRequest(http.MethodGet, "/v1/builds/stream?workspace=ws-ha", nil)
	h1.ServeHTTP(nf, nfReq)
	if nf.code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on non-flusher writer, got %d", nf.code)
	}

	for _, tc := range []struct {
		h      http.Handler
		method string
		path   string
		body   string
		email  string
		want   int
	}{
		{h1, http.MethodGet, "/v1/builds/log", ``, "", http.StatusMethodNotAllowed},
		{h1, http.MethodPost, "/v1/builds/log", `{bad`, "", http.StatusBadRequest},
		{h1, http.MethodPost, "/v1/builds/log", `{"workspace":""}`, "", http.StatusBadRequest},
		{h1, http.MethodPost, "/v1/builds/logs", ``, "", http.StatusMethodNotAllowed},
		{h1, http.MethodPost, "/v1/builds/stream", ``, "", http.StatusMethodNotAllowed},
		{h1, http.MethodGet, "/v1/builds/stream", ``, "", http.StatusBadRequest},
		{h2, http.MethodGet, "/v1/builds/stream?workspace=ws-ha", ``, "bob@corp", http.StatusForbidden},
	} {
		req := httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body))
		if tc.email != "" {
			req.Header.Set("X-Forwarded-Email", tc.email)
		}
		rec := httptest.NewRecorder()
		tc.h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s %s: expected %d, got %d", tc.method, tc.path, tc.want, rec.Code)
		}
	}

	_ = rep1.SetPersister(nil)
	corrupt := filepath.Join(t.TempDir(), "corrupt-logs.json")
	_ = os.WriteFile(corrupt, []byte("{bad"), 0o600)
	if err := NewStore(10, nil).SetStateFile(corrupt); err == nil {
		t.Fatal("expected corrupt buildlogs.json error")
	}
}
