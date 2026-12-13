// SPDX-License-Identifier: EPL-2.0

package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLoggerRingBufferAndFilePersistence(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "audit.jsonl")
	var mirror bytes.Buffer

	fixedNow := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	logger, err := NewLogger(Config{
		FilePath:     logPath,
		RingCapacity: 3,
		MirrorWriter: &mirror,
		Clock:        func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewLogger failed: %v", err)
	}
	defer logger.Close()

	for i := 1; i <= 5; i++ {
		err := logger.Record(Event{
			Action:    "workspace.admitted",
			Actor:     fmt.Sprintf("user-%d@contoso.com", i),
			Groups:    []string{"entra-group:1111"},
			Workspace: fmt.Sprintf("ws-%d", i),
			Namespace: "alice-che",
			SourceIP:  "10.20.0.15",
			Outcome:   "allowed",
			Reason:    "policy satisfied",
			Details:   map[string]any{"seq": i},
		})
		if err != nil {
			t.Fatalf("Record %d failed: %v", i, err)
		}
	}

	// Ring capacity is 3, so only events 3, 4, 5 should remain in memory.
	recent := logger.Recent(0, Filter{})
	if len(recent) != 3 {
		t.Fatalf("expected 3 events in ring buffer, got %d", len(recent))
	}
	if recent[0].Workspace != "ws-3" || recent[1].Workspace != "ws-4" || recent[2].Workspace != "ws-5" {
		t.Fatalf("unexpected ring order: %+v", recent)
	}
	if recent[0].Timestamp != fixedNow.Format(time.RFC3339Nano) {
		t.Fatalf("unexpected timestamp %q", recent[0].Timestamp)
	}

	// Verify append-only JSONL file contains all 5 events.
	f, err := os.Open(logPath)
	if err != nil {
		t.Fatalf("open audit file: %v", err)
	}
	defer f.Close()

	var fileEvents []Event
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var evt Event
		if err := json.Unmarshal(scanner.Bytes(), &evt); err != nil {
			t.Fatalf("unmarshal jsonl line: %v", err)
		}
		fileEvents = append(fileEvents, evt)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan audit file: %v", err)
	}
	if len(fileEvents) != 5 {
		t.Fatalf("expected 5 events in file, got %d", len(fileEvents))
	}
	if fileEvents[0].Workspace != "ws-1" || fileEvents[4].Workspace != "ws-5" {
		t.Fatalf("unexpected file events: first=%q last=%q", fileEvents[0].Workspace, fileEvents[4].Workspace)
	}

	// Verify mirror also received 5 lines.
	mirrorLines := 0
	mScan := bufio.NewScanner(&mirror)
	for mScan.Scan() {
		mirrorLines++
	}
	if mirrorLines != 5 {
		t.Fatalf("expected 5 mirrored lines, got %d", mirrorLines)
	}
}

func TestLoggerConcurrencyAndFiltering(t *testing.T) {
	t.Parallel()

	logger, err := NewLogger(Config{RingCapacity: 256})
	if err != nil {
		t.Fatalf("NewLogger failed: %v", err)
	}
	defer logger.Close()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				outcome := "allowed"
				action := "copilot.egress.allowed"
				if i%2 == 0 {
					outcome = "denied"
					action = "copilot.egress.denied"
				}
				_ = logger.Record(Event{
					Action:    action,
					Actor:     fmt.Sprintf("dev-%d@contoso.com", id),
					Workspace: fmt.Sprintf("ws-%d", id),
					Namespace: "dev-ns",
					Outcome:   outcome,
				})
				_ = logger.Recent(5, Filter{Actor: fmt.Sprintf("dev-%d@contoso.com", id)})
			}
		}(g)
	}
	wg.Wait()

	denied := logger.Recent(0, Filter{Action: "copilot.egress.denied", Outcome: "denied"})
	if len(denied) != 80 {
		t.Fatalf("expected 80 denied events, got %d", len(denied))
	}
	limited := logger.Recent(10, Filter{Action: "copilot.egress.allowed"})
	if len(limited) != 10 {
		t.Fatalf("expected 10 limited allowed events, got %d", len(limited))
	}
}

func TestLoggerHTTPHandlersAndRemoteForward(t *testing.T) {
	t.Parallel()

	sinkLogger, err := NewLogger(Config{RingCapacity: 32})
	if err != nil {
		t.Fatalf("sink NewLogger: %v", err)
	}
	defer sinkLogger.Close()

	sinkServer := httptest.NewServer(sinkLogger.HTTPHandler())
	defer sinkServer.Close()

	localLogger, err := NewLogger(Config{
		RingCapacity: 32,
		RemoteURL:    sinkServer.URL + "/v1/audit",
	})
	if err != nil {
		t.Fatalf("local NewLogger: %v", err)
	}
	defer localLogger.Close()

	if err := localLogger.Record(Event{
		Action:    "template.denied",
		Actor:     "entra:bob@contoso.com",
		Workspace: "finance-app",
		Namespace: "bob-che",
		Outcome:   "denied",
		Reason:    "user not in allowed entra groups",
	}); err != nil {
		t.Fatalf("local Record: %v", err)
	}

	// Verify the remote HTTP sink received the forwarded event.
	req := httptest.NewRequest(http.MethodGet, "/v1/audit?action=template.denied&outcome=denied", nil)
	rec := httptest.NewRecorder()
	sinkLogger.HTTPHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from GET /v1/audit, got %d: %s", rec.Code, rec.Body.String())
	}

	var listResp struct {
		Count  int     `json:"count"`
		Events []Event `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode GET /v1/audit: %v", err)
	}
	if listResp.Count != 1 || len(listResp.Events) != 1 {
		t.Fatalf("expected 1 forwarded event, got %+v", listResp)
	}
	if listResp.Events[0].Actor != "entra:bob@contoso.com" {
		t.Fatalf("unexpected actor: %q", listResp.Events[0].Actor)
	}

	// Verify POST /v1/audit rejects missing action.
	badReq := httptest.NewRequest(http.MethodPost, "/v1/audit", bytes.NewBufferString(`{"actor":"alice"}`))
	badRec := httptest.NewRecorder()
	sinkLogger.HTTPHandler().ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing action, got %d", badRec.Code)
	}
}

type mockAuditBackingStore struct {
	mu      sync.Mutex
	rows    [][]byte
	failApp bool
	failQry bool
}

func (m *mockAuditBackingStore) AppendAudit(_, _, _, _, _ string, rawJSON []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failApp {
		return fmt.Errorf("mock append error")
	}
	m.rows = append(m.rows, append([]byte(nil), rawJSON...))
	return nil
}

func (m *mockAuditBackingStore) QueryAudit(_ context.Context, limit int) ([]json.RawMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failQry {
		return nil, fmt.Errorf("mock query error")
	}
	if limit <= 0 {
		limit = 100
	}
	out := make([]json.RawMessage, 0, limit)
	for i := len(m.rows) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, json.RawMessage(append([]byte(nil), m.rows[i]...)))
	}
	return out, nil
}

func TestLogger_StartupRehydrationAuditStoreSyncAndHTTPBounds(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "nested", "audit.jsonl")

	// Seed JSONL file with 4 valid events plus blank/malformed lines, then open with RingCapacity=3
	seedLines := []string{
		"",
		"not-json",
		`{"timestamp":"2026-12-12T01:00:00Z","action":"auth.login.success","actor":"u1@corp","outcome":"allowed"}`,
		`{"timestamp":"2026-12-12T02:00:00Z","action":"auth.login.success","actor":"u2@corp","outcome":"allowed"}`,
		`{"timestamp":"2026-12-12T03:00:00Z","action":"workspace.created","actor":"u3@corp","workspace":"ws-3","outcome":"allowed"}`,
		`{"timestamp":"2026-12-12T04:00:00Z","action":"ssh.session.opened","actor":"u4@corp","workspace":"ws-4","namespace":"u4-che","outcome":"allowed"}`,
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(logPath, []byte(strings.Join(seedLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write seed audit.jsonl: %v", err)
	}

	rep1, err := NewLogger(Config{FilePath: logPath, RingCapacity: 3, InternalAPIToken: "tok-secret"})
	if err != nil {
		t.Fatalf("NewLogger rep1: %v", err)
	}
	defer rep1.Close()

	// Verify startup rehydration kept tail 3 events [u2, u3, u4] in chronological order
	rehydrated := rep1.Recent(0, Filter{})
	if len(rehydrated) != 3 || rehydrated[0].Actor != "u2@corp" || rehydrated[2].Actor != "u4@corp" {
		t.Fatalf("expected rehydrated tail [u2, u3, u4], got %+v", rehydrated)
	}

	// Attach shared HA AuditBackingStore to rep1 (backfills rehydrated events) and rep2 (empty local ring)
	sharedStore := &mockAuditBackingStore{}
	rep1.SetAuditStore(sharedStore)

	rep2, err := NewLogger(Config{RingCapacity: 16})
	if err != nil {
		t.Fatalf("NewLogger rep2: %v", err)
	}
	defer rep2.Close()
	rep2.SetAuditStore(sharedStore)

	// POST an auth audit event to rep1 via HTTPHandler with X-Forwarded-For
	postReq := httptest.NewRequest(http.MethodPost, "/v1/audit", bytes.NewBufferString(`{"action":"auth.login.failed","actor":"mallory@corp","outcome":"denied"}`))
	postReq.Header.Set("X-Forwarded-For", "10.50.10.22, 127.0.0.1")
	postRec := httptest.NewRecorder()
	rep1.HTTPHandler().ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted on POST /v1/audit, got %d: %s", postRec.Code, postRec.Body.String())
	}

	// Query from rep2 (simulating load-balanced GET /v1/audit on sibling replica!)
	getReq := httptest.NewRequest(http.MethodGet, "/v1/audit?limit=2", nil)
	getRec := httptest.NewRecorder()
	rep2.HTTPHandler().ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on rep2 GET /v1/audit, got %d", getRec.Code)
	}
	var respDoc struct {
		Count  int     `json:"count"`
		Events []Event `json:"events"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &respDoc); err != nil {
		t.Fatalf("decode rep2 audit response: %v", err)
	}
	if respDoc.Count != 2 || respDoc.Events[0].Actor != "u4@corp" || respDoc.Events[1].Actor != "mallory@corp" || respDoc.Events[1].SourceIP != "10.50.10.22" {
		t.Fatalf("unexpected cross-replica audit events: %+v", respDoc)
	}

	// Filter query across namespace & workspace via sharedStore
	nsFiltered := rep2.Recent(5, Filter{Namespace: "u4-che", Workspace: "ws-4"})
	if len(nsFiltered) != 1 || nsFiltered[0].Actor != "u4@corp" {
		t.Fatalf("unexpected namespace filter result: %+v", nsFiltered)
	}

	// Fallback to local ring when sharedStore.QueryAudit errors
	sharedStore.mu.Lock()
	sharedStore.failQry = true
	sharedStore.mu.Unlock()
	fallbackEvts := rep1.Recent(2, Filter{})
	if len(fallbackEvts) != 2 || fallbackEvts[1].Actor != "mallory@corp" {
		t.Fatalf("expected fallback to local ring on store query error, got %+v", fallbackEvts)
	}

	// AppendAudit error propagates from Record
	sharedStore.mu.Lock()
	sharedStore.failApp = true
	sharedStore.mu.Unlock()
	if err := rep2.Record(Event{Action: "test.fail"}); err == nil {
		t.Fatal("expected Record error when backing store AppendAudit fails")
	}

	// HTTP edge cases: >256KiB 413, invalid JSON 400, invalid limit 400, 405 method not allowed, IPv6 RemoteAddr
	huge := bytes.Repeat([]byte("a"), DefaultMaxBodyBytes+1024)
	hugeReq := httptest.NewRequest(http.MethodPost, "/v1/audit", bytes.NewReader(huge))
	hugeRec := httptest.NewRecorder()
	rep1.HTTPHandler().ServeHTTP(hugeRec, hugeReq)
	if hugeRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >256KiB body, got %d", hugeRec.Code)
	}

	badJSONRec := httptest.NewRecorder()
	rep1.HTTPHandler().ServeHTTP(badJSONRec, httptest.NewRequest(http.MethodPost, "/v1/audit", bytes.NewBufferString("{bad")))
	if badJSONRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid JSON, got %d", badJSONRec.Code)
	}

	badLimRec := httptest.NewRecorder()
	rep1.HTTPHandler().ServeHTTP(badLimRec, httptest.NewRequest(http.MethodGet, "/v1/audit?limit=-1", nil))
	if badLimRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative limit, got %d", badLimRec.Code)
	}

	putRec := httptest.NewRecorder()
	rep1.HTTPHandler().ServeHTTP(putRec, httptest.NewRequest(http.MethodPut, "/v1/audit", nil))
	if putRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for PUT /v1/audit, got %d", putRec.Code)
	}

	rep1.SetAuditStore(nil)
	ipv6Req := httptest.NewRequest(http.MethodPost, "/v1/audit", bytes.NewBufferString(`{"action":"ssh.connect"}`))
	ipv6Req.RemoteAddr = "[::1]:54321"
	ipv6Rec := httptest.NewRecorder()
	rep1.HTTPHandler().ServeHTTP(ipv6Rec, ipv6Req)
	if ipv6Rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for IPv6 request, got %d", ipv6Rec.Code)
	}

	// Empty action error and closed logger error
	if err := rep1.Record(Event{Action: "   "}); err == nil {
		t.Fatal("expected error for empty action")
	}
	_ = rep1.Close()
	_ = rep1.Close() // idempotent second close
	if err := rep1.Record(Event{Action: "after.close"}); err == nil {
		t.Fatal("expected error recording to closed logger")
	}
}

func TestLogger_ExportCSVAndJSONL(t *testing.T) {
	l, err := NewLogger(Config{RingCapacity: 16})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_ = l.Record(Event{Action: "security.test", Actor: "admin@corp.internal", Workspace: "ws-1", Outcome: "allowed", Reason: "ok"})

	h := l.HTTPHandler()
	for _, tc := range []struct {
		fmt     string
		wantCT  string
		wantSub string
	}{
		{"csv", "text/csv", "timestamp,action,actor,workspace"},
		{"jsonl", "application/x-ndjson", `"action":"security.test"`},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/audit?format="+tc.fmt, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("format=%s status=%d", tc.fmt, rec.Code)
		}
		if !strings.Contains(rec.Header().Get("Content-Type"), tc.wantCT) {
			t.Fatalf("format=%s Content-Type=%q", tc.fmt, rec.Header().Get("Content-Type"))
		}
		if !strings.Contains(rec.Body.String(), tc.wantSub) {
			t.Fatalf("format=%s body missing %q: %s", tc.fmt, tc.wantSub, rec.Body.String())
		}
	}
}
