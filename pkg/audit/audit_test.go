// SPDX-License-Identifier: EPL-2.0

package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
