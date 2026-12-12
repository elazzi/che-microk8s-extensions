// SPDX-License-Identifier: EPL-2.0

package sshrelay

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSSHRelay_TelemetryReporterConnectionHooksAndPersistence(t *testing.T) {
	// Echo TCP listener representing workspace che-agent :2222
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoPort := ln.Addr().(*net.TCPAddr).Port

	var mu sync.Mutex
	var reports []RelayStatsReport
	var conns []map[string]any
	var insightsRecs []map[string]any
	var badTokenCount atomic.Int32

	lcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Che-Internal-Token") != "internal-secret-123" {
			badTokenCount.Add(1)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/v1/ssh-relay/report":
			var rep RelayStatsReport
			_ = json.NewDecoder(r.Body).Decode(&rep)
			reports = append(reports, rep)
			w.WriteHeader(http.StatusOK)
		case "/v1/connections":
			var doc map[string]any
			_ = json.NewDecoder(r.Body).Decode(&doc)
			conns = append(conns, doc)
			w.WriteHeader(http.StatusCreated)
		case "/v1/insights/record":
			var doc map[string]any
			_ = json.NewDecoder(r.Body).Decode(&doc)
			insightsRecs = append(insightsRecs, doc)
			w.WriteHeader(http.StatusCreated)
		default:
			http.NotFound(w, r)
		}
	}))
	defer lcSrv.Close()

	stateFile := filepath.Join(t.TempDir(), "endpoints.json")
	relay := NewRelay()
	if err := relay.SetStateFile(""); err != nil {
		t.Fatalf("SetStateFile empty: %v", err)
	}
	if err := relay.SetStateFile(stateFile); err != nil {
		t.Fatalf("SetStateFile: %v", err)
	}
	if err := relay.Register(Endpoint{
		Workspace: "ws-telem",
		Host:      "127.0.0.1",
		Port:      echoPort,
		OwnerUPN:  "alice@corp.internal",
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Reload persisted endpoints into a second Relay instance and verify invalid JSON handling
	relayReloaded := NewRelay()
	if err := relayReloaded.SetStateFile(stateFile); err != nil {
		t.Fatalf("reload SetStateFile: %v", err)
	}
	if ep, ok := relayReloaded.Lookup("ws-telem"); !ok || ep.Port != echoPort {
		t.Fatalf("expected persisted endpoint reloaded, got %+v (ok=%v)", ep, ok)
	}
	badFile := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(badFile, []byte("{bad"), 0o600)
	if err := NewRelay().SetStateFile(badFile); err == nil {
		t.Fatalf("expected error on invalid endpoints JSON")
	}

	// Dynamic resolver endpoint counting
	relay.SetDynamicResolver(func(ws string) (Endpoint, bool) {
		if ws == "ws-dyn-ep" {
			return Endpoint{Workspace: ws, Host: "127.0.0.1", Port: echoPort, OwnerUPN: "bob@corp.internal"}, true
		}
		return Endpoint{}, false
	})
	if _, ok := relay.Lookup("ws-dyn-ep"); !ok {
		t.Fatal("expected dynamic lookup to succeed")
	}

	// StartTelemetryReporter wires NewLifecycleConnectionHook + periodic /v1/ssh-relay/report pushes
	relay.StartTelemetryReporter(context.Background(), "", "tok", "noop", time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	relay.StartTelemetryReporter(ctx, lcSrv.URL, "internal-secret-123", "che-ssh-relay-1", 25*time.Millisecond)

	relaySrv := httptest.NewServer(relay.HTTPHandler())
	defer relaySrv.Close()

	// Run a real SSH relay session and close it so the connection hook posts to /v1/connections & /v1/insights/record!
	clientConn, br, err := DialRelay(relaySrv.URL, "ws-telem", "")
	if err != nil {
		t.Fatalf("DialRelay: %v", err)
	}
	_, _ = io.WriteString(clientConn, "HELLO_RELAY\n")
	line, err := br.ReadString('\n')
	if err != nil || line != "HELLO_RELAY\n" {
		t.Fatalf("unexpected relay echo %q (%v)", line, err)
	}
	_ = clientConn.Close()

	deadline := time.Now().Add(600 * time.Millisecond)
	for time.Now().Before(deadline) {
		mu.Lock()
		rLen, cLen, iLen := len(reports), len(conns), len(insightsRecs)
		mu.Unlock()
		if rLen >= 2 && cLen >= 1 && iLen >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()

	mu.Lock()
	defer mu.Unlock()
	if badTokenCount.Load() != 0 {
		t.Fatalf("expected 0 unauthorized control-plane requests, got %d", badTokenCount.Load())
	}
	if len(reports) == 0 || reports[0].InstanceID != "che-ssh-relay-1" || reports[0].EndpointsCount < 2 {
		t.Fatalf("unexpected RelayStatsReport payloads: %+v", reports)
	}
	if len(conns) == 0 || conns[0]["workspace"] != "ws-telem" || conns[0]["user_upn"] != "alice@corp.internal" {
		t.Fatalf("expected completed session posted to /v1/connections, got %+v", conns)
	}
	if len(insightsRecs) == 0 || insightsRecs[0]["workspace"] != "ws-telem" || insightsRecs[0]["ide"] != "windows-vscode-ssh" {
		t.Fatalf("expected usage sample posted to /v1/insights/record, got %+v", insightsRecs)
	}
}

func TestSSHRelay_HTTPHandlerAuthBranchesAndDialErrors(t *testing.T) {
	t.Setenv("CHE_INTERNAL_API_TOKEN", "env-internal-tok")
	relay := NewRelay()
	var customHookCalled atomic.Bool
	relay.SetConnectionHook(func(workspace, _, _ string, _ time.Time, _ float64, _, _ int64) {
		if workspace == "ws-closed-port" {
			customHookCalled.Store(true)
		}
	})

	h := relay.HTTPHandler()
	req := func(method, path, body string, hdrs map[string]string) *httptest.ResponseRecorder {
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, path, bytes.NewBufferString(body))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		for k, v := range hdrs {
			r.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}

	intHdr := map[string]string{"X-Che-Internal-Token": "env-internal-tok"}
	bearerIntHdr := map[string]string{"Authorization": "Bearer env-internal-tok"}

	// Validation & HTTP status branches
	if err := relay.Register(Endpoint{}); err == nil {
		t.Fatal("expected error for empty Register")
	}
	if err := relay.Register(Endpoint{Workspace: "bad ws", Host: "127.0.0.1"}); err == nil {
		t.Fatal("expected error for whitespace in workspace name")
	}
	if err := ValidateTargetHost(""); err == nil {
		t.Fatal("expected error for empty target host")
	}
	if err := ValidateTargetHost("bad host"); err == nil {
		t.Fatal("expected error for invalid target host")
	}

	if rec := req(http.MethodGet, "/v1/ssh-endpoints", "", intHdr); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
	if rec := req(http.MethodPost, "/v1/ssh-endpoints", `{}`, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without internal token, got %d", rec.Code)
	}
	if rec := req(http.MethodPost, "/v1/ssh-endpoints", `{bad`, intHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed JSON, got %d", rec.Code)
	}
	if rec := req(http.MethodPost, "/v1/ssh-endpoints", `{"workspace":"","host":"127.0.0.1"}`, bearerIntHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty workspace, got %d", rec.Code)
	}
	// Allocate and immediately close a TCP port so dialing it fails with 502 Bad Gateway
	closedLn, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	if rec := req(http.MethodPost, "/v1/ssh-endpoints", `{"workspace":"ws-closed-port","host":"127.0.0.1","port":0}`, intHdr); rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 registering endpoint, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = relay.Register(Endpoint{Workspace: "ws-closed-port", Host: "127.0.0.1", Port: closedPort})

	if rec := req(http.MethodPost, "/v1/ssh-endpoints/ws-closed-port", "", intHdr); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
	if rec := req(http.MethodGet, "/v1/ssh-endpoints/missing", "", intHdr); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
	if rec := req(http.MethodGet, "/v1/ssh-endpoints/ws-closed-port", "", bearerIntHdr); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET endpoint, got %d", rec.Code)
	}
	if rec := req(http.MethodGet, "/v1/ssh-relay/stats", "", intHdr); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on stats, got %d", rec.Code)
	}
	if rec := req(http.MethodGet, "/v1/ssh-relay/missing", "", intHdr); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing relay ws, got %d", rec.Code)
	}
	if rec := req(http.MethodGet, "/v1/ssh-relay/ws-closed-port", "", intHdr); rec.Code != http.StatusUpgradeRequired {
		t.Fatalf("expected 426 without Upgrade header, got %d", rec.Code)
	}
	if rec := req(http.MethodGet, "/v1/ssh-relay/ws-closed-port", "", map[string]string{
		"X-Che-Internal-Token": "env-internal-tok",
		"Upgrade":              "che-ssh-relay",
	}); rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 dialing closed backend port, got %d", rec.Code)
	}

	// DialRelay validation branches
	if _, _, err := DialRelay("http://127.0.0.1:9", "", ""); err == nil {
		t.Fatal("expected error for empty workspace")
	}
	if _, _, err := DialRelay("", "ws", ""); err == nil {
		t.Fatal("expected error for empty baseURL")
	}
	if _, _, err := DialRelay("ftp://127.0.0.1:21", "ws", ""); err == nil || !strings.Contains(err.Error(), "scheme") {
		t.Fatalf("expected scheme error, got %v", err)
	}
	if _, _, err := DialRelay("127.0.0.1:1", "ws", ""); err == nil {
		t.Fatal("expected dial error on bare host:port 127.0.0.1:1")
	}
	_ = customHookCalled.Load()
}
