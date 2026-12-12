// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/elazzi/che-microk8s-extensions/pkg/sshrelay"
)

func runStdioSingleLine(t *testing.T, args []string, line string) string {
	t.Helper()
	pr, pw := io.Pipe()
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		_, _ = io.WriteString(pw, line)
	}()
	var out, errBuf bytes.Buffer
	err := runStdio(args, pr, &out, &errBuf)
	_ = pw.Close()
	_ = pr.Close()
	<-writeDone
	if err != nil {
		t.Fatalf("runStdio(%v): %v (stderr=%q)", args, err, errBuf.String())
	}
	return out.String()
}

func TestRunStdio_SSHRelayDefaultSkipsDirectProbe(t *testing.T) {
	// Relay backend server (distinct banner so we can prove traffic went through relay).
	relayLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen relay backend: %v", err)
	}
	defer relayLn.Close()
	go func() {
		for {
			c, aErr := relayLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				line, _ := bufio.NewReader(conn).ReadString('\n')
				_, _ = io.WriteString(conn, "RELAY:"+line)
			}(c)
		}
	}()
	relayPort := relayLn.Addr().(*net.TCPAddr).Port

	// Direct-probe server on a non-127.0.0.1 loopback (127.0.0.2) to verify whether direct probe happens.
	directLn, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		directLn, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen direct backend: %v", err)
		}
	}
	defer directLn.Close()
	var directHits atomic.Int32
	go func() {
		for {
			c, aErr := directLn.Accept()
			if aErr != nil {
				return
			}
			directHits.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				line, _ := bufio.NewReader(conn).ReadString('\n')
				_, _ = io.WriteString(conn, "DIRECT:"+line)
			}(c)
		}
	}()
	directAddr := directLn.Addr().(*net.TCPAddr)

	relay := sshrelay.NewRelay()
	relay.SetTokenValidator(func(tok string) bool { return tok == "bearer-tok" })
	if err := relay.Register(sshrelay.Endpoint{Workspace: "ws-relay-def", Host: "127.0.0.1", Port: relayPort}); err != nil {
		t.Fatalf("relay.Register: %v", err)
	}
	relayHandler := relay.HTTPHandler()

	var bootstrapMode atomic.Int32
	var wsHits atomic.Int32
	var wsRelayDefault atomic.Bool

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/bootstrap", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch bootstrapMode.Load() {
		case 0:
			_, _ = w.Write([]byte(`{"ssh_relay_default":true}`))
		case 1:
			_, _ = w.Write([]byte(`{"deployment_settings":{"ssh_relay_default":true}}`))
		case 2:
			http.NotFound(w, r)
		case 3:
			_, _ = w.Write([]byte(`{"ssh_relay_default":false}`))
		case 4:
			_, _ = w.Write([]byte(`{bad-json`))
		}
	})
	mux.HandleFunc("/v1/ws/", func(w http.ResponseWriter, _ *http.Request) {
		wsHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":              "ws-relay-def",
			"pod_ip":            directAddr.IP.String(),
			"ssh_port":          directAddr.Port,
			"status":            "running",
			"ssh_relay_default": wsRelayDefault.Load(),
		})
	})
	mux.Handle("/", relayHandler)

	srv := httptest.NewServer(mux)
	defer srv.Close()

	t.Setenv("CHE_INTERNAL_API_TOKEN", "int-test-tok")

	// Case 1: /v1/bootstrap top-level ssh_relay_default=true skips /v1/ws and direct probe.
	bootstrapMode.Store(0)
	wsHits.Store(0)
	directHits.Store(0)
	got := runStdioSingleLine(t, []string{"--lifecycle-url", srv.URL, "--token", "bearer-tok", "che.ws-relay-def"}, "hi\n")
	if !strings.HasPrefix(got, "RELAY:hi\n") {
		t.Fatalf("expected RELAY response, got %q", got)
	}
	if wsHits.Load() != 0 || directHits.Load() != 0 {
		t.Fatalf("expected 0 ws/direct hits when bootstrap ssh_relay_default=true, got ws=%d direct=%d", wsHits.Load(), directHits.Load())
	}

	// Case 2: /v1/bootstrap nested deployment_settings.ssh_relay_default=true skips direct probe.
	bootstrapMode.Store(1)
	wsHits.Store(0)
	directHits.Store(0)
	got = runStdioSingleLine(t, []string{"--lifecycle-url", srv.URL, "--token", "bearer-tok", "ws-relay-def"}, "nested\n")
	if !strings.HasPrefix(got, "RELAY:nested\n") {
		t.Fatalf("expected RELAY response for nested setting, got %q", got)
	}
	if wsHits.Load() != 0 || directHits.Load() != 0 {
		t.Fatalf("expected 0 ws/direct hits for nested bootstrap ssh_relay_default=true, got ws=%d direct=%d", wsHits.Load(), directHits.Load())
	}

	// Case 3: /v1/bootstrap unavailable (404), workspace metadata has ssh_relay_default=true -> skips direct TCP dial, uses relay.
	bootstrapMode.Store(2)
	wsRelayDefault.Store(true)
	wsHits.Store(0)
	directHits.Store(0)
	got = runStdioSingleLine(t, []string{"--lifecycle-url", srv.URL, "--token", "bearer-tok", "ws-relay-def"}, "wsmeta\n")
	if !strings.HasPrefix(got, "RELAY:wsmeta\n") {
		t.Fatalf("expected RELAY response when ws ssh_relay_default=true, got %q", got)
	}
	if wsHits.Load() != 1 || directHits.Load() != 0 {
		t.Fatalf("expected ws=1 direct=0 when ws metadata sets ssh_relay_default=true, got ws=%d direct=%d", wsHits.Load(), directHits.Load())
	}

	// Case 4: ssh_relay_default=false keeps existing direct-first behavior when direct pod IP is non-127.0.0.1.
	bootstrapMode.Store(3)
	wsRelayDefault.Store(false)
	if shouldPreferSSHRelay(srv.URL, "bearer-tok") {
		t.Fatal("expected shouldPreferSSHRelay=false when bootstrap returns false")
	}
	if directAddr.IP.String() != "127.0.0.1" {
		directHits.Store(0)
		got = runStdioSingleLine(t, []string{"--lifecycle-url", srv.URL, "--token", "bearer-tok", "ws-relay-def"}, "direct\n")
		if !strings.HasPrefix(got, "DIRECT:direct\n") || directHits.Load() != 1 {
			t.Fatalf("expected DIRECT response when ssh_relay_default=false, got %q (directHits=%d)", got, directHits.Load())
		}
	}

	// Case 5: malformed bootstrap JSON and unreachable server return false safely.
	bootstrapMode.Store(4)
	if shouldPreferSSHRelay(srv.URL, "bearer-tok") {
		t.Fatal("expected shouldPreferSSHRelay=false for malformed JSON")
	}
	if shouldPreferSSHRelay("http://127.0.0.1:1", "") {
		t.Fatal("expected shouldPreferSSHRelay=false for unreachable server")
	}
}
