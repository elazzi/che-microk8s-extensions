// SPDX-License-Identifier: EPL-2.0

package sshrelay

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestRelay_SetAllowedTargetCIDR_EnforcementAndConcurrency(t *testing.T) {
	// Local echo TCP server simulating che-agent on 127.0.0.1:<port>.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoPort := ln.Addr().(*net.TCPAddr).Port

	relay := NewRelay()
	if got := relay.AllowedTargetCIDR(); got != "" {
		t.Fatalf("initial AllowedTargetCIDR = %q, want empty", got)
	}

	// Invalid CIDR must return an error and keep CIDR unrestricted.
	if err := relay.SetAllowedTargetCIDR("not-a-cidr"); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
	if got := relay.AllowedTargetCIDR(); got != "" {
		t.Fatalf("AllowedTargetCIDR after invalid = %q, want empty", got)
	}

	// Restrict to 10.200.0.0/16.
	if err := relay.SetAllowedTargetCIDR("10.200.5.9/16"); err != nil {
		t.Fatalf("SetAllowedTargetCIDR(10.200.5.9/16): %v", err)
	}
	if got := relay.AllowedTargetCIDR(); got != "10.200.0.0/16" {
		t.Fatalf("AllowedTargetCIDR = %q, want 10.200.0.0/16", got)
	}

	// Registering an IP outside CIDR fails cleanly.
	if err := relay.Register(Endpoint{Workspace: "ws-out", Host: "127.0.0.1", Port: echoPort}); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("expected blocked error registering 127.0.0.1 outside 10.200.0.0/16, got %v", err)
	}
	// Registering an IP inside CIDR succeeds.
	if err := relay.Register(Endpoint{Workspace: "ws-in", Host: "10.200.1.5", Port: 2222}); err != nil {
		t.Fatalf("expected 10.200.1.5 inside 10.200.0.0/16 to register, got %v", err)
	}

	// Dynamic resolver returning an IP or hostname resolving outside CIDR must be rejected with 403 Forbidden at dial time.
	relay.SetDynamicResolver(func(ws string) (Endpoint, bool) {
		switch ws {
		case "ws-dyn-ip":
			return Endpoint{Workspace: ws, Host: "127.0.0.1", Port: echoPort}, true
		case "ws-dyn-host":
			return Endpoint{Workspace: ws, Host: "localhost", Port: echoPort}, true
		default:
			return Endpoint{}, false
		}
	})

	srv := httptest.NewServer(relay.HTTPHandler())
	defer srv.Close()

	for _, ws := range []string{"ws-dyn-ip", "ws-dyn-host"} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/ssh-relay/"+ws, nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "che-ssh-relay")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("GET /v1/ssh-relay/%s: %v", ws, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for %s outside CIDR, got %d", ws, resp.StatusCode)
		}
	}

	// Updating CIDR to 127.0.0.0/8 allows dialing 127.0.0.1.
	if err := relay.SetAllowedTargetCIDR("127.0.0.0/8"); err != nil {
		t.Fatalf("SetAllowedTargetCIDR(127.0.0.0/8): %v", err)
	}
	conn, br, err := DialRelay(srv.URL, "ws-dyn-ip", "")
	if err != nil {
		t.Fatalf("DialRelay with 127.0.0.0/8 allowed: %v", err)
	}
	if _, err := io.WriteString(conn, "ping\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := br.ReadString('\n')
	_ = conn.Close()
	if err != nil || got != "ping\n" {
		t.Fatalf("echo = (%q, %v), want (\"ping\\n\", nil)", got, err)
	}

	// Clearing CIDR with empty string restores unrestricted default behavior.
	if err := relay.SetAllowedTargetCIDR(""); err != nil {
		t.Fatalf("SetAllowedTargetCIDR(\"\"): %v", err)
	}
	if got := relay.AllowedTargetCIDR(); got != "" {
		t.Fatalf("AllowedTargetCIDR after clear = %q, want empty", got)
	}
	if err := relay.Register(Endpoint{Workspace: "ws-any", Host: "192.168.10.20", Port: 2222}); err != nil {
		t.Fatalf("Register after clear: %v", err)
	}

	// Concurrent SetAllowedTargetCIDR / AllowedTargetCIDR / Register must be race-free.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			cidrs := []string{"10.200.0.0/16", "127.0.0.0/8", ""}
			for j := 0; j < 30; j++ {
				_ = relay.SetAllowedTargetCIDR(cidrs[(idx+j)%len(cidrs)])
				_ = relay.AllowedTargetCIDR()
			}
		}(i)
		go func() {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				_ = relay.Register(Endpoint{Workspace: "ws-conc", Host: "10.200.0.10", Port: 2222})
				_, _ = relay.Lookup("ws-conc")
			}
		}()
	}
	wg.Wait()
}
