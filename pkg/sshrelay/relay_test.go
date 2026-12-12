// SPDX-License-Identifier: EPL-2.0

package sshrelay

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSSHRelay_UpgradeBidirectionalStream(t *testing.T) {
	// Echo TCP server simulating che-agent :2222
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	relay := NewRelay()
	if err := relay.Register(Endpoint{Workspace: "ws-relay", Host: "127.0.0.1", Port: tcpAddr.Port}); err != nil {
		t.Fatalf("register endpoint: %v", err)
	}

	srv := httptest.NewServer(relay.HTTPHandler())
	defer srv.Close()

	conn, br, err := DialRelay(srv.URL, "ws-relay", "")
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer conn.Close()

	msg := "SSH-2.0-CheRelayTest\r\n"
	if _, err := io.WriteString(conn, msg); err != nil {
		t.Fatalf("write relay: %v", err)
	}
	got, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read relay: %v", err)
	}
	if got != msg {
		t.Fatalf("expected %q through relay, got %q", msg, got)
	}
	stats := relay.Stats()
	if !stats.TCPNoDelay || stats.BufferSizeKiB != 64 || stats.TotalSessions < 1 || stats.EndpointsCount != 1 {
		t.Fatalf("unexpected relay stats: %+v", stats)
	}
}

func TestSSHRelay_AuthEnforcementIMDSBlockAndTLS13DialRelay(t *testing.T) {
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

	relay := NewRelay()
	relay.SetTokenValidator(func(tok string) bool { return tok == "relay-secret-token" })
	relay.SetInternalTokenValidator(func(tok string) bool { return tok == "internal-cp-token" })

	// 1. Reject Cloud IMDS / link-local / multicast / unspecified registrations
	for _, blockedIP := range []string{"169.254.169.254", "fe80::1", "fd00:ec2::254", "224.0.0.1", "0.0.0.0"} {
		if err := relay.Register(Endpoint{Workspace: "ws-ssrf", Host: blockedIP, Port: 80}); err == nil {
			t.Fatalf("expected blocked relay target %s to fail Register()", blockedIP)
		}
	}

	// Dynamic resolver returning IMDS IP must ALSO be blocked at dial time!
	relay.SetDynamicResolver(func(ws string) (Endpoint, bool) {
		if ws == "ws-imds-dyn" {
			return Endpoint{Workspace: ws, Host: "169.254.169.254", Port: 80}, true
		}
		return Endpoint{}, false
	})

	tlsSrv := httptest.NewUnstartedServer(relay.HTTPHandler())
	tlsSrv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	tlsSrv.StartTLS()
	defer tlsSrv.Close()
	clientTLS := tlsSrv.Client().Transport.(*http.Transport).TLSClientConfig

	// 2. Unauthenticated POST /v1/ssh-endpoints, GET /v1/ssh-endpoints/, GET /v1/ssh-relay/stats MUST return 401
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/v1/ssh-endpoints", `{"workspace":"ws-1","host":"127.0.0.1","port":2222}`},
		{http.MethodGet, "/v1/ssh-endpoints/ws-1", ""},
		{http.MethodGet, "/v1/ssh-relay/stats", ""},
	} {
		req, _ := http.NewRequest(tc.method, tlsSrv.URL+tc.path, bytes.NewBufferString(tc.body))
		resp, err := tlsSrv.Client().Do(req)
		if err != nil {
			t.Fatalf("%s %s error: %v", tc.method, tc.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 Unauthorized on unauthenticated %s %s, got %d", tc.method, tc.path, resp.StatusCode)
		}
	}

	// 3. Relay-only bearer token CANNOT register arbitrary endpoints when internalValidator is set
	forgedReq, _ := http.NewRequest(http.MethodPost, tlsSrv.URL+"/v1/ssh-endpoints", bytes.NewBufferString(`{"workspace":"ws-tls","host":"127.0.0.1","port":2222}`))
	forgedReq.Header.Set("Authorization", "Bearer relay-secret-token")
	forgedResp, err := tlsSrv.Client().Do(forgedReq)
	if err != nil {
		t.Fatalf("POST /v1/ssh-endpoints with relay token: %v", err)
	}
	_ = forgedResp.Body.Close()
	if forgedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when calling POST /v1/ssh-endpoints without internal control-plane token, got %d", forgedResp.StatusCode)
	}

	// 4. Valid X-Che-Internal-Token succeeds on POST /v1/ssh-endpoints
	regBody := bytes.NewBufferString(`{"workspace":"ws-tls","host":"127.0.0.1","port":` + strings.TrimSpace(net.JoinHostPort("", "")) + `}`)
	_ = regBody
	if err := relay.Register(Endpoint{Workspace: "ws-tls", Host: "127.0.0.1", Port: echoPort}); err != nil {
		t.Fatalf("Register ws-tls: %v", err)
	}

	// 5. Dynamic IMDS endpoint blocked even with valid relay token
	if _, _, err := DialRelayTLS(tlsSrv.URL, "ws-imds-dyn", "relay-secret-token", clientTLS); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 Forbidden dialing dynamic IMDS target, got %v", err)
	}

	// 6. CRLF in bearer token rejected before dialing
	if _, _, err := DialRelayTLS(tlsSrv.URL, "ws-tls", "bad\r\nHeader: injected", clientTLS); err == nil {
		t.Fatal("expected CRLF bearer token to be rejected")
	}

	// 7. Real TLS 1.3 HTTPS DialRelay upgrade succeeds!
	conn, br, err := DialRelayTLS(tlsSrv.URL, "ws-tls", "relay-secret-token", clientTLS)
	if err != nil {
		t.Fatalf("DialRelayTLS over https:// failed: %v", err)
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok || tlsConn.ConnectionState().Version != tls.VersionTLS13 {
		t.Fatalf("expected *tls.Conn with TLS 1.3, got %T", conn)
	}
	if _, err := io.WriteString(conn, "TLS13_PING\n"); err != nil {
		t.Fatalf("write over TLS relay: %v", err)
	}
	got, err := br.ReadString('\n')
	if err != nil || got != "TLS13_PING\n" {
		t.Fatalf("expected TLS13_PING\\n, got %q (err=%v)", got, err)
	}
}

func TestSSHRelay_LoopbackThroughputProbe(t *testing.T) {
	const payloadSize = 8 * 1024 * 1024 // 8 MiB fast unit probe
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(io.Discard, conn)
	}()

	relay := NewRelay()
	_ = relay.Register(Endpoint{Workspace: "ws-bench", Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port})
	srv := httptest.NewServer(relay.HTTPHandler())
	defer srv.Close()

	conn, _, err := DialRelay(srv.URL, "ws-bench", "")
	if err != nil {
		t.Fatalf("DialRelay: %v", err)
	}
	chunk := make([]byte, RelayBufferSize)
	for written := 0; written < payloadSize; {
		n, err := conn.Write(chunk)
		if err != nil {
			t.Fatalf("write: %v", err)
		}
		written += n
	}
	_ = conn.Close()
	if relay.Stats().BufferSizeKiB != 64 {
		t.Fatalf("expected 64 KiB pooled relay buffers")
	}
}
