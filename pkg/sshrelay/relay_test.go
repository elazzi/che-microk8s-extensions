// SPDX-License-Identifier: EPL-2.0

package sshrelay

import (
	"io"
	"net"
	"net/http/httptest"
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
}
