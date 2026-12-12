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
	stats := relay.Stats()
	if !stats.TCPNoDelay || stats.BufferSizeKiB != 64 || stats.TotalSessions < 1 || stats.EndpointsCount != 1 {
		t.Fatalf("unexpected relay stats: %+v", stats)
	}
}

func TestSSHRelay_LoopbackThroughputProbe(t *testing.T) {
	// Loopback throughput probe inspired by elazzi/rsTerminal's ssh_loopback_throughput_probe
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
