// SPDX-License-Identifier: EPL-2.0

package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"testing"
	"time"
)

func TestNetGuard_BlocksIMDSLinkLocalPrivateAndLoopback(t *testing.T) {
	mustBlocked := []string{
		"169.254.169.254",          // AWS/GCP/Azure IMDS
		"169.254.170.2",            // AWS ECS task metadata
		"::ffff:169.254.169.254",   // IPv4-mapped IPv6 IMDS bypass attempt
		"fe80::1",                  // IPv6 link-local
		"fd00:ec2::254",            // AWS IPv6 IMDS
		"100.100.100.200",          // Alibaba IMDS
		"0.0.0.0",                  // Unspecified IPv4
		"0.1.2.3",                  // 0.0.0.0/8 block
		"::",                       // Unspecified IPv6
		"224.0.0.1",                // IPv4 multicast
		"ff02::1",                  // IPv6 multicast
		"255.255.255.255",          // Broadcast
	}
	for _, raw := range mustBlocked {
		addr := netip.MustParseAddr(raw)
		if err := ValidateAddr(addr, 80, false); !errors.Is(err, ErrBlockedAddress) {
			t.Fatalf("expected %s blocked when allowLoopback=false, got %v", raw, err)
		}
		if err := ValidateAddr(addr, 80, true); !errors.Is(err, ErrBlockedAddress) {
			t.Fatalf("expected %s ALWAYS blocked even when allowLoopback=true, got %v", raw, err)
		}
	}

	privateAndLoopback := []string{
		"127.0.0.1",
		"127.0.0.53",
		"::ffff:127.0.0.1",
		"::1",
		"10.50.10.104",
		"172.16.5.4",
		"192.168.1.1",
		"100.64.0.1",
		"fd12:3456:789a::1",
	}
	for _, raw := range privateAndLoopback {
		addr := netip.MustParseAddr(raw)
		if err := ValidateAddr(addr, 443, false); !errors.Is(err, ErrBlockedAddress) {
			t.Fatalf("expected internal/loopback %s blocked when allowLoopback=false, got %v", raw, err)
		}
	}

	// Public IPs must be permitted.
	for _, pub := range []string{"20.190.159.0", "8.8.8.8", "2606:4700:4700::1111"} {
		addr := netip.MustParseAddr(pub)
		if err := ValidateAddr(addr, 443, false); err != nil {
			t.Fatalf("expected public IP %s allowed, got %v", pub, err)
		}
	}

	// Loopback control-plane ports must be blocked even when allowLoopback=true!
	loop := netip.MustParseAddr("127.0.0.1")
	for _, cpPort := range []int{8090, 18090, 18088, 16443} {
		if err := ValidateAddr(loop, cpPort, true, ControlPlaneLoopbackPorts...); !errors.Is(err, ErrBlockedAddress) {
			t.Fatalf("expected 127.0.0.1:%d blocked by ControlPlaneLoopbackPorts, got %v", cpPort, err)
		}
	}
}

func TestNewSafeHTTPClient_BlocksLoopbackAndRedirectSSRF(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect-imds" {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/iam/security-credentials/", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("OK"))
	}))
	defer srv.Close()

	// 1. Strict production client (allowLoopback=false) blocks httptest loopback server.
	strictClient := NewSafeHTTPClient(2*time.Second, false)
	if resp, err := strictClient.Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Fatal("expected strict client (allowLoopback=false) to block 127.0.0.1")
	}

	// 2. Test-enabled loopback client reaches srv.URL on ephemeral port...
	loopClient := NewSafeHTTPClient(2*time.Second, true, ControlPlaneLoopbackPorts...)
	resp, err := loopClient.Get(srv.URL)
	if err != nil {
		t.Fatalf("expected allowLoopback=true client to reach ephemeral httptest server: %v", err)
	}
	resp.Body.Close()

	// ...but STILL blocks redirects to 169.254.169.254 Cloud IMDS!
	if imdsResp, err := loopClient.Get(srv.URL + "/redirect-imds"); err == nil {
		imdsResp.Body.Close()
		t.Fatal("expected redirect to 169.254.169.254 IMDS to be blocked")
	}

	// ...and STILL blocks dialing srv's port if that port is listed as a control-plane port!
	u, _ := url.Parse(srv.URL)
	p, _ := strconv.Atoi(u.Port())
	cpBlockedClient := NewSafeHTTPClient(2*time.Second, true, p)
	if cpResp, err := cpBlockedClient.Get(srv.URL); err == nil {
		cpResp.Body.Close()
		t.Fatalf("expected 127.0.0.1:%d blocked when port is in blockedLoopbackPorts", p)
	}
}

func TestNetGuard_ExpandedLoopbackPortsValidateHostPortDialerAndRedirects(t *testing.T) {
	// 1. Verify all HA control-plane & datastore loopback ports are blocked while OpenVSCode :13100 remains open!
	blockedPorts := []int{
		8090, 18090, 28091, 28092, 28093,
		8088, 18088, 28081, 28082,
		18092, 28191, 28192,
		13333, 15432, 18080, 16443, 6443, 18443, 8443, 13128, 3128, 10250, 2379,
	}
	for _, loopStr := range []string{"127.0.0.1", "::1"} {
		addr := netip.MustParseAddr(loopStr)
		for _, p := range blockedPorts {
			if err := ValidateAddr(addr, p, true, ControlPlaneLoopbackPorts...); !errors.Is(err, ErrBlockedAddress) {
				t.Fatalf("expected %s:%d blocked by ControlPlaneLoopbackPorts, got %v", loopStr, p, err)
			}
		}
		// Workspace OpenVSCode port 13100 MUST remain allowed when allowLoopback=true!
		if err := ValidateAddr(addr, 13100, true, ControlPlaneLoopbackPorts...); err != nil {
			t.Fatalf("expected %s:13100 open for local-process OpenVSCode port shares, got %v", loopStr, err)
		}
	}

	// 2. ValidateAddr invalid addr, ValidateIP, and ValidateHostPort branches
	if err := ValidateAddr(netip.Addr{}, 80, true); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected invalid netip.Addr blocked, got %v", err)
	}
	if err := ValidateIP(nil, 80, true); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected nil net.IP blocked, got %v", err)
	}
	if err := ValidateIP(net.IP{1, 2, 3, 4, 5}, 80, true); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected malformed 5-byte net.IP blocked, got %v", err)
	}
	if err := ValidateIP(net.ParseIP("127.0.0.1"), 13100, true, ControlPlaneLoopbackPorts...); err != nil {
		t.Fatalf("ValidateIP 127.0.0.1:13100 failed: %v", err)
	}

	ctx := context.Background()
	if err := ValidateHostPort(ctx, "   ", 8080, true); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected empty host blocked, got %v", err)
	}
	if err := ValidateHostPort(ctx, "127.0.0.1", 0, true); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected port 0 blocked, got %v", err)
	}
	if err := ValidateHostPort(ctx, "[::1]", 13100, true, ControlPlaneLoopbackPorts...); err != nil {
		t.Fatalf("expected [::1]:13100 allowed, got %v", err)
	}
	if err := ValidateHostPort(ctx, "localhost", 13100, true, ControlPlaneLoopbackPorts...); err != nil {
		t.Fatalf("expected localhost:13100 allowed when allowLoopback=true, got %v", err)
	}
	if err := ValidateHostPort(ctx, "localhost", 13100, false); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected localhost blocked when allowLoopback=false, got %v", err)
	}
	if err := ValidateHostPort(ctx, "nonexistent.domain.invalid.", 443, false); err == nil {
		t.Fatal("expected DNS resolution failure on .invalid domain")
	}

	// 3. NewSafeDialContext edge cases (default timeout, udp rejected, bad host:port, IPv6 zone, hostname dial)
	dialFn := NewSafeDialContext(0, true, ControlPlaneLoopbackPorts...)
	if _, err := dialFn(ctx, "udp", "127.0.0.1:13100"); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected udp blocked, got %v", err)
	}
	if _, err := dialFn(ctx, "tcp", "missing-port"); err == nil {
		t.Fatal("expected split host port error")
	}
	if _, err := dialFn(ctx, "tcp", "127.0.0.1:99999"); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected out-of-range port blocked, got %v", err)
	}
	if _, err := dialFn(ctx, "tcp", "[fe80::1%lo]:80"); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected IPv6 link-local with zone blocked, got %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/ftp":
			http.Redirect(w, r, "ftp://example.com/file", http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	conn, err := dialFn(ctx, "tcp", "localhost:"+u.Port())
	if err != nil {
		t.Fatalf("expected hostname dial to localhost:%s to succeed: %v", u.Port(), err)
	}
	_ = conn.Close()

	// 4. NewSafeHTTPClient default timeout + redirect guards (>5 hops, non-http scheme, https->http downgrade)
	client := NewSafeHTTPClient(0, true)
	if resp, err := client.Get(srv.URL + "/loop"); err == nil {
		resp.Body.Close()
		t.Fatal("expected redirect loop stopped after 5 hops")
	}
	if resp, err := client.Get(srv.URL + "/ftp"); err == nil {
		resp.Body.Close()
		t.Fatal("expected non-http redirect scheme blocked")
	}

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/downgraded", http.StatusFound)
	}))
	defer tlsSrv.Close()
	safeTLSClient := NewSafeHTTPClient(2*time.Second, true)
	safeTLSClient.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
	if resp, err := safeTLSClient.Get(tlsSrv.URL); err == nil {
		resp.Body.Close()
		t.Fatal("expected https -> http downgrade redirect blocked")
	}
}
