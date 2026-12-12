// SPDX-License-Identifier: EPL-2.0

package netguard

import (
	"errors"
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
