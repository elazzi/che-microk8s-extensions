// SPDX-License-Identifier: EPL-2.0

// Package netguard provides DNS-rebinding-safe outbound HTTP transports and dialers
// blocking Server-Side Request Forgery (SSRF) against Cloud Instance Metadata Services
// (169.254.0.0/16, fe80::/10, fd00:ec2::254, 100.100.100.200), unspecified (0.0.0.0/8, ::),
// multicast, RFC1918/CGNAT/ULA private networks, and control-plane loopback ports.
package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// ErrBlockedAddress is returned when an outbound connection targets a forbidden IP or port.
var ErrBlockedAddress = errors.New("netguard: outbound address blocked by SSRF policy")

var (
	// Unconditionally blocked prefixes regardless of allowLoopback.
	alwaysBlockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),          // RFC 1122 "this host on this network"
		netip.MustParsePrefix("169.254.0.0/16"),     // IPv4 link-local & AWS/GCP/Azure/DO IMDS
		netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud IMDS
		netip.MustParsePrefix("224.0.0.0/4"),        // IPv4 multicast
		netip.MustParsePrefix("240.0.0.0/4"),        // IPv4 reserved / broadcast
		netip.MustParsePrefix("::/128"),             // IPv6 unspecified
		netip.MustParsePrefix("fe80::/10"),          // IPv6 link-local
		netip.MustParsePrefix("fd00:ec2::/32"),      // AWS EC2 IPv6 IMDS (fd00:ec2::254)
		netip.MustParsePrefix("ff00::/8"),           // IPv6 multicast
	}

	// Private / internal prefixes blocked when allowLoopback is false.
	privateBlockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),      // RFC 1918
		netip.MustParsePrefix("172.16.0.0/12"),   // RFC 1918
		netip.MustParsePrefix("192.168.0.0/16"),  // RFC 1918
		netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT / Pod CIDR
		netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
		netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
		netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
		netip.MustParsePrefix("fc00::/7"),        // IPv6 Unique Local (ULA)
	}

	// Loopback prefixes blocked unless allowLoopback is true.
	loopbackPrefixes = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
	}

	// ControlPlaneLoopbackPorts lists internal control-plane & Kubernetes API ports that
	// user-supplied port-shares must never target on loopback even in single-node mode.
	// Note: workspace IDE port 13100 is intentionally left open for local-process port shares.
	ControlPlaneLoopbackPorts = []int{
		8090, 18090, 28091, 28092, 28093, // che-lifecycle-controller (LB & HA replicas)
		18088, 8088, 28081, 28082, // che-console (LB & HA replicas)
		18092, 28191, 28192, // che-ssh-relay (LB & HA replicas)
		13333,       // che-agent host telemetry API
		15432,       // PostgreSQL HA datastore
		16443, 6443, // MicroK8s / Kubernetes apiserver
		18443, 8443, // che-policy-webhook
		13128, 3128, // che-copilot-egress-proxy
		18080,       // che-ssh-ca / che-local-oidc
		10250, 2379, // kubelet / etcd
	}
)

// ValidateAddr checks whether dialing addr:port is permitted under the SSRF policy.
func ValidateAddr(addr netip.Addr, port int, allowLoopback bool, blockedLoopbackPorts ...int) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid IP address", ErrBlockedAddress)
	}
	// Unmap IPv4-mapped IPv6 addresses (e.g. ::ffff:169.254.169.254 -> 169.254.169.254).
	addr = addr.Unmap()

	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return fmt.Errorf("%w: %s is link-local, unspecified, or multicast", ErrBlockedAddress, addr)
	}
	for _, p := range alwaysBlockedPrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("%w: %s is in forbidden range %s", ErrBlockedAddress, addr, p)
		}
	}

	isLoop := addr.IsLoopback()
	if !isLoop {
		for _, p := range loopbackPrefixes {
			if p.Contains(addr) {
				isLoop = true
				break
			}
		}
	}
	if isLoop {
		if !allowLoopback {
			return fmt.Errorf("%w: loopback address %s is not permitted", ErrBlockedAddress, addr)
		}
		for _, bp := range blockedLoopbackPorts {
			if bp > 0 && port == bp {
				return fmt.Errorf("%w: loopback control-plane port %d is blocked", ErrBlockedAddress, port)
			}
		}
		return nil
	}

	if !allowLoopback {
		if addr.IsPrivate() {
			return fmt.Errorf("%w: private address %s is not permitted", ErrBlockedAddress, addr)
		}
		for _, p := range privateBlockedPrefixes {
			if p.Contains(addr) {
				return fmt.Errorf("%w: address %s is in blocked internal range %s", ErrBlockedAddress, addr, p)
			}
		}
	}
	return nil
}

// ValidateIP checks a standard library net.IP against the SSRF policy.
func ValidateIP(ip net.IP, port int, allowLoopback bool, blockedLoopbackPorts ...int) error {
	if len(ip) == 0 {
		return fmt.Errorf("%w: empty IP", ErrBlockedAddress)
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return fmt.Errorf("%w: malformed IP %v", ErrBlockedAddress, ip)
	}
	return ValidateAddr(addr, port, allowLoopback, blockedLoopbackPorts...)
}

// ValidateHostPort synchronously validates a literal IP or resolves and validates a hostname + port.
func ValidateHostPort(ctx context.Context, host string, port int, allowLoopback bool, blockedLoopbackPorts ...int) error {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if h == "" {
		return fmt.Errorf("%w: empty target host", ErrBlockedAddress)
	}
	if port <= 0 || port > 65535 {
		return fmt.Errorf("%w: invalid port %d", ErrBlockedAddress, port)
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return ValidateAddr(addr, port, allowLoopback, blockedLoopbackPorts...)
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, h)
	if err != nil {
		return fmt.Errorf("resolve %q: %w", h, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("%w: %q resolved to zero addresses", ErrBlockedAddress, h)
	}
	for _, ipAddr := range ips {
		if err := ValidateIP(ipAddr.IP, port, allowLoopback, blockedLoopbackPorts...); err != nil {
			return err
		}
	}
	return nil
}

// NewSafeDialContext returns a DialContext function that resolves DNS once, validates
// every returned IP against the SSRF policy, and dials the validated IP literal directly
// so DNS-rebinding TOCTOU attacks cannot redirect the TCP socket to IMDS or loopback.
func NewSafeDialContext(dialTimeout time.Duration, allowLoopback bool, blockedLoopbackPorts ...int) func(ctx context.Context, network, address string) (net.Conn, error) {
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	baseDialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
	}
	blockedCopy := append([]int(nil), blockedLoopbackPorts...)

	return func(ctx context.Context, network, address string) (net.Conn, error) {
		switch network {
		case "tcp", "tcp4", "tcp6":
		default:
			return nil, fmt.Errorf("%w: unsupported network %q", ErrBlockedAddress, network)
		}
		host, portStr, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("invalid address %q: %w", address, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("%w: invalid port %q", ErrBlockedAddress, portStr)
		}
		cleanHost := strings.TrimSpace(host)
		if idx := strings.IndexByte(cleanHost, '%'); idx >= 0 {
			// Strip IPv6 zone identifier before parsing; fe80::%eth0 is link-local and blocked anyway.
			cleanHost = cleanHost[:idx]
		}
		if literal, parseErr := netip.ParseAddr(cleanHost); parseErr == nil {
			unmapped := literal.Unmap()
			if err := ValidateAddr(unmapped, port, allowLoopback, blockedCopy...); err != nil {
				return nil, err
			}
			return baseDialer.DialContext(ctx, network, net.JoinHostPort(unmapped.String(), strconv.Itoa(port)))
		}

		ipAddrs, err := net.DefaultResolver.LookupIPAddr(ctx, cleanHost)
		if err != nil {
			return nil, err
		}
		if len(ipAddrs) == 0 {
			return nil, fmt.Errorf("%w: host %q resolved to no addresses", ErrBlockedAddress, cleanHost)
		}
		// Reject if ANY resolved record points to a forbidden address (prevents dual-A-record rebinding).
		validated := make([]netip.Addr, 0, len(ipAddrs))
		for _, rec := range ipAddrs {
			addr, ok := netip.AddrFromSlice(rec.IP)
			if !ok {
				return nil, fmt.Errorf("%w: invalid resolved IP for %q", ErrBlockedAddress, cleanHost)
			}
			unmapped := addr.Unmap()
			if err := ValidateAddr(unmapped, port, allowLoopback, blockedCopy...); err != nil {
				return nil, err
			}
			validated = append(validated, unmapped)
		}

		var lastErr error
		for _, targetIP := range validated {
			conn, dialErr := baseDialer.DialContext(ctx, network, net.JoinHostPort(targetIP.String(), strconv.Itoa(port)))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

// NewSafeTransport constructs an *http.Transport equipped with NewSafeDialContext and TLS >= 1.2.
func NewSafeTransport(allowLoopback bool, blockedLoopbackPorts ...int) *http.Transport {
	return &http.Transport{
		Proxy:                 nil, // Never allow environment HTTP_PROXY to bypass SSRF dialer
		DialContext:           NewSafeDialContext(10*time.Second, allowLoopback, blockedLoopbackPorts...),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
}

// NewSafeHTTPClient constructs an *http.Client blocking Cloud IMDS, link-local, unspecified,
// multicast, RFC1918/CGNAT (when !allowLoopback), and loopback (unless allowLoopback is true),
// enforcing safe redirect hops (max 5 redirects, no HTTPS->HTTP downgrade).
func NewSafeHTTPClient(timeout time.Duration, allowLoopback bool, blockedLoopbackPorts ...int) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: NewSafeTransport(allowLoopback, blockedLoopbackPorts...),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("netguard: stopped after 5 redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("%w: unsupported redirect scheme %q", ErrBlockedAddress, req.URL.Scheme)
			}
			if len(via) > 0 && via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return fmt.Errorf("%w: redirect from https to http blocked", ErrBlockedAddress)
			}
			return nil
		},
	}
}
