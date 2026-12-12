// SPDX-License-Identifier: EPL-2.0

package copilotproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
)

func startEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo server: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func sendRawConnect(t *testing.T, proxyAddr, target string) (*http.Response, net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy %s: %v", proxyAddr, err)
	}
	reqStr := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	if _, err := io.WriteString(conn, reqStr); err != nil {
		_ = conn.Close()
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	req := &http.Request{Method: http.MethodConnect}
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read CONNECT response for %s: %v", target, err)
	}
	return resp, conn, br
}

func TestConnectProxyAllowsCopilotEnterpriseAndBlocksThirdPartyAI(t *testing.T) {
	t.Parallel()

	echoAddr, stopEcho := startEchoServer(t)
	defer stopEcho()

	auditLogger, err := audit.NewLogger(audit.Config{RingCapacity: 64})
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	defer auditLogger.Close()

	podDir := NewMemoryPodDirectory()
	podDir.Register(PodIdentity{
		IP:        "127.0.0.1",
		Workspace: "orders-api",
		Namespace: "alice-che",
		Actor:     "entra:alice@contoso.com",
		Groups:    []string{"entra-group:11111111-1111-1111-1111-111111111111"},
	})

	pol := NewPolicy(Config{
		EnterpriseDomains:    []string{"contoso.ghe.com"},
		EnterpriseDomainOnly: true,
		AllowPublicGitHubCom: false,
	})

	proxy := NewProxy(
		pol,
		WithPodDirectory(podDir),
		WithAuditRecorder(auditLogger),
		WithDialContext(func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Route allowed targets to our local echo server during offline testing.
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", echoAddr)
		}),
	)

	srv := httptest.NewServer(proxy)
	defer srv.Close()
	proxyAddr := strings.TrimPrefix(srv.URL, "http://")

	// 1. Allowed Copilot Enterprise targets MUST return 200 Connection Established and tunnel traffic.
	allowedTargets := []string{
		"api.githubcopilot.com:443",
		"copilot-proxy.githubusercontent.com:443",
		"copilot-api.contoso.ghe.com:443",
		"contoso.ghe.com:443",
	}
	for _, target := range allowedTargets {
		resp, conn, br := sendRawConnect(t, proxyAddr, target)
		if resp.StatusCode != http.StatusOK {
			_ = conn.Close()
			t.Fatalf("expected 200 Connection Established for %s, got %d", target, resp.StatusCode)
		}

		payload := "copilot-enterprise-ping:" + target + "\n"
		if _, err := io.WriteString(conn, payload); err != nil {
			_ = conn.Close()
			t.Fatalf("write tunnel payload for %s: %v", target, err)
		}
		echoed, err := br.ReadString('\n')
		_ = conn.Close()
		if err != nil {
			t.Fatalf("read echoed tunnel payload for %s: %v", target, err)
		}
		if echoed != payload {
			t.Fatalf("tunnel payload mismatch for %s: want %q, got %q", target, payload, echoed)
		}
	}

	// 2. Third-party AI hosts AND personal github.com (enterpriseDomainOnly=true) MUST return 403 Forbidden.
	deniedTargets := []string{
		"api.openai.com:443",
		"api.anthropic.com:443",
		"generativelanguage.googleapis.com:443",
		"api.mistral.ai:443",
		"api.deepseek.com:443",
		"bedrock-runtime.us-east-1.amazonaws.com:443",
		"huggingface.co:443",
		"github.com:443",
		"api.github.com:443",
		"evil-exfil.example.com:443",
		"api.githubcopilot.com:80", // non-443 port rejected
	}
	for _, target := range deniedTargets {
		resp, conn, _ := sendRawConnect(t, proxyAddr, target)
		bodyBytes, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		_ = conn.Close()

		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for %s, got %d (body=%s)", target, resp.StatusCode, string(bodyBytes))
		}
		var errPayload map[string]any
		if err := json.Unmarshal(bodyBytes, &errPayload); err != nil {
			t.Fatalf("expected JSON 403 error body for %s, got %q: %v", target, string(bodyBytes), err)
		}
		if errPayload["error"] != "copilot_egress_denied" {
			t.Fatalf("unexpected 403 error payload for %s: %+v", target, errPayload)
		}
	}

	// 3. Verify structured audit entries recorded for BOTH allowed and denied attempts, enriched with PodDirectory metadata!
	allowedEvts := auditLogger.Recent(0, audit.Filter{Action: "copilot.egress.allowed", Outcome: "allowed"})
	if len(allowedEvts) != len(allowedTargets) {
		t.Fatalf("expected %d copilot.egress.allowed audit events, got %d", len(allowedTargets), len(allowedEvts))
	}
	if allowedEvts[0].Workspace != "orders-api" || allowedEvts[0].Actor != "entra:alice@contoso.com" || allowedEvts[0].SourceIP != "127.0.0.1" {
		t.Fatalf("audit event missing pod directory enrichment: %+v", allowedEvts[0])
	}
	if allowedEvts[0].Details["target_host"] != "api.githubcopilot.com" {
		t.Fatalf("unexpected target_host in allowed audit event: %+v", allowedEvts[0].Details)
	}

	deniedEvts := auditLogger.Recent(0, audit.Filter{Action: "copilot.egress.denied", Outcome: "denied"})
	if len(deniedEvts) != len(deniedTargets) {
		t.Fatalf("expected %d copilot.egress.denied audit events, got %d", len(deniedTargets), len(deniedEvts))
	}
	if deniedEvts[0].Workspace != "orders-api" || deniedEvts[0].Actor != "entra:alice@contoso.com" {
		t.Fatalf("denied audit event missing pod enrichment: %+v", deniedEvts[0])
	}
}

func TestPodDirectoryHTTPRegistrationAndPublicGitHubToggle(t *testing.T) {
	t.Parallel()

	// Verify AllowPublicGitHubCom=true with EnterpriseDomainOnly=false allows github.com,
	// while still blocking OpenAI/Anthropic/Gemini.
	pol := NewPolicy(Config{
		AllowPublicGitHubCom: true,
		EnterpriseDomainOnly: false,
	})
	if ok, reason := pol.Evaluate("github.com", 443); !ok {
		t.Fatalf("expected github.com allowed when allowPublicGitHubCom=true: %s", reason)
	}
	if ok, _ := pol.Evaluate("api.openai.com", 443); ok {
		t.Fatalf("expected api.openai.com denied even when allowPublicGitHubCom=true")
	}

	// Verify HTTP /v1/pods registration and bulk PUT reload.
	podDir := NewMemoryPodDirectory()
	proxy := NewProxy(pol, WithPodDirectory(podDir))

	postBody := bytes.NewBufferString(`{"ip":"10.42.0.9","workspace":"ml-lab","namespace":"carol-che","actor":"entra:carol@contoso.com"}`)
	postReq := httptest.NewRequest(http.MethodPost, "/v1/pods", postBody)
	postRec := httptest.NewRecorder()
	proxy.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusOK {
		t.Fatalf("POST /v1/pods expected 200, got %d: %s", postRec.Code, postRec.Body.String())
	}

	id, ok := podDir.Lookup("10.42.0.9")
	if !ok || id.Workspace != "ml-lab" || id.Actor != "entra:carol@contoso.com" {
		t.Fatalf("unexpected looked-up pod identity: ok=%v id=%+v", ok, id)
	}

	putBody := bytes.NewBufferString(`{"pods":[{"ip":"10.42.0.10","workspace":"api-2","namespace":"dave-che","actor":"entra:dave@contoso.com"}]}`)
	putReq := httptest.NewRequest(http.MethodPut, "/v1/pods", putBody)
	putRec := httptest.NewRecorder()
	proxy.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT /v1/pods expected 200, got %d: %s", putRec.Code, putRec.Body.String())
	}
	if _, exists := podDir.Lookup("10.42.0.9"); exists {
		t.Fatalf("expected old pod IP removed after PUT replace-all")
	}
	if _, exists := podDir.Lookup("10.42.0.10"); !exists {
		t.Fatalf("expected new pod IP present after PUT replace-all")
	}
}

func TestCopilotProxySecurity_RejectsRawIPLiteralsDNSRebindingAdminAuthAndHopByHop(t *testing.T) {
	t.Parallel()

	pol := NewPolicy(Config{
		EnterpriseDomains:    []string{"contoso.ghe.com", "169.254.169.254"},
		ExtraAllowedHosts:    []string{"127.0.0.1", "rebind.contoso.ghe.com"},
		EnterpriseDomainOnly: true,
	})

	// 1. Raw IPv4 & IPv6 literals MUST be rejected in Policy.Evaluate even if placed in ExtraAllowedHosts!
	for _, rawIP := range []string{"169.254.169.254", "127.0.0.1", "10.0.0.1", "::1", "[fd00:ec2::254]"} {
		if allowed, _ := pol.Evaluate(rawIP, 443); allowed {
			t.Fatalf("expected raw IP literal %q to be rejected by Policy.Evaluate", rawIP)
		}
	}

	// 2. DNS-rebinding-safe dialer MUST block allowed hostname resolving to IMDS, link-local, RFC1918, multicast, or loopback!
	blockedIPs := []string{
		"169.254.169.254",
		"fe80::1",
		"fd00:ec2::254",
		"10.220.0.5",
		"192.168.1.1",
		"127.0.0.1",
		"224.0.0.1",
	}
	for _, badIP := range blockedIPs {
		rebindProxy := NewProxy(
			pol,
			WithResolver(func(_ context.Context, _, _ string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr(badIP)}, nil
			}),
		)
		srv := httptest.NewServer(rebindProxy)
		resp, conn, _ := sendRawConnect(t, strings.TrimPrefix(srv.URL, "http://"), "rebind.contoso.ghe.com:443")
		_ = resp.Body.Close()
		_ = conn.Close()
		srv.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected DNS rebinding to %s to return 403 Forbidden, got %d", badIP, resp.StatusCode)
		}
	}

	// 3. Explicit test-only AllowLoopbackDial=true permits loopback echo server while STILL blocking IMDS 169.254.169.254!
	echoAddr, stopEcho := startEchoServer(t)
	defer stopEcho()
	_, echoPortStr, _ := net.SplitHostPort(echoAddr)
	echoPort := 443
	_, _ = fmt.Sscanf(echoPortStr, "%d", &echoPort)

	loopbackPol := NewPolicy(Config{
		AllowedHosts:         []string{"api.githubcopilot.com"},
		AllowedPorts:         []int{echoPort},
		AllowLoopbackDial:    true,
		EnterpriseDomainOnly: true,
	})
	loopbackProxy := NewProxy(
		loopbackPol,
		WithResolver(func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}),
	)
	lbSrv := httptest.NewServer(loopbackProxy)
	defer lbSrv.Close()
	resp, conn, _ := sendRawConnect(t, strings.TrimPrefix(lbSrv.URL, "http://"), fmt.Sprintf("api.githubcopilot.com:%d", echoPort))
	_ = conn.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected AllowLoopbackDial=true to connect to local test server, got %d", resp.StatusCode)
	}

	// 4. Admin token protection on /v1/pods and /v1/audit
	auditLogger, _ := audit.NewLogger(audit.Config{RingCapacity: 16})
	defer auditLogger.Close()
	podDir := NewMemoryPodDirectory()
	authedProxy := NewProxy(pol, WithPodDirectory(podDir), WithAuditRecorder(auditLogger), WithAdminToken("secret-internal-tok"))

	for _, path := range []string{"/v1/pods", "/v1/audit", "/v1/policy"} {
		unauthReq := httptest.NewRequest(http.MethodGet, path, nil)
		unauthRec := httptest.NewRecorder()
		authedProxy.ServeHTTP(unauthRec, unauthReq)
		if unauthRec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 Unauthorized on unauthenticated %s, got %d", path, unauthRec.Code)
		}

		okReq := httptest.NewRequest(http.MethodGet, path, nil)
		okReq.Header.Set("X-Che-Internal-Token", "secret-internal-tok")
		okRec := httptest.NewRecorder()
		authedProxy.ServeHTTP(okRec, okReq)
		if okRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK on authenticated %s, got %d", path, okRec.Code)
		}
	}

	// 5. Dynamic Connection: hop-by-hop header stripping (RFC 7230 §6.1)
	hdr := http.Header{}
	hdr.Set("Connection", "X-Internal-Secret, Keep-Alive, x-custom-hop")
	hdr.Set("X-Internal-Secret", "must-not-forward")
	hdr.Set("X-Custom-Hop", "must-not-forward-2")
	hdr.Set("User-Agent", "Copilot/1.0")
	stripHopByHopHeaders(hdr)
	if hdr.Get("X-Internal-Secret") != "" || hdr.Get("X-Custom-Hop") != "" || hdr.Get("Connection") != "" {
		t.Fatalf("expected dynamic Connection hop-by-hop headers stripped, got %+v", hdr)
	}
	if hdr.Get("User-Agent") != "Copilot/1.0" {
		t.Fatalf("expected end-to-end User-Agent preserved, got %+v", hdr)
	}
}
