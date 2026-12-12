// SPDX-License-Identifier: EPL-2.0

package copilotproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
)

func TestCopilotProxy_RuntimePolicySyncYAMLConfigAdminHandlerAndHTTPForward(t *testing.T) {
	// 1. YAML config parsing & file loading
	yamlPath := filepath.Join(t.TempDir(), "proxy.yaml")
	yamlContent := `enterpriseDomains:
  - "initial.ghe.com"
enterpriseDomainOnly: true
allowedPorts:
  - 443
`
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write proxy.yaml: %v", err)
	}
	loadedCfg, err := LoadConfigFile(yamlPath)
	if err != nil || len(loadedCfg.EnterpriseDomains) != 1 {
		t.Fatalf("LoadConfigFile: cfg=%+v err=%v", loadedCfg, err)
	}
	if _, err := LoadConfigFile(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("expected error on missing YAML file")
	}
	if _, err := ParseConfigYAML([]byte(":::bad")); err == nil {
		t.Fatal("expected error on malformed YAML")
	}
	var nilPol *Policy
	if nilPol.AllowLoopbackDial() || len(nilPol.Config().AllowedHosts) != 0 {
		t.Fatal("expected safe zero values on nil *Policy")
	}

	// 2. Runtime control-plane sync (copilot_enterprise_host, block_third_party_ai, copilot_groups)
	var mu sync.Mutex
	blockAI := false
	cpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Che-Internal-Token") != "proxy-int-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		b := blockAI
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(RuntimePolicySnapshot{
			CopilotGroups: []string{"local-copilot", "ai-engineers"},
			DeploymentSettings: &RuntimeDeploymentSettings{
				CopilotEnterpriseHost: "synced-corp.ghe.com",
				BlockThirdPartyAI:     &b,
			},
		})
	}))
	defer cpSrv.Close()

	auditLog, _ := audit.NewLogger(audit.Config{})
	defer auditLog.Close()
	podDir := NewMemoryPodDirectory()

	// Local upstream HTTP target for handleHTTPForward testing
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "X-Custom-Hop")
		w.Header().Set("X-Custom-Hop", "drop-me")
		w.Header().Set("X-Copilot-Upstream", "ok")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("COPILOT_FORWARD_OK"))
	}))
	defer upstreamSrv.Close()
	upURL, _ := url.Parse(upstreamSrv.URL)

	proxy := NewProxy(
		NewPolicy(loadedCfg),
		WithPodDirectory(podDir),
		WithAuditRecorder(auditLog),
		WithAdminToken("proxy-int-secret"),
		WithTunnelIdleTimeout(5*time.Second),
		WithDialContext(func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, upURL.Host)
		}),
	)
	proxy.SetPolicy(nil)

	if err := proxy.SyncControlPlaneOnce(context.Background(), "", "proxy-int-secret"); err != nil {
		t.Fatalf("empty URL SyncControlPlaneOnce: %v", err)
	}
	if err := proxy.SyncControlPlaneOnce(context.Background(), cpSrv.URL, "wrong"); err == nil {
		t.Fatal("expected 401 error on wrong internal token")
	}
	if err := proxy.SyncControlPlaneOnce(context.Background(), cpSrv.URL, "proxy-int-secret"); err != nil {
		t.Fatalf("SyncControlPlaneOnce: %v", err)
	}

	// Verify synced-corp.ghe.com is now allowed, and SetPolicy(reloadedYAML) preserves synced runtime policy!
	if ok, reason := proxy.currentPolicy().Evaluate("api.synced-corp.ghe.com", 443); !ok {
		t.Fatalf("expected api.synced-corp.ghe.com allowed after runtime sync: %s", reason)
	}
	proxy.SetPolicy(NewPolicy(loadedCfg))
	if ok, _ := proxy.currentPolicy().Evaluate("copilot-proxy.synced-corp.ghe.com", 443); !ok {
		t.Fatal("expected SetPolicy reload to preserve runtime-synced enterprise domain")
	}

	// Flip blockAI = true and run StartControlPlaneSync background loop
	mu.Lock()
	blockAI = true
	mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	proxy.StartControlPlaneSync(ctx, "", "proxy-int-secret", time.Second)
	proxy.StartControlPlaneSync(ctx, cpSrv.URL, "proxy-int-secret", 20*time.Millisecond)
	deadline := time.Now().Add(400 * time.Millisecond)
	for time.Now().Before(deadline) {
		if proxy.currentPolicy().Summary()["block_third_party_ai"] == true {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	if ok, _ := proxy.currentPolicy().Evaluate("api.openai.com", 443); ok {
		t.Fatal("expected api.openai.com blocked once block_third_party_ai=true")
	}

	// 3. AdminHandler() & PodDirectory full HTTP CRUD matrix
	adminH := proxy.AdminHandler()
	doAdmin := func(method, path, body, tok string) *httptest.ResponseRecorder {
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, path, bytes.NewBufferString(body))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		adminH.ServeHTTP(rec, r)
		return rec
	}

	for _, p := range []string{"/healthz", "/readyz", "/metrics"} {
		if rec := doAdmin(http.MethodGet, p, "", ""); rec.Code != http.StatusOK {
			t.Fatalf("AdminHandler GET %s expected 200, got %d", p, rec.Code)
		}
	}
	if rec := doAdmin(http.MethodGet, "/v1/policy", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /v1/policy, got %d", rec.Code)
	}
	if rec := doAdmin(http.MethodGet, "/v1/policy", "", "proxy-int-secret"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "synced-corp.ghe.com") {
		t.Fatalf("unexpected /v1/policy response: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doAdmin(http.MethodGet, "/v1/audit", "", "proxy-int-secret"); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /v1/audit, got %d", rec.Code)
	}

	// /v1/pods POST, GET, PUT (wrapper & array), DELETE, error branches
	if rec := doAdmin(http.MethodPost, "/v1/pods", `{"ip":""}`, "proxy-int-secret"); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty pod ip, got %d", rec.Code)
	}
	if rec := doAdmin(http.MethodPost, "/v1/pods", `{"ip":"10.244.0.10","workspace":"ws-1","namespace":"alice-che","actor":"alice@corp.internal","groups":["local-copilot"]}`, "proxy-int-secret"); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on POST /v1/pods, got %d", rec.Code)
	}
	if rec := doAdmin(http.MethodPut, "/v1/pods", `{bad`, "proxy-int-secret"); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad PUT /v1/pods, got %d", rec.Code)
	}
	if rec := doAdmin(http.MethodPut, "/v1/pods", `{"pods":[{"ip":"10.244.0.11","workspace":"ws-2","actor":"bob@corp.internal","groups":["g1"]},{"ip":""}]}`, "proxy-int-secret"); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on wrapped PUT /v1/pods, got %d", rec.Code)
	}
	if rec := doAdmin(http.MethodGet, "/v1/pods", "", "proxy-int-secret"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "10.244.0.11") {
		t.Fatalf("unexpected GET /v1/pods: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doAdmin(http.MethodDelete, "/v1/pods", "", "proxy-int-secret"); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on DELETE /v1/pods without ip, got %d", rec.Code)
	}
	if rec := doAdmin(http.MethodDelete, "/v1/pods?ip=10.244.0.11", "", "proxy-int-secret"); rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on DELETE /v1/pods, got %d", rec.Code)
	}
	if rec := doAdmin(http.MethodPatch, "/v1/pods", "", "proxy-int-secret"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on PATCH /v1/pods, got %d", rec.Code)
	}
	podDir.Register(PodIdentity{IP: ""})

	// Minimal proxy without podDir/audit verifies 404 disabled branches on AdminHandler & ServeHTTP
	bareProxy := NewProxy(NewPolicy(Config{AllowedPorts: []int{80, 443}}))
	for _, h := range []http.Handler{bareProxy.AdminHandler(), bareProxy} {
		r1 := httptest.NewRecorder()
		h.ServeHTTP(r1, httptest.NewRequest(http.MethodGet, "/v1/pods", nil))
		r2 := httptest.NewRecorder()
		h.ServeHTTP(r2, httptest.NewRequest(http.MethodGet, "/v1/audit", nil))
		if r1.Code != http.StatusNotFound || r2.Code != http.StatusNotFound {
			t.Fatalf("expected 404 when pods/audit disabled, got %d / %d", r1.Code, r2.Code)
		}
	}

	// 4. Plain HTTP forward-proxy (handleHTTPForward) allowed + denied + non-proxy path
	allowCfg := loadedCfg
	allowCfg.AllowedPorts = []int{80, 443}
	proxy.SetPolicy(NewPolicy(allowCfg))

	fwdAllow := httptest.NewRequest(http.MethodGet, "http://api.synced-corp.ghe.com/copilot/v1/ping", nil)
	fwdAllow.Header.Set("Connection", "X-Req-Hop")
	fwdAllow.Header.Set("X-Req-Hop", "strip-me")
	fwdRec := httptest.NewRecorder()
	proxy.ServeHTTP(fwdRec, fwdAllow)
	if fwdRec.Code != http.StatusOK || fwdRec.Body.String() != "COPILOT_FORWARD_OK" || fwdRec.Header().Get("X-Custom-Hop") != "" || fwdRec.Header().Get("X-Copilot-Upstream") != "ok" {
		t.Fatalf("unexpected handleHTTPForward response: code=%d body=%q hdr=%v", fwdRec.Code, fwdRec.Body.String(), fwdRec.Header())
	}

	fwdDeny := httptest.NewRequest(http.MethodGet, "http://api.openai.com/v1/models", nil)
	denyRec := httptest.NewRecorder()
	proxy.ServeHTTP(denyRec, fwdDeny)
	if denyRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on denied forward host, got %d", denyRec.Code)
	}

	relRec := httptest.NewRecorder()
	proxy.ServeHTTP(relRec, httptest.NewRequest(http.MethodGet, "/unknown-relative", nil))
	if relRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown relative path, got %d", relRec.Code)
	}

	// 5. IsBlockedUpstreamIP edge cases
	for _, blocked := range []netip.Addr{
		{},
		netip.MustParseAddr("169.254.169.254"),
		netip.MustParseAddr("100.64.0.1"),
		netip.MustParseAddr("10.1.2.3"),
		netip.MustParseAddr("255.255.255.255"),
		netip.MustParseAddr("224.0.0.1"),
		netip.MustParseAddr("127.0.0.1"),
	} {
		if !IsBlockedUpstreamIP(blocked, false) {
			t.Fatalf("expected %v blocked when allowLoopback=false", blocked)
		}
	}
	if IsBlockedUpstreamIP(netip.MustParseAddr("127.0.0.1"), true) {
		t.Fatal("expected 127.0.0.1 allowed when allowLoopback=true")
	}
}
