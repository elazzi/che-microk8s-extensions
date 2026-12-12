// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestInternalTokenTransport(t *testing.T) {
	var seenTok atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenTok.Store(r.Header.Get("X-Che-Internal-Token"))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Empty token & nil base
	trEmpty := &internalTokenTransport{}
	req1, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp1, err := trEmpty.RoundTrip(req1)
	if err != nil {
		t.Fatalf("RoundTrip empty token: %v", err)
	}
	_ = resp1.Body.Close()
	if got, _ := seenTok.Load().(string); got != "" {
		t.Fatalf("expected empty token header, got %q", got)
	}

	// Non-empty token injects header without mutating caller req
	trTok := &internalTokenTransport{token: "sec-internal-42"}
	req2, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp2, err := trTok.RoundTrip(req2)
	if err != nil {
		t.Fatalf("RoundTrip with token: %v", err)
	}
	_ = resp2.Body.Close()
	if got, _ := seenTok.Load().(string); got != "sec-internal-42" {
		t.Fatalf("expected X-Che-Internal-Token=sec-internal-42, got %q", got)
	}
	if req2.Header.Get("X-Che-Internal-Token") != "" {
		t.Fatal("original request headers must not be mutated")
	}
}

func TestLoadConfigFromEnv(t *testing.T) {
	tmpDir := t.TempDir()
	tokFile := filepath.Join(tmpDir, "internal.tok")
	_ = os.WriteFile(tokFile, []byte("  file-secret-tok \n"), 0o600)

	t.Setenv("KUBE_API_URL", "https://127.0.0.1:6443")
	t.Setenv("KUBE_BEARER_TOKEN", "k8s-tok")
	t.Setenv("SSH_PORT", "2229")
	t.Setenv("SYNC_INTERVAL", "25ms")
	t.Setenv("CHE_INTERNAL_API_TOKEN", "env-tok")
	t.Setenv("CHE_INTERNAL_API_TOKEN_FILE", tokFile)
	t.Setenv("SSH_USER", "ubuntu")
	t.Setenv("LISTEN_ADDR", "127.0.0.1:0")

	cfg := loadConfigFromEnv()
	if cfg.SSHPort != 2229 || cfg.SyncInterval != 25*time.Millisecond || cfg.InternalToken != "file-secret-tok" || cfg.SSHUser != "ubuntu" {
		t.Fatalf("unexpected loaded config: %+v", cfg)
	}

	// Fallback defaults on empty/invalid values
	t.Setenv("SSH_PORT", "invalid")
	t.Setenv("SYNC_INTERVAL", "-5s")
	t.Setenv("CHE_INTERNAL_API_TOKEN_FILE", "")
	t.Setenv("CHE_INTERNAL_API_TOKEN", "env-tok")
	t.Setenv("SSH_USER", "")
	cfg2 := loadConfigFromEnv()
	if cfg2.SSHPort != 2222 || cfg2.SyncInterval != 10*time.Second || cfg2.InternalToken != "env-tok" || cfg2.SSHUser != "dev" {
		t.Fatalf("unexpected fallback config: %+v", cfg2)
	}
}

func TestRun_EndToEndWithMockK8sAndCopilotProxy(t *testing.T) {
	var proxyAuthHeader atomic.Value
	var proxySyncCalls atomic.Int32
	mockProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyAuthHeader.Store(r.Header.Get("X-Che-Internal-Token"))
		proxySyncCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer mockProxy.Close()

	mockK8s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/v1/pods"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{
						"name":      "ws-pod-1",
						"namespace": "alice-che",
						"labels": map[string]string{
							"controller.devfile.io/devworkspace_id":   "dw-1",
							"controller.devfile.io/devworkspace_name": "ws-demo",
						},
						"annotations": map[string]string{
							"rbac.che.eclipse.org/owner-upn": "alice@corp.internal",
						},
					},
					"status": map[string]any{
						"phase": "Running",
						"podIP": "10.244.1.15",
					},
				}},
			})
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer mockK8s.Close()

	logger := log.New(io.Discard, "", 0)

	// Error path: missing in-cluster K8s env when KubeAPIURL == ""
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	if err := run(context.Background(), podSyncConfig{ListenAddr: "127.0.0.1:0"}, nil, nil, nil); err == nil {
		t.Fatal("expected in-cluster K8s init error outside cluster")
	}

	// Error path: invalid listen address
	if err := run(context.Background(), podSyncConfig{
		KubeAPIURL:   mockK8s.URL,
		SyncInterval: time.Second,
		ListenAddr:   "127.0.0.1:99999",
	}, nil, logger, nil); err == nil {
		t.Fatal("expected invalid listen address error")
	}

	// Live run
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, podSyncConfig{
			KubeAPIURL:      mockK8s.URL,
			KubeBearerToken: "k8s-bearer",
			CopilotProxyURL: mockProxy.URL,
			SSHDomain:       "ws.che.corp",
			SSHPort:         2222,
			SSHUser:         "dev",
			DNSNamespace:    "che-extensions",
			DNSConfigMap:    "che-ws-dns-hosts",
			SyncInterval:    30 * time.Millisecond,
			InternalToken:   "tok-sync-99",
			ListenAddr:      "127.0.0.1:0",
		}, nil, logger, ready)
	}()

	addr := <-ready

	// Wait briefly for initial sync loop tick
	for i := 0; i < 40 && proxySyncCalls.Load() == 0; i++ {
		time.Sleep(15 * time.Millisecond)
	}
	if proxySyncCalls.Load() == 0 {
		t.Fatal("expected pod syncer to push directory update to Copilot proxy")
	}
	if got, _ := proxyAuthHeader.Load().(string); got != "tok-sync-99" {
		t.Fatalf("expected Copilot proxy X-Che-Internal-Token=tok-sync-99, got %q", got)
	}

	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz status = %d", resp.StatusCode)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("run returned error: %v", err)
	}
}
