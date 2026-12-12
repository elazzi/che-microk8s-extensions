// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHelpersAndLoadInitialConfig(t *testing.T) {
	t.Setenv("TEST_CP_STR", "custom")
	if got := envOrDefault("TEST_CP_STR", "fb"); got != "custom" {
		t.Fatalf("envOrDefault = %q", got)
	}
	t.Setenv("TEST_CP_STR", "")
	if got := envOrDefault("TEST_CP_STR", "fb"); got != "fb" {
		t.Fatalf("envOrDefault fallback = %q", got)
	}

	for _, truthy := range []string{"true", "1", "yes", "TRUE"} {
		t.Setenv("TEST_CP_BOOL", truthy)
		if !envBool("TEST_CP_BOOL", false) {
			t.Fatalf("expected true for %q", truthy)
		}
	}
	for _, falsy := range []string{"false", "0", "no", "NO"} {
		t.Setenv("TEST_CP_BOOL", falsy)
		if envBool("TEST_CP_BOOL", true) {
			t.Fatalf("expected false for %q", falsy)
		}
	}
	t.Setenv("TEST_CP_BOOL", "maybe")
	if !envBool("TEST_CP_BOOL", true) {
		t.Fatal("expected fallback true")
	}

	cfg, err := loadInitialConfig("", " contoso.ghe.com , acme.ghe.com ", true, false)
	if err != nil || len(cfg.EnterpriseDomains) != 2 || !cfg.EnterpriseDomainOnly {
		t.Fatalf("loadInitialConfig CSV: %v %+v", err, cfg)
	}

	tmpDir := t.TempDir()
	yamlPath := filepath.Join(tmpDir, "proxy.yaml")
	_ = os.WriteFile(yamlPath, []byte("enterpriseDomainOnly: true\nenterpriseDomains:\n  - corp.ghe.com\n"), 0o600)
	cfg2, err := loadInitialConfig(yamlPath, "", false, false)
	if err != nil || len(cfg2.EnterpriseDomains) != 1 || cfg2.EnterpriseDomains[0] != "corp.ghe.com" {
		t.Fatalf("loadInitialConfig YAML: %v %+v", err, cfg2)
	}

	tokFile := filepath.Join(tmpDir, "admin.tok")
	_ = os.WriteFile(tokFile, []byte("file-admin-tok\n"), 0o600)
	t.Setenv("CHE_INTERNAL_API_TOKEN", "")
	t.Setenv("COPILOT_PROXY_ADMIN_TOKEN", "legacy-env-tok")
	if got := resolveAdminToken("", ""); got != "legacy-env-tok" {
		t.Fatalf("resolveAdminToken env fallback = %q", got)
	}
	if got := resolveAdminToken("flag-tok", tokFile); got != "file-admin-tok" {
		t.Fatalf("resolveAdminToken file override = %q", got)
	}

	if _, err := parseConfig([]string{"--unknown-flag"}); err == nil {
		t.Fatal("expected unknown flag error")
	}
}

func TestRun_ControlPlaneHotSyncAdminAPIFileReloadAndShutdown(t *testing.T) {
	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "proxy.yaml")
	_ = os.WriteFile(cfgFile, []byte("enterpriseDomainOnly: true\nenterpriseDomains:\n  - initial.ghe.com\n"), 0o600)

	var syncHits atomic.Int32
	lcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/internal/runtime-policy" {
			if r.Header.Get("X-Che-Internal-Token") != "proxy-int-tok" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			syncHits.Add(1)
			blockAI := true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"copilot_groups":          []string{"ai-engineers"},
				"block_third_party_ai":    &blockAI,
				"copilot_enterprise_host": "hotcorp.ghe.com",
			})
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer lcSrv.Close()

	// Error paths
	if err := run(context.Background(), []string{"--bad-flag"}, nil); err == nil {
		t.Fatal("expected flag error")
	}
	if err := run(context.Background(), []string{"--config", filepath.Join(tmpDir, "missing.yaml")}, nil); err == nil {
		t.Fatal("expected missing config file error")
	}
	if err := run(context.Background(), []string{"--addr", "127.0.0.1:99999"}, nil); err == nil {
		t.Fatal("expected invalid proxy listen addr error")
	}
	if err := run(context.Background(), []string{"--addr", "127.0.0.1:0", "--admin-addr", "127.0.0.1:99999"}, nil); err == nil {
		t.Fatal("expected invalid admin listen addr error")
	}

	// Live proxy + separate admin API + control-plane hot-sync + file reload
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan proxyBoundAddrs, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, []string{
			"--addr", "127.0.0.1:0",
			"--admin-addr", "127.0.0.1:0",
			"--config", cfgFile,
			"--reload-interval", "25ms",
			"--lifecycle-url", lcSrv.URL,
			"--internal-api-token", "proxy-int-tok",
			"--sync-interval", "25ms",
			"--audit-file", filepath.Join(tmpDir, "copilot-audit.jsonl"),
		}, ready)
	}()

	addrs := <-ready
	for i := 0; i < 40 && syncHits.Load() == 0; i++ {
		time.Sleep(15 * time.Millisecond)
	}
	if syncHits.Load() == 0 {
		t.Fatal("expected copilot proxy to poll GET /v1/internal/runtime-policy")
	}

	// Verify /v1/policy on admin server reflects hot-synced hotcorp.ghe.com
	req, _ := http.NewRequest(http.MethodGet, "http://"+addrs.AdminAddr+"/v1/policy", nil)
	req.Header.Set("X-Che-Internal-Token", "proxy-int-tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET admin /v1/policy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "hotcorp.ghe.com") {
		t.Fatalf("expected hot-synced hotcorp.ghe.com in /v1/policy, got %d %s", resp.StatusCode, string(body))
	}

	// Trigger a config reload tick (and test corrupt reload resilience)
	time.Sleep(35 * time.Millisecond)
	_ = os.WriteFile(cfgFile, []byte(":::bad yaml::: ["), 0o600)
	time.Sleep(35 * time.Millisecond)

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("proxy run error: %v", err)
	}
}
