// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func generateTestCAPubLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func TestHelpers_EnvProbePortsCAPubKeyAndStartupScripts(t *testing.T) {
	t.Setenv("TEST_ENV_KEY", "  custom-val  ")
	if got := envOrDefault("TEST_ENV_KEY", "fb"); got != "custom-val" {
		t.Fatalf("envOrDefault = %q", got)
	}
	t.Setenv("TEST_ENV_KEY", "")
	if got := envOrDefault("TEST_ENV_KEY", "fb"); got != "fb" {
		t.Fatalf("envOrDefault fallback = %q", got)
	}

	if got := firstNonEmpty("", "  ", "ws-1", "ws-2"); got != "ws-1" {
		t.Fatalf("firstNonEmpty = %q", got)
	}
	if got := firstNonEmpty("", " "); got != "" {
		t.Fatalf("firstNonEmpty all empty = %q", got)
	}

	t.Setenv("TEST_DUR", "45s")
	if got := envDurationOrDefault("TEST_DUR", 10*time.Second); got != 45*time.Second {
		t.Fatalf("envDurationOrDefault = %v", got)
	}
	t.Setenv("TEST_DUR", "not-a-duration")
	if got := envDurationOrDefault("TEST_DUR", 10*time.Second); got != 10*time.Second {
		t.Fatalf("envDurationOrDefault invalid = %v", got)
	}
	t.Setenv("TEST_DUR", "")
	if got := envDurationOrDefault("TEST_DUR", 10*time.Second); got != 10*time.Second {
		t.Fatalf("envDurationOrDefault empty = %v", got)
	}

	if ports := parseProbePorts("   "); ports != nil {
		t.Fatalf("expected nil probePorts for empty spec, got %v", ports)
	}
	ports := parseProbePorts("ssh=2222, ,baditem,zero=0,huge=70000,nan=abc,che-code=3100")
	if len(ports) != 2 || ports["ssh"] != 2222 || ports["che-code"] != 3100 {
		t.Fatalf("unexpected probePorts: %+v", ports)
	}

	// loadCAPublicKey branches
	if _, err := loadCAPublicKey("", ""); err == nil {
		t.Fatal("expected error when both inline and file are empty")
	}
	if _, err := loadCAPublicKey("", "/nonexistent/ca.pub"); err == nil {
		t.Fatal("expected error for missing CA file")
	}
	if _, err := loadCAPublicKey("not-an-ssh-key", ""); err == nil {
		t.Fatal("expected error for malformed CA pubkey")
	}

	caLine := generateTestCAPubLine(t)
	if _, err := loadCAPublicKey(caLine, ""); err != nil {
		t.Fatalf("loadCAPublicKey inline: %v", err)
	}
	tmpDir := t.TempDir()
	caFile := filepath.Join(tmpDir, "ca.pub")
	if err := os.WriteFile(caFile, []byte(caLine+"\n"), 0o644); err != nil {
		t.Fatalf("write ca.pub: %v", err)
	}
	if _, err := loadCAPublicKey("", caFile); err != nil {
		t.Fatalf("loadCAPublicKey file: %v", err)
	}

	// loadStartupScripts branches: doc wrapper, bare list, missing file, bad yaml
	if _, err := loadStartupScripts(filepath.Join(tmpDir, "missing.yaml")); err == nil {
		t.Fatal("expected missing startup script file error")
	}
	badYAML := filepath.Join(tmpDir, "bad.yaml")
	_ = os.WriteFile(badYAML, []byte(":::not valid yaml::: [unclosed"), 0o600)
	if _, err := loadStartupScripts(badYAML); err == nil {
		t.Fatal("expected bad YAML error")
	}

	wrappedYAML := filepath.Join(tmpDir, "wrapped.yaml")
	_ = os.WriteFile(wrappedYAML, []byte("scripts:\n  - name: init\n    run: echo ok\n    start_blocks_login: true\n"), 0o600)
	sc, err := loadStartupScripts(wrappedYAML)
	if err != nil || len(sc) != 1 || sc[0].Name != "init" || !sc[0].StartBlocksLogin {
		t.Fatalf("wrapped startup scripts failed: %v %+v", err, sc)
	}

	listYAML := filepath.Join(tmpDir, "list.yaml")
	_ = os.WriteFile(listYAML, []byte("- name: bg\n  run: echo async\n"), 0o600)
	sc2, err := loadStartupScripts(listYAML)
	if err != nil || len(sc2) != 1 || sc2[0].Name != "bg" {
		t.Fatalf("bare list startup scripts failed: %v %+v", err, sc2)
	}
}

func TestParseConfig_FlagsAndErrors(t *testing.T) {
	if _, err := parseConfig([]string{"--unknown-flag"}); err == nil {
		t.Fatal("expected flag parse error")
	}
	cfg, err := parseConfig([]string{
		"--ssh-addr", "127.0.0.1:0",
		"--http-addr", "127.0.0.1:0",
		"--owner-upn", "alice@corp.internal",
		"--workspace", "ws-demo",
	})
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.OwnerUPN != "alice@corp.internal" || cfg.WorkspaceName != "ws-demo" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestRun_BlockingScriptsHTTPTelemetryAndShutdown(t *testing.T) {
	var heartbeats atomic.Int32
	lcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/activity" {
			heartbeats.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer lcSrv.Close()

	tmpDir := t.TempDir()
	caLine := generateTestCAPubLine(t)
	scriptsFile := filepath.Join(tmpDir, "scripts.yaml")
	markerFile := filepath.Join(tmpDir, "ran.txt")
	_ = os.WriteFile(scriptsFile, []byte("scripts:\n  - name: seed\n    command: \"printf ready > "+markerFile+"\"\n    start_blocks_login: true\n"), 0o600)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan agentBoundAddrs, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, []string{
			"--ssh-addr", "127.0.0.1:0",
			"--http-addr", "127.0.0.1:0",
			"--ca-pubkey", caLine,
			"--owner-upn", "alice@corp.internal",
			"--admin-principals", "breakglass@corp.internal, ops@corp.internal",
			"--workspace", "ws-agent",
			"--namespace", "alice-che",
			"--lifecycle-url", lcSrv.URL,
			"--heartbeat-interval", "25ms",
			"--shell", "/bin/sh",
			"--workdir", tmpDir,
			"--startup-scripts-file", scriptsFile,
			"--probe-ports", "ssh=2222",
		}, ready)
	}()

	addrs := <-ready
	data, err := os.ReadFile(markerFile)
	if err != nil || string(data) != "ready" {
		t.Fatalf("expected blocking startup script to have completed before SSH ready: err=%v data=%q", err, string(data))
	}

	resp, err := http.Get("http://" + addrs.HTTPAddr + "/telemetry")
	if err != nil {
		t.Fatalf("GET /telemetry: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ws-agent"`) {
		t.Fatalf("unexpected /telemetry response: %d %s", resp.StatusCode, string(body))
	}

	// Trigger activity tick so heartbeat loop sends to lifecycle controller
	tickResp, err := http.Post("http://"+addrs.HTTPAddr+"/activity/tick", "application/json", strings.NewReader(`{"source":"ide"}`))
	if err == nil {
		_ = tickResp.Body.Close()
	}
	time.Sleep(60 * time.Millisecond)

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("run returned error: %v", err)
	}
}

func TestRun_AsyncScriptsAndErrorPaths(t *testing.T) {
	tmpDir := t.TempDir()
	caLine := generateTestCAPubLine(t)

	// 1. Error paths: bad flag, missing CA, missing owner UPN, bad HTTP addr, missing scripts file, failing blocking script
	if err := run(context.Background(), []string{"--bad-flag"}, nil); err == nil {
		t.Fatal("expected flag error")
	}
	if err := run(context.Background(), []string{"--http-addr", "127.0.0.1:0"}, nil); err == nil {
		t.Fatal("expected missing CA error")
	}
	if err := run(context.Background(), []string{"--ca-pubkey", caLine, "--http-addr", "127.0.0.1:0"}, nil); err == nil {
		t.Fatal("expected missing owner-upn error")
	}
	if err := run(context.Background(), []string{
		"--ca-pubkey", caLine,
		"--owner-upn", "alice@corp.internal",
		"--http-addr", "127.0.0.1:99999",
	}, nil); err == nil {
		t.Fatal("expected invalid HTTP listen address error")
	}
	if err := run(context.Background(), []string{
		"--ca-pubkey", caLine,
		"--owner-upn", "alice@corp.internal",
		"--http-addr", "127.0.0.1:0",
		"--ssh-addr", "127.0.0.1:0",
		"--startup-scripts-file", filepath.Join(tmpDir, "missing.yaml"),
	}, nil); err == nil {
		t.Fatal("expected missing startup-scripts-file error")
	}

	failScript := filepath.Join(tmpDir, "fail-blocking.yaml")
	_ = os.WriteFile(failScript, []byte("scripts:\n  - name: fail\n    command: \"exit 1\"\n    start_blocks_login: true\n"), 0o600)
	if err := run(context.Background(), []string{
		"--ca-pubkey", caLine,
		"--owner-upn", "alice@corp.internal",
		"--http-addr", "127.0.0.1:0",
		"--ssh-addr", "127.0.0.1:0",
		"--shell", "/bin/sh",
		"--startup-scripts-file", failScript,
	}, nil); err == nil {
		t.Fatal("expected failing blocking startup script error")
	}

	// 2. Async startup scripts path (start_blocks_login=false)
	asyncScript := filepath.Join(tmpDir, "async.yaml")
	_ = os.WriteFile(asyncScript, []byte("scripts:\n  - name: async-ok\n    command: \"true\"\n"), 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan agentBoundAddrs, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, []string{
			"--ca-pubkey", caLine,
			"--owner-upn", "alice@corp.internal",
			"--http-addr", "127.0.0.1:0",
			"--ssh-addr", "127.0.0.1:0",
			"--shell", "/bin/sh",
			"--startup-scripts-file", asyncScript,
		}, ready)
	}()
	<-ready
	time.Sleep(30 * time.Millisecond)
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("async run returned error: %v", err)
	}
}
