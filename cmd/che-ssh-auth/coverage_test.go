// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/elazzi/che-microk8s-extensions/pkg/insights"
	"github.com/elazzi/che-microk8s-extensions/pkg/sshca"
	"github.com/elazzi/che-microk8s-extensions/pkg/sshrelay"
)

func startLocalEchoTCPListener(t *testing.T, bindIP string) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		t.Fatalf("listen %s:0: %v", bindIP, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				n, _ := conn.Read(buf)
				if n > 0 {
					_, _ = conn.Write([]byte("ECHO:" + string(buf[:n])))
				}
			}(c)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

func newLiveStdin(payload string) (io.Reader, func()) {
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte(payload))
	}()
	return pr, func() { _ = pw.Close() }
}

func TestStdio_AutoDirectRelayAndDirectEndpointModes(t *testing.T) {
	// 1. Auto-direct fast path via 127.0.0.2 loopback pod IP
	directIP, directPort := startLocalEchoTCPListener(t, "127.0.0.2")
	// 2. Relay backend on 127.0.0.1
	relayIP, relayPort := startLocalEchoTCPListener(t, "127.0.0.1")

	relay := sshrelay.NewRelay()
	relay.SetTokenValidator(func(tok string) bool { return tok == "relay-tok" })
	if err := relay.Register(sshrelay.Endpoint{
		Workspace: "ws-relay",
		Host:      relayIP,
		Port:      relayPort,
		OwnerUPN:  "alice@corp.internal",
	}); err != nil {
		t.Fatalf("register relay ep: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/ws/ws-direct", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"pod_ip":   directIP,
			"ssh_port": directPort,
			"status":   "running",
		})
	})
	mux.HandleFunc("/v1/ws/ws-relay", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"pod_ip":   "127.0.0.1",
			"ssh_port": relayPort,
			"status":   "stopped",
		})
	})
	mux.HandleFunc("/v1/ssh-endpoints/ws-ep", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(sshrelay.Endpoint{
			Workspace: "ws-ep",
			Host:      relayIP,
			Port:      relayPort,
		})
	})
	mux.HandleFunc("/v1/ssh-endpoints/ws-imds", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(sshrelay.Endpoint{
			Workspace: "ws-imds",
			Host:      "169.254.169.254",
			Port:      80,
		})
	})
	mux.Handle("/", relay.HTTPHandler())

	srv := httptest.NewServer(mux)
	defer srv.Close()

	t.Setenv("CHE_INTERNAL_API_TOKEN", "int-tok")

	// Mode A: --auto-direct=true hits direct PodIP 127.0.0.2
	var out, errBuf bytes.Buffer
	inA, closeA := newLiveStdin("PING_DIRECT")
	err := runWithStdin([]string{
		"stdio",
		"--lifecycle-url", srv.URL,
		"--token", "relay-tok",
		"che.ws-direct",
	}, inA, &out, &errBuf)
	closeA()
	if err != nil {
		t.Fatalf("stdio auto-direct failed: %v (stderr=%s)", err, errBuf.String())
	}
	if out.String() != "ECHO:PING_DIRECT" {
		t.Fatalf("stdio auto-direct out = %q", out.String())
	}

	// Mode B: fallback to HTTP Upgrade relay (/v1/ssh-relay/ws-relay)
	tmpDir := t.TempDir()
	tokFile := filepath.Join(tmpDir, "relay.tok")
	_ = os.WriteFile(tokFile, []byte("relay-tok\n"), 0o600)
	out.Reset()
	inB, closeB := newLiveStdin("PING_RELAY")
	err = runWithStdin([]string{
		"stdio",
		"--lifecycle-url", srv.URL,
		"--token-file", tokFile,
		"--relay=true",
		"che.ws-relay",
	}, inB, &out, &errBuf)
	closeB()
	if err != nil {
		t.Fatalf("stdio relay failed: %v (stderr=%s)", err, errBuf.String())
	}
	if out.String() != "ECHO:PING_RELAY" {
		t.Fatalf("stdio relay out = %q", out.String())
	}

	// Mode C: --relay=false --auto-direct=false resolves /v1/ssh-endpoints/<ws>
	out.Reset()
	inC, closeC := newLiveStdin("PING_EP")
	err = runWithStdin([]string{
		"stdio",
		"--lifecycle-url", srv.URL,
		"--auto-direct=false",
		"--relay=false",
		"--token", "relay-tok",
		"ws-ep",
	}, inC, &out, &errBuf)
	closeC()
	if err != nil {
		t.Fatalf("stdio direct endpoint failed: %v", err)
	}
	if out.String() != "ECHO:PING_EP" {
		t.Fatalf("stdio direct endpoint out = %q", out.String())
	}

	// Error cases for stdio
	badStdioCases := [][]string{
		{"stdio", "--unknown-flag"},
		{"stdio"},
		{"stdio", "--lifecycle-url", srv.URL, "che."},
		{"stdio", "--lifecycle-url", srv.URL, "bad;ws"},
		{"stdio", "--lifecycle-url", srv.URL, "--auto-direct=false", "--relay=false", "missing-ws"},
		{"stdio", "--lifecycle-url", srv.URL, "--auto-direct=false", "--relay=false", "ws-imds"},
	}
	for _, tc := range badStdioCases {
		if err := runWithStdin(tc, strings.NewReader(""), &out, &errBuf); err == nil {
			t.Fatalf("expected error for %v", tc)
		}
	}
}

func TestConfigSSHWildcardCAPubKeyAndValidations(t *testing.T) {
	tmpDir := t.TempDir()
	// Use a directory with spaces to exercise quoteSSHPath too!
	spacedDir := filepath.Join(tmpDir, "my ssh dir")
	if err := os.MkdirAll(spacedDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	keyPath := filepath.Join(spacedDir, "che_ed25519")
	pubLine, err := ensureEd25519Keypair(keyPath)
	if err != nil {
		t.Fatalf("ensureEd25519Keypair create: %v", err)
	}
	// Reuse existing keypair when .pub exists
	if got, err := ensureEd25519Keypair(keyPath); err != nil || got != pubLine {
		t.Fatalf("ensureEd25519Keypair reuse with .pub: %v %q", err, got)
	}
	// Reuse existing keypair when .pub was deleted (re-derives from private key)
	_ = os.Remove(keyPath + ".pub")
	if got, err := ensureEd25519Keypair(keyPath); err != nil || got != pubLine {
		t.Fatalf("ensureEd25519Keypair re-derive .pub: %v %q", err, got)
	}

	caPub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshCA, _ := ssh.NewPublicKey(caPub)
	caFile := filepath.Join(spacedDir, "ca.pub")
	_ = os.WriteFile(caFile, ssh.MarshalAuthorizedKey(sshCA), 0o644)

	cfgPath := filepath.Join(spacedDir, "config")
	khPath := filepath.Join(spacedDir, "known_hosts")

	var out, errBuf bytes.Buffer
	if err := run([]string{
		"config-ssh",
		"--wildcard",
		"--lifecycle-url", "https://che.corp.internal:18092/",
		"--relay=false",
		"--user", "",
		"--key", keyPath,
		"--ssh-config", cfgPath,
		"--known-hosts", khPath,
		"--ca-pubkey-file", caFile,
	}, &out, &errBuf); err != nil {
		t.Fatalf("config-ssh --wildcard failed: %v", err)
	}

	cfgRaw, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(cfgRaw), "Host che.*") ||
		!strings.Contains(string(cfgRaw), "--relay=false") ||
		!strings.Contains(string(cfgRaw), "StrictHostKeyChecking yes") ||
		!strings.Contains(string(cfgRaw), `UserKnownHostsFile "`) {
		t.Fatalf("unexpected wildcard ssh config:\n%s", string(cfgRaw))
	}
	khRaw, _ := os.ReadFile(khPath)
	if !strings.Contains(string(khRaw), "@cert-authority che.*,*.ws.che.corp") {
		t.Fatalf("unexpected known_hosts:\n%s", string(khRaw))
	}

	// Insecure host key option allowed ONLY when --insecure-ignore-host-key is explicitly passed
	if err := run([]string{
		"config-ssh",
		"--workspace", "ws-loop",
		"--host", "127.0.0.1",
		"--port", "2222",
		"--key", keyPath,
		"--ssh-config", cfgPath,
		"--insecure-ignore-host-key",
		"--strict-host-key-checking", "no",
	}, &out, &errBuf); err != nil {
		t.Fatalf("config-ssh insecure-ignore-host-key failed: %v", err)
	}

	// Validation & error branches
	multiLineCA := filepath.Join(tmpDir, "multi_ca.pub")
	_ = os.WriteFile(multiLineCA, []byte("line1\nline2\n"), 0o600)
	badCA := filepath.Join(tmpDir, "bad_ca.pub")
	_ = os.WriteFile(badCA, []byte("not-a-valid-key\n"), 0o600)

	errCases := [][]string{
		{"config-ssh", "--wildcard", "--key", keyPath, "--ssh-config", cfgPath},
		{"config-ssh", "--wildcard", "--lifecycle-url", "ftp://che.corp", "--key", keyPath, "--ssh-config", cfgPath},
		{"config-ssh", "--workspace", "", "--host", "127.0.0.1", "--key", keyPath, "--ssh-config", cfgPath},
		{"config-ssh", "--workspace", "ws1", "--host", "", "--key", keyPath, "--ssh-config", cfgPath},
		{"config-ssh", "--workspace", "ws1", "--host", "127.0.0.1", "--port", "70000", "--key", keyPath, "--ssh-config", cfgPath},
		{"config-ssh", "--workspace", "ws1", "--host", "bad host!", "--key", keyPath, "--ssh-config", cfgPath},
		{"config-ssh", "--workspace", "ws1", "--host", "127.0.0.1", "--ca-pubkey-file", "/missing/ca.pub", "--key", keyPath, "--ssh-config", cfgPath},
		{"config-ssh", "--workspace", "ws1", "--host", "127.0.0.1", "--ca-pubkey-file", multiLineCA, "--key", keyPath, "--ssh-config", cfgPath},
		{"config-ssh", "--workspace", "ws1", "--host", "127.0.0.1", "--ca-pubkey-file", badCA, "--key", keyPath, "--ssh-config", cfgPath},
		{"uri"},
		{"uri", "--workspace", "bad;ws"},
	}
	for _, tc := range errCases {
		if err := run(tc, &out, &errBuf); err == nil {
			t.Fatalf("expected error for %v", tc)
		}
	}

	if got := buildVSCodeRemoteURI("ws1", ""); got != "vscode://vscode-remote/ssh-remote+che.ws1/projects" {
		t.Fatalf("buildVSCodeRemoteURI empty folder = %q", got)
	}
	if got := buildVSCodeRemoteURI("ws1", "src/app"); got != "vscode://vscode-remote/ssh-remote+che.ws1/src/app" {
		t.Fatalf("buildVSCodeRemoteURI relative folder = %q", got)
	}

	if _, err := validateSSHConfigURL(""); err == nil {
		t.Fatal("expected empty URL error")
	}
	if _, err := validateSSHConfigURL("https://che.corp/api?foo=1"); err == nil {
		t.Fatal("expected query URL error")
	}
	if err := validateSSHFilePath(""); err == nil {
		t.Fatal("expected empty file path error")
	}
	if err := validateSSHFilePath("bad;path"); err == nil {
		t.Fatal("expected unsafe file path error")
	}
}

func TestInsightsSSHControlPlaneAndHelpSubcommands(t *testing.T) {
	// 1. help, empty args, unknown subcommand
	var out, errBuf bytes.Buffer
	if err := run([]string{"--help"}, &out, &errBuf); err != nil || !strings.Contains(out.String(), "Subcommands:") {
		t.Fatalf("--help failed: %v", err)
	}
	if err := run(nil, &out, &errBuf); err == nil {
		t.Fatal("expected error for empty args")
	}
	if err := run([]string{"no-such-cmd"}, &out, &errBuf); err == nil {
		t.Fatal("expected error for unknown subcommand")
	}

	// 2. insights + templates promote + stopped workspace list + error branches
	insStore := insights.NewStore(nil)
	insStore.Record(insights.UsageSample{
		UserUPN:        "alice@corp.internal",
		TemplateName:   "go-microservices",
		Workspace:      "ws-1",
		IDE:            "windows-vscode-ssh",
		CopilotEnabled: true,
		PrebuildUsed:   true,
		ActiveMinutes:  42.5,
	})
	insStore.Record(insights.UsageSample{
		UserUPN:       "bob@corp.internal",
		TemplateName:  "go-microservices",
		Workspace:     "ws-2",
		IDE:           "browser-che-code",
		ActiveMinutes: 17.5,
	})

	mux := http.NewServeMux()
	mux.Handle("/v1/insights/", insStore.HTTPHandler())
	mux.HandleFunc("/v1/templates/promote", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"promoted"}`))
	})
	mux.HandleFunc("/v1/workspaces", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"workspaces": []map[string]any{{
				"workspace": "ws-stopped",
				"namespace": "bob-che",
				"actor":     "bob@corp.internal",
				"stopped":   true,
			}},
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	t.Setenv("CHE_LIFECYCLE_URL", srv.URL)
	t.Setenv("CHE_INTERNAL_API_TOKEN", "int-1")
	t.Setenv("CHE_API_TOKEN", "che_sa_test")

	out.Reset()
	if err := run([]string{"insights"}, &out, &errBuf); err != nil {
		t.Fatalf("insights failed: %v", err)
	}
	if !strings.Contains(out.String(), "samples=2") || !strings.Contains(out.String(), "copilot_sessions=1") {
		t.Fatalf("unexpected insights output:\n%s", out.String())
	}

	out.Reset()
	if err := run([]string{"templates", "promote", "--name", "go-ms", "--version", "v1.1.0"}, &out, &errBuf); err != nil {
		t.Fatalf("templates promote failed: %v", err)
	}
	if !strings.Contains(out.String(), "Promoted go-ms -> active v1.1.0") {
		t.Fatalf("unexpected promote output: %s", out.String())
	}

	out.Reset()
	if err := run([]string{"list"}, &out, &errBuf); err != nil || !strings.Contains(out.String(), "stopped") {
		t.Fatalf("list stopped workspace failed: %v\n%s", err, out.String())
	}

	// Control-plane CLI error branches
	cpErrCases := [][]string{
		{"templates"},
		{"templates", "unknown"},
		{"shares"},
		{"shares", "unknown"},
		{"quotas"},
		{"quotas", "unknown"},
		{"notify"},
		{"notify", "bad"},
		{"logs"},
	}
	for _, tc := range cpErrCases {
		if err := run(tc, &out, &errBuf); err == nil {
			t.Fatalf("expected error for %v", tc)
		}
	}

	// 3. `che-ssh-auth ssh` via mock `ssh` executable on PATH
	tmpDir := t.TempDir()
	fakeSSH := filepath.Join(tmpDir, "ssh")
	_ = os.WriteFile(fakeSSH, []byte("#!/bin/sh\nprintf 'SSH_ARGS:%s\\n' \"$*\"\n"), 0o755)
	t.Setenv("PATH", tmpDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	out.Reset()
	if err := run([]string{"ssh", "--ssh-config", "/tmp/my_ssh_cfg", "che.ws-demo", "uname", "-a"}, &out, &errBuf); err != nil {
		t.Fatalf("runSSH failed: %v (stderr=%s)", err, errBuf.String())
	}
	if strings.TrimSpace(out.String()) != "SSH_ARGS:-F /tmp/my_ssh_cfg che.ws-demo uname -a" {
		t.Fatalf("unexpected ssh invocation: %q", out.String())
	}
	if err := run([]string{"ssh"}, &out, &errBuf); err == nil {
		t.Fatal("expected error when ssh workspace arg is missing")
	}
	if err := run([]string{"ssh", "bad;ws"}, &out, &errBuf); err == nil {
		t.Fatal("expected error when ssh workspace arg is invalid")
	}
}

func TestParityHelpers_ForwardSpecHostKeyCallbackStatAndTokenReaders(t *testing.T) {
	// 1. parseForwardSpec variants & errors
	if pf, err := parseForwardSpec("8080:80"); err != nil || pf.LocalAddr != "127.0.0.1:8080" || pf.RemoteAddr != "127.0.0.1:80" {
		t.Fatalf("2-part parseForwardSpec: %v %+v", err, pf)
	}
	if pf, err := parseForwardSpec("127.0.0.2:8080:localhost:3000"); err != nil || pf.LocalAddr != "127.0.0.2:8080" || pf.RemoteAddr != "localhost:3000" {
		t.Fatalf("4-part parseForwardSpec: %v %+v", err, pf)
	}
	for _, bad := range []string{"bad", "abc:80", "80:abc", "abc:host:80", "80:host:abc", "1:2:3:4:5"} {
		if _, err := parseForwardSpec(bad); err == nil {
			t.Fatalf("expected parseForwardSpec(%q) error", bad)
		}
	}

	// 2. matchKnownHostPattern & buildSSHHostKeyCallback (@cert-authority + host cert + revoked + insecure)
	if matchKnownHostPattern("!che.*", "che.ws1:2222", "che.ws1") {
		t.Fatal("negated pattern should return false")
	}
	if !matchKnownHostPattern("che.*", "che.ws1:2222", "che.ws1") {
		t.Fatal("wildcard pattern should match hostOnly")
	}

	if cb, err := buildSSHHostKeyCallback("", "", "", true); err != nil || cb == nil {
		t.Fatalf("insecure callback failed: %v", err)
	}

	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	if _, err := defaultKnownHostsPath(); err != nil {
		t.Fatalf("defaultKnownHostsPath: %v", err)
	}
	if expanded, err := expandHomePath("~/tok.jwt"); err != nil || expanded != filepath.Join(tmpDir, "tok.jwt") {
		t.Fatalf("expandHomePath: %v %q", err, expanded)
	}
	if _, err := expandHomePath(""); err == nil {
		t.Fatal("expected empty expandHomePath error")
	}

	// No known_hosts & no CA -> error
	if _, err := buildSSHHostKeyCallback("", "", "", false); err == nil {
		t.Fatal("expected error when no known_hosts and no CA exist")
	}

	// Host certificate verification via CA public key file & @cert-authority in known_hosts
	ca, err := sshca.NewCA(sshca.CAConfig{AutoGenerate: true, DefaultTTL: time.Hour})
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	hostPub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshHostPub, _ := ssh.NewPublicKey(hostPub)
	hostCert := &ssh.Certificate{
		Key:             sshHostPub,
		Serial:          1,
		CertType:        ssh.HostCert,
		KeyId:           "host-ws1",
		ValidPrincipals: []string{"127.0.0.1"},
		ValidAfter:      uint64(time.Now().Add(-time.Minute).Unix()),
		ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
	}
	// Sign hostCert with a dedicated host CA signer so we can verify IsHostAuthority
	hostCAPub, hostCAPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostCASigner, _ := ssh.NewSignerFromKey(hostCAPriv)
	hostCAPubSSH, _ := ssh.NewPublicKey(hostCAPub)
	_ = ca
	if err := hostCert.SignCert(rand.Reader, hostCASigner); err != nil {
		t.Fatalf("SignCert host: %v", err)
	}

	khFile := filepath.Join(tmpDir, "known_hosts")
	khContent := strings.Join([]string{
		"# comment line",
		"malformed line to skip",
		"@revoked 127.0.0.1 " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshHostPub))),
		"@cert-authority 127.0.0.1 " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostCAPubSSH))),
	}, "\n") + "\n"
	_ = os.WriteFile(khFile, []byte(khContent), 0o600)

	cb, err := buildSSHHostKeyCallback(khFile, "", "", false)
	if err != nil {
		t.Fatalf("buildSSHHostKeyCallback: %v", err)
	}
	if err := cb("127.0.0.1:2222", &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2222}, hostCert); err != nil {
		t.Fatalf("expected valid host certificate to pass @cert-authority check: %v", err)
	}

	// Port-forward CLI validation errors (also covers runPortForward wrapper)
	var out, errBuf bytes.Buffer
	if err := run([]string{"port-forward"}, &out, &errBuf); err == nil {
		t.Fatal("expected missing --host error")
	}
	if err := run([]string{"port-forward", "--host", "127.0.0.1"}, &out, &errBuf); err == nil {
		t.Fatal("expected missing -L error")
	}

	// 3. runStat --json and EndpointState sorting + error branches
	statSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("fail") == "1" {
			http.Error(w, "boom", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"workspace":          "ws-1",
			"namespace":          "ns-1",
			"owner":              "alice@corp.internal",
			"active_connections": 2,
			"last_activity":      "2026-12-12T20:00:00Z",
			"system": map[string]any{
				"os":            "linux",
				"arch":          "amd64",
				"num_cpu":       8,
				"load_1m":       0.42,
				"mem_total_mib": 16384,
				"mem_avail_mib": 12000,
				"endpoint_state": map[string]string{
					"ssh":      "listening",
					"che-code": "listening",
				},
			},
		})
	}))
	defer statSrv.Close()

	out.Reset()
	if err := run([]string{"stat", "--agent-url", statSrv.URL}, &out, &errBuf); err != nil {
		t.Fatalf("stat formatted failed: %v", err)
	}
	if !strings.Contains(out.String(), "Endpoints:    che-code=listening, ssh=listening") {
		t.Fatalf("missing sorted endpoints in stat output:\n%s", out.String())
	}
	out.Reset()
	if err := run([]string{"stat", "--agent-url", statSrv.URL, "--json"}, &out, &errBuf); err != nil || !strings.Contains(out.String(), `"ws-1"`) {
		t.Fatalf("stat --json failed: %v %s", err, out.String())
	}
	if err := run([]string{"stat"}, &out, &errBuf); err == nil {
		t.Fatal("expected stat missing --agent-url error")
	}

	// 4. Token reader from stdin ("-") and file + device-code error branches
	if tok, err := readTokenFromReaderOrFile("-", strings.NewReader("  jwt-from-stdin \n")); err != nil || tok != "jwt-from-stdin" {
		t.Fatalf("readTokenFromReaderOrFile stdin: %v %q", err, tok)
	}
	tokPath := filepath.Join(tmpDir, "tok.jwt")
	_ = os.WriteFile(tokPath, []byte("jwt-from-file\n"), 0o600)
	if tok, err := readTokenFromFileOrStdin("~/tok.jwt"); err != nil || tok != "jwt-from-file" {
		t.Fatalf("readTokenFromFileOrStdin ~/tok.jwt: %v %q", err, tok)
	}
	if _, err := readTokenFromFileOrStdin(filepath.Join(tmpDir, "missing.jwt")); err == nil {
		t.Fatal("expected missing token file error")
	}

	// Device-code denied + access_token fallback
	var pollStep atomic.Int32
	dcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/t-ok/oauth2/v2.0/devicecode":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":      "dc-1",
				"user_code":        "CODE-1",
				"verification_uri": "https://login.local",
				"expires_in":       30,
				"interval":         1,
			})
		case "/t-ok/oauth2/v2.0/token":
			if pollStep.Add(1) == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "acc-tok-fallback"})
				return
			}
		case "/t-deny/oauth2/v2.0/devicecode":
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_client", "error_description": "bad client"})
		}
	}))
	defer dcSrv.Close()
	t.Setenv("ENTRA_AUTH_BASE_URL", dcSrv.URL)

	var dcOut bytes.Buffer
	gotTok, err := acquireEntraDeviceCodeToken(context.Background(), dcSrv.Client(), "t-ok", "cid", "openid", &dcOut)
	if err != nil || gotTok != "acc-tok-fallback" || !strings.Contains(dcOut.String(), "To sign in, visit") {
		t.Fatalf("device-code access_token fallback failed: err=%v tok=%q out=%q", err, gotTok, dcOut.String())
	}
	if _, err := acquireEntraDeviceCodeToken(context.Background(), dcSrv.Client(), "t-deny", "cid", "openid", io.Discard); err == nil {
		t.Fatal("expected device-code request error")
	}
}

func TestCLI_ErrorBranchesAndLoginVariants(t *testing.T) {
	var out, errBuf bytes.Buffer
	tmpDir := t.TempDir()

	// 1. Control-plane missing lifecycle URL & bad flags
	t.Setenv("CHE_LIFECYCLE_URL", "")
	noURLCases := [][]string{
		{"list"},
		{"list", "--bad-flag"},
		{"templates", "list"},
		{"templates", "list", "--bad-flag"},
		{"templates", "push"},
		{"templates", "push", "--bad-flag"},
		{"templates", "promote"},
		{"templates", "promote", "--bad-flag"},
		{"shares", "list"},
		{"shares", "list", "--bad-flag"},
		{"shares", "create"},
		{"shares", "create", "--bad-flag"},
		{"shares", "delete"},
		{"shares", "delete", "--bad-flag"},
		{"logs", "--workspace", "ws1"},
		{"logs", "--bad-flag"},
		{"quotas", "list"},
		{"quotas", "list", "--bad-flag"},
		{"quotas", "set"},
		{"quotas", "set", "--bad-flag"},
		{"notify", "test"},
		{"notify", "test", "--bad-flag"},
		{"insights"},
		{"insights", "--bad-flag"},
		{"ssh", "--bad-flag"},
		{"uri", "--bad-flag"},
		{"config-ssh", "--bad-flag"},
		{"login", "--bad-flag"},
		{"login"},
		{"port-forward", "--bad-flag"},
		{"stat", "--bad-flag"},
	}
	for _, tc := range noURLCases {
		if err := run(tc, &out, &errBuf); err == nil {
			t.Fatalf("expected error for %v", tc)
		}
	}

	// 2. Control-plane non-200 HTTP responses
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "upstream failure", http.StatusBadGateway)
	}))
	defer failSrv.Close()

	httpFailCases := [][]string{
		{"list", "--lifecycle-url", failSrv.URL},
		{"templates", "push", "--lifecycle-url", failSrv.URL, "--name", "t1", "--version", "v1"},
		{"templates", "promote", "--lifecycle-url", failSrv.URL, "--name", "t1", "--version", "v1"},
		{"shares", "create", "--lifecycle-url", failSrv.URL, "--id", "s1", "--workspace", "w1"},
		{"shares", "delete", "--lifecycle-url", failSrv.URL, "--id", "s1"},
		{"quotas", "set", "--lifecycle-url", failSrv.URL, "--group", "g1"},
		{"notify", "test", "--lifecycle-url", failSrv.URL},
		{"stat", "--agent-url", failSrv.URL},
	}
	for _, tc := range httpFailCases {
		if err := run(tc, &out, &errBuf); err == nil {
			t.Fatalf("expected HTTP failure error for %v", tc)
		}
	}

	// 3. loadCertSigner & buildSSHHostKeyCallback error branches
	if _, err := loadCertSigner(filepath.Join(tmpDir, "missing_key")); err == nil {
		t.Fatal("expected missing private key error")
	}
	badKey := filepath.Join(tmpDir, "bad_key")
	_ = os.WriteFile(badKey, []byte("not-a-private-key"), 0o600)
	if _, err := loadCertSigner(badKey); err == nil {
		t.Fatal("expected parse private key error")
	}
	goodKey := filepath.Join(tmpDir, "good_key")
	pubLine, err := ensureEd25519Keypair(goodKey)
	if err != nil {
		t.Fatalf("ensureEd25519Keypair: %v", err)
	}
	if _, err := loadCertSigner(goodKey); err == nil {
		t.Fatal("expected missing -cert.pub error")
	}
	_ = os.WriteFile(goodKey+"-cert.pub", []byte("corrupt-cert"), 0o600)
	if _, err := loadCertSigner(goodKey); err == nil {
		t.Fatal("expected corrupt -cert.pub error")
	}
	// Plain public key instead of certificate in -cert.pub
	_ = os.WriteFile(goodKey+"-cert.pub", []byte(pubLine+"\n"), 0o600)
	if _, err := loadCertSigner(goodKey); err == nil {
		t.Fatal("expected non-certificate error")
	}

	// buildSSHHostKeyCallback with explicit --ca-pubkey-file, auto <key>-ca.pub, and missing explicit --known-hosts
	if _, err := buildSSHHostKeyCallback(filepath.Join(tmpDir, "missing_kh"), "", "", false); err == nil {
		t.Fatal("expected missing explicit known_hosts error")
	}
	if _, err := buildSSHHostKeyCallback("", filepath.Join(tmpDir, "missing_ca.pub"), "", false); err == nil {
		t.Fatal("expected missing explicit ca.pub error")
	}
	_ = os.WriteFile(goodKey+"-ca.pub", []byte(pubLine+"\n"), 0o644)
	if cb, err := buildSSHHostKeyCallback("", "", goodKey, false); err != nil || cb == nil {
		t.Fatalf("expected auto <key>-ca.pub discovery to succeed: %v", err)
	}

	// 4. runLogin token sources (--token-env, missing token) & requestSignedCert error branches
	caMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ca.pub" {
			_, _ = w.Write([]byte(pubLine + "\n"))
			return
		}
		auth := r.Header.Get("Authorization")
		switch auth {
		case "Bearer json-err":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"user revoked"}`))
		case "Bearer plain-err":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("internal boom"))
		case "Bearer empty-cert":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"certificate":""}`))
		default:
			ca, _ := sshca.NewCA(sshca.CAConfig{AutoGenerate: true, DefaultTTL: time.Hour})
			uPub, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(pubLine))
			res, _ := ca.SignUserCert(&sshca.Claims{PreferredUsername: "alice@corp.internal"}, uPub, time.Hour)
			_ = json.NewEncoder(w).Encode(res)
		}
	}))
	defer caMock.Close()

	// Missing token and no device-code args
	t.Setenv("ENTRA_ID_TOKEN", "")
	if err := run([]string{"login", "--ca-url", caMock.URL, "--key", filepath.Join(tmpDir, "k1")}, &out, &errBuf); err == nil {
		t.Fatal("expected missing token error")
	}
	// JSON error, plain error, empty cert
	for _, tok := range []string{"json-err", "plain-err", "empty-cert"} {
		if err := run([]string{"login", "--ca-url", caMock.URL, "--token", tok, "--key", filepath.Join(tmpDir, "k2")}, &out, &errBuf); err == nil {
			t.Fatalf("expected CA error for token %q", tok)
		}
	}
	// --token-env success + /ca.pub download
	t.Setenv("CUSTOM_JWT_ENV", "valid-jwt")
	k3 := filepath.Join(tmpDir, "k3")
	if err := run([]string{"login", "--ca-url", caMock.URL, "--token-env", "CUSTOM_JWT_ENV", "--key", k3}, &out, &errBuf); err != nil {
		t.Fatalf("login with --token-env failed: %v", err)
	}
	if _, err := os.Stat(k3 + "-ca.pub"); err != nil {
		t.Fatalf("expected /ca.pub to be written to %s-ca.pub: %v", k3, err)
	}
}

