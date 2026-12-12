// SPDX-License-Identifier: EPL-2.0

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func signInternalTestCert(t *testing.T, caSigner ssh.Signer, userSigner ssh.Signer, principal string, critOpts, exts map[string]string) ssh.Signer {
	t.Helper()
	now := time.Now().UTC()
	cert := &ssh.Certificate{
		Key:             userSigner.PublicKey(),
		Serial:          1,
		CertType:        ssh.UserCert,
		KeyId:           "test:" + principal,
		ValidPrincipals: []string{principal},
		ValidAfter:      uint64(now.Add(-time.Minute).Unix()),
		ValidBefore:     uint64(now.Add(time.Hour).Unix()),
		Permissions: ssh.Permissions{
			CriticalOptions: critOpts,
			Extensions:      exts,
		},
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatalf("SignCert: %v", err)
	}
	cs, err := ssh.NewCertSigner(cert, userSigner)
	if err != nil {
		t.Fatalf("NewCertSigner: %v", err)
	}
	return cs
}

func TestAgent_HTTPHandlerOptionsScriptsDAGHeartbeatAndMonorepoEdges(t *testing.T) {
	// 1. ActivityTracker, ActivityWriter, SendHeartbeat & StartHeartbeatLoop edges
	tracker := NewActivityTrackerWithClock("ws-cov", "alice-che", "alice@corp.internal", nil)
	if plain := NewActivityWriter(&bytes.Buffer{}, nil, SourceSSHExec, 0); plain == nil {
		t.Fatal("expected passthrough writer when tracker is nil")
	}
	var outBuf bytes.Buffer
	aw := NewActivityWriter(&outBuf, tracker, SourceSSHExec, 0)
	_, _ = aw.Write([]byte("line-1\n"))
	_, _ = aw.Write([]byte("line-2\n"))

	if err := tracker.SendHeartbeat(context.Background(), "", nil); err != nil {
		t.Fatalf("SendHeartbeat empty URL: %v", err)
	}
	emptyDone := tracker.StartHeartbeatLoop(context.Background(), HeartbeatConfig{LifecycleURL: ""})
	<-emptyDone

	t.Setenv("CHE_AGENT_HEARTBEAT_TOKEN", "hb-tok-1")
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Che-Agent-Token") != "hb-tok-1" {
			http.Error(w, "missing hb token", http.StatusUnauthorized)
			return
		}
		http.Error(w, "temporary error", http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()
	if err := tracker.SendHeartbeat(context.Background(), failSrv.URL, nil); err == nil {
		t.Fatal("expected HTTP 503 error from SendHeartbeat")
	}
	hbCtx, hbCancel := context.WithCancel(context.Background())
	hbDone := tracker.StartHeartbeatLoop(hbCtx, HeartbeatConfig{
		LifecycleURL: failSrv.URL,
		Interval:     20 * time.Millisecond,
		Logger:       log.New(io.Discard, "", 0),
	})
	time.Sleep(35 * time.Millisecond)
	hbCancel()
	<-hbDone

	// 2. ScriptRunner DAG edge cases (non-blocking failure, timeout, Statuses(), cycle/dup/unknown errors)
	workDir := t.TempDir()
	runner := NewScriptRunner("", workDir)
	for _, badDAG := range [][]LifecycleScript{
		{{Name: "", Command: "true"}},
		{{Name: "dup", Command: "true"}, {Name: "dup", Command: "true"}},
		{{Name: "a", Command: "true", DependsOn: []string{"missing"}}},
		{{Name: "a", Command: "true", DependsOn: []string{"b"}}, {Name: "b", Command: "true", DependsOn: []string{"a"}}},
	} {
		if _, err := runner.RunDAG(context.Background(), badDAG); err == nil {
			t.Fatalf("expected DAG validation error for %+v", badDAG)
		}
	}
	res, err := runner.RunDAG(context.Background(), []LifecycleScript{
		{Name: "nonblocking-fail", Command: "exit 3", StartBlocksLogin: false, Timeout: 2 * time.Second},
		{Name: "after-fail", Command: "echo READY_OK", DependsOn: []string{"nonblocking-fail"}, StartBlocksLogin: true},
	})
	if err != nil || len(res) != 2 {
		t.Fatalf("expected non-blocking script failure to continue, got res=%+v err=%v", res, err)
	}
	statuses := runner.Statuses()
	if statuses["nonblocking-fail"].ExitCode != 3 || statuses["after-fail"].State != "succeeded" {
		t.Fatalf("unexpected Statuses(): %+v", statuses)
	}

	// 3. NewHTTPHandlerWithOptions all routes & 405 branches
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen probe: %v", err)
	}
	healthyPort := probeLn.Addr().(*net.TCPAddr).Port
	defer probeLn.Close()

	closedLn, _ := net.Listen("tcp", "127.0.0.1:0")
	unhealthyPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	h := NewHTTPHandlerWithOptions(tracker, runner, map[string]int{
		"ssh":  healthyPort,
		"dead": unhealthyPort,
	})
	for _, tc := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/activity/tick", http.StatusMethodNotAllowed},
		{http.MethodPost, "/activity/tick", http.StatusOK},
		{http.MethodHead, "/healthz", http.StatusOK},
		{http.MethodPost, "/healthz", http.StatusMethodNotAllowed},
		{http.MethodGet, "/activity/status", http.StatusOK},
		{http.MethodPost, "/activity/status", http.StatusMethodNotAllowed},
		{http.MethodGet, "/telemetry", http.StatusOK},
		{http.MethodPost, "/telemetry", http.StatusMethodNotAllowed},
		{http.MethodGet, "/scripts/status", http.StatusOK},
		{http.MethodPost, "/scripts/status", http.StatusMethodNotAllowed},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != tc.want {
			t.Fatalf("%s %s expected %d, got %d", tc.method, tc.path, tc.want, rec.Code)
		}
	}

	// Also verify nil runner on GET /scripts/status
	nilRunnerRec := httptest.NewRecorder()
	NewHTTPHandler(tracker).ServeHTTP(nilRunnerRec, httptest.NewRequest(http.MethodGet, "/scripts/status", nil))
	if nilRunnerRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on nil runner /scripts/status, got %d", nilRunnerRec.Code)
	}

	// 4. Monorepo bootstrap edge cases
	if err := BootstrapMonorepoWorkspace("", MonorepoProfile{}); err != nil {
		t.Fatalf("empty workDir BootstrapMonorepoWorkspace: %v", err)
	}
	if err := BootstrapMonorepoWorkspace(workDir, MonorepoProfile{}); err != nil {
		t.Fatalf("first BootstrapMonorepoWorkspace: %v", err)
	}
	// Second call hits existing non-symlink files cleanly
	if err := BootstrapMonorepoWorkspace(workDir, MonorepoProfile{}); err != nil {
		t.Fatalf("idempotent second BootstrapMonorepoWorkspace: %v", err)
	}
	notADir := filepath.Join(t.TempDir(), "regular-file")
	_ = os.WriteFile(notADir, []byte("x"), 0o600)
	if err := BootstrapMonorepoWorkspace(notADir, MonorepoProfile{}); err == nil {
		t.Fatal("expected error when workDir is a regular file")
	}
}

func TestAgent_SSHServerShellForceCommandHostKeyAndInternalHelpers(t *testing.T) {
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	caSigner, _ := ssh.NewSignerFromKey(caPriv)
	_, userPriv, _ := ed25519.GenerateKey(rand.Reader)
	userSigner, _ := ssh.NewSignerFromKey(userPriv)

	if _, err := NewSSHServer(SSHServerConfig{}); err == nil {
		t.Fatal("expected error when CAPublicKey is nil")
	}
	if _, err := NewSSHServer(SSHServerConfig{CAPublicKey: caSigner.PublicKey()}); err == nil {
		t.Fatal("expected error when OwnerUPN is empty")
	}

	// Host key persistence & reload
	hostKeyFile := filepath.Join(t.TempDir(), "keys", "ssh_host_ed25519_key")
	s1, err := loadOrGenerateHostSigner(hostKeyFile)
	if err != nil {
		t.Fatalf("loadOrGenerateHostSigner generate: %v", err)
	}
	s2, err := loadOrGenerateHostSigner(hostKeyFile)
	if err != nil || !bytes.Equal(s1.PublicKey().Marshal(), s2.PublicKey().Marshal()) {
		t.Fatalf("expected persisted host key reloaded identically: err=%v", err)
	}
	badHostKey := filepath.Join(t.TempDir(), "bad_host")
	_ = os.WriteFile(badHostKey, []byte("corrupt"), 0o600)
	if _, err := loadOrGenerateHostSigner(badHostKey); err == nil {
		t.Fatal("expected error on corrupt host key file")
	}

	// Helper unit checks: isAllowedSSHEnv, mergeEnv, hasCertExtension, findSFTPServer, resolveDirectTCPIPTarget
	if !isAllowedSSHEnv("TERM", "xterm-256color") || !isAllowedSSHEnv("LC_CTYPE", "en_US.UTF-8") {
		t.Fatal("expected TERM and LC_CTYPE allowed")
	}
	for _, bad := range [][2]string{
		{"", "1"},
		{"OPENAI_API_KEY", "sk-123"},
		{"LC_bad", "C"},
		{"TERM", "bad\nval"},
		{"TERM", strings.Repeat("a", 300)},
	} {
		if isAllowedSSHEnv(bad[0], bad[1]) {
			t.Fatalf("expected SSH env %q=%q rejected", bad[0], bad[1])
		}
	}
	merged := mergeEnv([]string{"A=1"}, map[string]string{"TERM": "xterm"})
	if len(merged) != 2 {
		t.Fatalf("unexpected mergeEnv: %v", merged)
	}
	if !hasCertExtension(nil, "permit-pty") {
		t.Fatal("expected nil perms hasCertExtension fallback true")
	}
	_ = findSFTPServer()

	if ip, err := resolveDirectTCPIPTarget(context.Background(), "localhost", false, time.Second); err != nil || ip != "127.0.0.1" {
		t.Fatalf("expected localhost -> 127.0.0.1, got %q (%v)", ip, err)
	}
	if ip, err := resolveDirectTCPIPTarget(context.Background(), "[::1]", false, time.Second); err != nil || ip != "::1" {
		t.Fatalf("expected [::1] -> ::1, got %q (%v)", ip, err)
	}
	for _, denied := range []string{"", "169.254.169.254", "10.20.30.40", "example.internal"} {
		if _, err := resolveDirectTCPIPTarget(context.Background(), denied, false, 200*time.Millisecond); err == nil {
			t.Fatalf("expected direct-tcpip target %q denied", denied)
		}
	}
	if ip, err := resolveDirectTCPIPTarget(context.Background(), "10.20.30.40", true, time.Second); err != nil || ip != "10.20.30.40" {
		t.Fatalf("expected 10.20.30.40 allowed when allowNonLoopback=true, got %q (%v)", ip, err)
	}

	// Live SSHServer: HostPublicKey, interactive Shell, PTY, WindowChange, env filtering, global requests, unknown channel, force-command, ListenAndServe!
	tracker := NewActivityTracker("ws-ssh", "alice-che", "alice@corp.internal")
	srv, err := NewSSHServer(SSHServerConfig{
		ListenAddr:   "127.0.0.1:0",
		CAPublicKey:  caSigner.PublicKey(),
		OwnerUPN:     "alice@corp.internal",
		HostKeyPath:  hostKeyFile,
		DefaultShell: "/bin/sh",
		WorkDir:      t.TempDir(),
		Tracker:      tracker,
		Logger:       log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewSSHServer: %v", err)
	}
	if srv.HostPublicKey() == nil {
		t.Fatal("expected non-nil HostPublicKey()")
	}

	ctx, cancel := context.WithCancel(context.Background())
	addr, err := srv.Start(ctx)
	if err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer func() {
		cancel()
		_ = srv.Close()
		srv.Wait()
	}()

	// 1. Standard cert with permit-pty: test global requests, unknown channel, env, pty-req, window-change, interactive shell, and unknown subsystem
	stdCert := signInternalTestCert(t, caSigner, userSigner, "alice@corp.internal", nil, map[string]string{
		"permit-pty":             "",
		"permit-port-forwarding": "",
	})
	client, err := ssh.Dial("tcp", addr.String(), &ssh.ClientConfig{
		User:            "dev",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(stdCert)},
		HostKeyCallback: ssh.FixedHostKey(srv.HostPublicKey()),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.Dial standard cert: %v", err)
	}
	defer client.Close()

	if ok, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err != nil || !ok {
		t.Fatalf("expected keepalive@openssh.com reply true, got ok=%v err=%v", ok, err)
	}
	if ok, _, _ := client.SendRequest("unknown-global-req", true, nil); ok {
		t.Fatal("expected unknown global request reply false")
	}
	if _, _, err := client.OpenChannel("x11", nil); err == nil {
		t.Fatal("expected unknown channel type x11 to be rejected")
	}

	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	if err := sess.Setenv("TERM", "xterm-256color"); err != nil {
		t.Fatalf("Setenv TERM: %v", err)
	}
	if err := sess.Setenv("OPENAI_API_KEY", "sk-blocked"); err == nil {
		t.Fatal("expected forbidden OPENAI_API_KEY env rejected")
	}
	if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("RequestPty: %v", err)
	}
	_ = sess.WindowChange(40, 120)
	stdin, _ := sess.StdinPipe()
	var shellOut bytes.Buffer
	sess.Stdout = &shellOut
	if err := sess.Shell(); err != nil {
		t.Fatalf("sess.Shell: %v", err)
	}
	_, _ = io.WriteString(stdin, "echo INTERACTIVE_SHELL_OK\nexit 0\n")
	_ = stdin.Close()
	if err := sess.Wait(); err != nil || !strings.Contains(shellOut.String(), "INTERACTIVE_SHELL_OK") {
		t.Fatalf("interactive shell failed: err=%v out=%q", err, shellOut.String())
	}
	_ = sess.Close()

	subSess, _ := client.NewSession()
	if err := subSess.RequestSubsystem("unknown-subsys"); err == nil {
		t.Fatal("expected unknown subsystem rejected")
	}
	_ = subSess.Close()

	// 2. Certificate with CriticalOptions["force-command"] overrides both exec and shell!
	forcedCert := signInternalTestCert(t, caSigner, userSigner, "alice@corp.internal", map[string]string{
		"force-command": "echo FORCED_CMD_RAN",
	}, map[string]string{})
	fClient, err := ssh.Dial("tcp", addr.String(), &ssh.ClientConfig{
		User:            "dev",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(forcedCert)},
		HostKeyCallback: ssh.FixedHostKey(srv.HostPublicKey()),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.Dial forced cert: %v", err)
	}
	defer fClient.Close()

	fSess, _ := fClient.NewSession()
	// Also verify RequestPty is denied when permit-pty extension is absent while Extensions is non-empty (che-principal stamped)
	if err := fSess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err == nil {
		t.Fatal("expected RequestPty denied without permit-pty extension")
	}
	out, err := fSess.CombinedOutput("echo USER_ATTEMPTED_CMD")
	if err != nil || strings.TrimSpace(string(out)) != "FORCED_CMD_RAN" {
		t.Fatalf("expected force-command output FORCED_CMD_RAN, got %q (err=%v)", string(out), err)
	}
	_ = fSess.Close()

	fShellSess, _ := fClient.NewSession()
	var fShellOut bytes.Buffer
	fShellSess.Stdout = &fShellOut
	if err := fShellSess.Shell(); err != nil {
		t.Fatalf("forced Shell(): %v", err)
	}
	if err := fShellSess.Wait(); err != nil || strings.TrimSpace(fShellOut.String()) != "FORCED_CMD_RAN" {
		t.Fatalf("expected forced Shell() to run FORCED_CMD_RAN, got %q (%v)", fShellOut.String(), err)
	}
	_ = fShellSess.Close()

	// 3. ListenAndServe exits cleanly when context is cancelled, and Start after Close errors
	lsSrv, _ := NewSSHServer(SSHServerConfig{
		ListenAddr:  "127.0.0.1:0",
		CAPublicKey: caSigner.PublicKey(),
		OwnerUPN:    "alice@corp.internal",
		Logger:      log.New(io.Discard, "", 0),
	})
	lsCtx, lsCancel := context.WithCancel(context.Background())
	lsErr := make(chan error, 1)
	go func() {
		lsErr <- lsSrv.ListenAndServe(lsCtx)
	}()
	time.Sleep(25 * time.Millisecond)
	lsCancel()
	if err := <-lsErr; err != nil {
		t.Fatalf("ListenAndServe: %v", err)
	}
	if _, err := lsSrv.Start(context.Background()); err == nil {
		t.Fatal("expected Start on closed server to fail")
	}
}
