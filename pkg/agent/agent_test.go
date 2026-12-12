// SPDX-License-Identifier: EPL-2.0

package agent_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/elazzi/che-microk8s-extensions/pkg/agent"
	"github.com/elazzi/che-microk8s-extensions/pkg/sshca"
)

func generateUserSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 user key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	return signer
}

func makeCertSigner(t *testing.T, ca *sshca.CA, userSigner ssh.Signer, upn string, ttl time.Duration) ssh.Signer {
	t.Helper()
	res, err := ca.SignUserCert(&sshca.Claims{
		PreferredUsername: upn,
		OID:               "oid-" + upn,
		Groups:            []string{"sg-devs"},
	}, userSigner.PublicKey(), ttl)
	if err != nil {
		t.Fatalf("SignUserCert(%s): %v", upn, err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(res.Certificate))
	if err != nil {
		t.Fatalf("ParseAuthorizedKey cert: %v", err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		t.Fatalf("expected *ssh.Certificate, got %T", pub)
	}
	certSigner, err := ssh.NewCertSigner(cert, userSigner)
	if err != nil {
		t.Fatalf("NewCertSigner: %v", err)
	}
	return certSigner
}

func TestAgentEndToEnd_SSHAuthExecDirectTCPIPAndActivity(t *testing.T) {
	now := time.Now().UTC()

	ca, err := sshca.NewCA(sshca.CAConfig{
		AutoGenerate:          true,
		DefaultTTL:            time.Hour,
		MaxTTL:                8 * time.Hour,
		ExtraPrincipals:       []string{"dev"},
		IncludeGroupsMetadata: true,
		Now:                   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}

	// Mock che-lifecycle-controller receiving POST /v1/activity heartbeats.
	var (
		hbMu       sync.Mutex
		heartbeats []agent.ActivitySnapshot
	)
	lifecycleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/activity" || r.Method != http.MethodPost {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		var snap agent.ActivitySnapshot
		if err := json.NewDecoder(r.Body).Decode(&snap); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		hbMu.Lock()
		heartbeats = append(heartbeats, snap)
		hbMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer lifecycleSrv.Close()

	tracker := agent.NewActivityTracker("dev-ws-1", "alice-che", "alice@corp.example")

	// Start local HTTP /activity/tick + /healthz handler.
	agentHTTP := httptest.NewServer(agent.NewHTTPHandler(tracker))
	defer agentHTTP.Close()

	// Start live che-agent SSH server on loopback ephemeral port.
	sshSrv, err := agent.NewSSHServer(agent.SSHServerConfig{
		ListenAddr:      "127.0.0.1:0",
		CAPublicKey:     ca.PublicKey(),
		OwnerUPN:        "alice@corp.example",
		AdminPrincipals: []string{"breakglass@corp.example"},
		DefaultShell:    "/bin/sh",
		WorkDir:         t.TempDir(),
		Tracker:         tracker,
		Clock:           func() time.Time { return now },
		Logger:          log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewSSHServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sshAddr, err := sshSrv.Start(ctx)
	if err != nil {
		t.Fatalf("sshSrv.Start: %v", err)
	}
	defer func() {
		cancel()
		_ = sshSrv.Close()
		sshSrv.Wait()
	}()

	// 1. REJECT unsigned raw key.
	unsignedSigner := generateUserSigner(t)
	if _, err := ssh.Dial("tcp", sshAddr.String(), &ssh.ClientConfig{
		User:            "dev",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(unsignedSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}); err == nil {
		t.Fatalf("expected unsigned SSH key to be rejected, but dial succeeded")
	}

	// 2. REJECT wrong-owner cert (signed by SAME trusted CA with ValidPrincipals=["bob@corp.example", "dev"]).
	bobSigner := generateUserSigner(t)
	bobCertSigner := makeCertSigner(t, ca, bobSigner, "bob@corp.example", time.Hour)
	if _, err := ssh.Dial("tcp", sshAddr.String(), &ssh.ClientConfig{
		User:            "dev",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(bobCertSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}); err == nil {
		t.Fatalf("expected wrong-owner SSH cert to be rejected, but dial succeeded")
	}

	// 3. ACCEPT valid owner cert (connecting as ssh user "dev").
	aliceSigner := generateUserSigner(t)
	aliceCertSigner := makeCertSigner(t, ca, aliceSigner, "alice@corp.example", time.Hour)
	client, err := ssh.Dial("tcp", sshAddr.String(), &ssh.ClientConfig{
		User:            "dev",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(aliceCertSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("valid owner cert dial failed: %v", err)
	}
	defer client.Close()

	// 5. Real SSH exec test.
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	out, err := sess.CombinedOutput("printf 'hello-che-agent-exec'")
	sess.Close()
	if err != nil {
		t.Fatalf("SSH exec failed: %v (output=%q)", err, string(out))
	}
	if string(out) != "hello-che-agent-exec" {
		t.Fatalf("SSH exec output=%q, want %q", string(out), "hello-che-agent-exec")
	}

	// 6. Real SSH interactive shell test.
	shellSess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession for shell: %v", err)
	}
	shellSess.Stdin = strings.NewReader("echo shell-ok\nexit 0\n")
	var shellOut bytes.Buffer
	shellSess.Stdout = &shellOut
	if err := shellSess.Shell(); err != nil {
		t.Fatalf("shellSess.Shell: %v", err)
	}
	if err := shellSess.Wait(); err != nil {
		t.Fatalf("shellSess.Wait: %v", err)
	}
	shellSess.Close()
	if !strings.Contains(shellOut.String(), "shell-ok") {
		t.Fatalf("shell output=%q, want substring 'shell-ok'", shellOut.String())
	}

	// 7. Real TCP tunneling over direct-tcpip (required for Native Windows VS Code Remote-SSH).
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo server: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	tunnelConn, err := client.Dial("tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("direct-tcpip Dial failed: %v", err)
	}
	msg := "vscode-remote-ssh-tunnel-payload"
	if _, err := tunnelConn.Write([]byte(msg)); err != nil {
		t.Fatalf("tunnel write: %v", err)
	}
	reply := make([]byte, len(msg))
	if _, err := io.ReadFull(tunnelConn, reply); err != nil {
		t.Fatalf("tunnel read: %v", err)
	}
	_ = tunnelConn.Close()
	if string(reply) != msg {
		t.Fatalf("direct-tcpip echo=%q, want %q", string(reply), msg)
	}

	// 8. Break-glass admin principal accepted.
	adminSigner := generateUserSigner(t)
	adminCertSigner := makeCertSigner(t, ca, adminSigner, "breakglass@corp.example", time.Hour)
	adminClient, err := ssh.Dial("tcp", sshAddr.String(), &ssh.ClientConfig{
		User:            "dev",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(adminCertSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("break-glass admin cert dial failed: %v", err)
	}
	_ = adminClient.Close()

	// 9. Local HTTP /activity/tick (che-code compatibility) + /healthz.
	tickResp, err := http.Post(agentHTTP.URL+"/activity/tick", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /activity/tick: %v", err)
	}
	tickResp.Body.Close()
	if tickResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /activity/tick status=%d, want 200", tickResp.StatusCode)
	}

	healthResp, err := http.Get(agentHTTP.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz status=%d, want 200", healthResp.StatusCode)
	}

	// 10. Push activity heartbeats to che-lifecycle-controller.
	hbCtx, hbCancel := context.WithCancel(context.Background())
	hbDone := tracker.StartHeartbeatLoop(hbCtx, agent.HeartbeatConfig{
		LifecycleURL: lifecycleSrv.URL,
		Interval:     25 * time.Millisecond,
		Logger:       log.New(io.Discard, "", 0),
	})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		hbMu.Lock()
		count := len(heartbeats)
		hbMu.Unlock()
		if count >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	hbCancel()
	<-hbDone

	hbMu.Lock()
	defer hbMu.Unlock()
	if len(heartbeats) < 1 {
		t.Fatalf("expected at least 1 heartbeat sent to lifecycle controller, got 0")
	}
	lastHB := heartbeats[len(heartbeats)-1]
	if lastHB.Workspace != "dev-ws-1" || lastHB.Namespace != "alice-che" || lastHB.Owner != "alice@corp.example" {
		t.Fatalf("unexpected heartbeat identity: %+v", lastHB)
	}
	if lastHB.SourceCounts[string(agent.SourceSSHExec)] == 0 {
		t.Fatalf("expected ssh_exec activity count > 0, got %+v", lastHB.SourceCounts)
	}
	if lastHB.SourceCounts[string(agent.SourceSSHShell)] == 0 {
		t.Fatalf("expected ssh_shell activity count > 0, got %+v", lastHB.SourceCounts)
	}
	if lastHB.SourceCounts[string(agent.SourceSSHPortForward)] == 0 {
		t.Fatalf("expected ssh_port_forward activity count > 0, got %+v", lastHB.SourceCounts)
	}
	if lastHB.SourceCounts[string(agent.SourceCheCodeTick)] == 0 {
		t.Fatalf("expected che_code_tick activity count > 0, got %+v", lastHB.SourceCounts)
	}
}

func TestAgentRejectsExpiredOwnerCert(t *testing.T) {
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caSigner, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}

	baseTime := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

	ca, err := sshca.NewCAFromSigner(caSigner, sshca.CAConfig{
		DefaultTTL: 10 * time.Minute,
		Now:        func() time.Time { return baseTime },
	})
	if err != nil {
		t.Fatalf("NewCAFromSigner: %v", err)
	}

	userSigner := generateUserSigner(t)
	certSigner := makeCertSigner(t, ca, userSigner, "alice@corp.example", 10*time.Minute)

	// Configure SSH server clock 1 hour AFTER certificate expiry.
	sshSrv, err := agent.NewSSHServer(agent.SSHServerConfig{
		ListenAddr:  "127.0.0.1:0",
		CAPublicKey: ca.PublicKey(),
		OwnerUPN:    "alice@corp.example",
		Clock:       func() time.Time { return baseTime.Add(time.Hour) },
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewSSHServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := sshSrv.Start(ctx)
	if err != nil {
		t.Fatalf("sshSrv.Start: %v", err)
	}
	defer func() {
		cancel()
		_ = sshSrv.Close()
		sshSrv.Wait()
	}()

	if _, err := ssh.Dial("tcp", addr.String(), &ssh.ClientConfig{
		User:            "dev",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}); err == nil {
		t.Fatalf("expected expired owner cert to be rejected, but dial succeeded")
	}
}

func TestAgentSecurity_CriticalOptionsEnvAllowlistAndLoopbackOnlyForward(t *testing.T) {
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caSigner, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}

	sshSrv, err := agent.NewSSHServer(agent.SSHServerConfig{
		ListenAddr:   "127.0.0.1:0",
		CAPublicKey:  caSigner.PublicKey(),
		OwnerUPN:     "alice@corp.example",
		DefaultShell: "/bin/sh",
		WorkDir:      t.TempDir(),
		Logger:       log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewSSHServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := sshSrv.Start(ctx)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		cancel()
		_ = sshSrv.Close()
		sshSrv.Wait()
	}()

	signCustomCert := func(critOpts map[string]string) ssh.Signer {
		userSigner := generateUserSigner(t)
		now := time.Now().UTC()
		cert := &ssh.Certificate{
			Key:             userSigner.PublicKey(),
			Serial:          99,
			CertType:        ssh.UserCert,
			KeyId:           "alice@corp.example",
			ValidPrincipals: []string{"alice@corp.example"},
			ValidAfter:      uint64(now.Add(-time.Minute).Unix()),
			ValidBefore:     uint64(now.Add(time.Hour).Unix()),
			Permissions: ssh.Permissions{
				CriticalOptions: critOpts,
				Extensions: map[string]string{
					"permit-pty":             "",
					"permit-port-forwarding": "",
				},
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

	// 1. CriticalOptions["source-address"] mismatch MUST be rejected via checker.Authenticate!
	wrongSrcCert := signCustomCert(map[string]string{"source-address": "10.99.99.99/32"})
	if _, err := ssh.Dial("tcp", addr.String(), &ssh.ClientConfig{
		User:            "dev",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(wrongSrcCert)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         2 * time.Second,
	}); err == nil {
		t.Fatal("expected source-address mismatch certificate to be rejected")
	}

	// 2. CriticalOptions["force-command"] MUST override requested exec command!
	forcedCert := signCustomCert(map[string]string{
		"source-address": "127.0.0.1/32",
		"force-command":  "printf FORCED_ONLY",
	})
	forcedClient, err := ssh.Dial("tcp", addr.String(), &ssh.ClientConfig{
		User:            "dev",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(forcedCert)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         2 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial with matching source-address + force-command failed: %v", err)
	}
	sess, _ := forcedClient.NewSession()
	out, err := sess.CombinedOutput("printf CLIENT_BYPASS")
	_ = sess.Close()
	_ = forcedClient.Close()
	if err != nil || string(out) != "FORCED_ONLY" {
		t.Fatalf("expected force-command output FORCED_ONLY, got %q (err=%v)", string(out), err)
	}

	// 3. SSH env allowlist & non-loopback direct-tcpip block
	stdCert := signCustomCert(nil)
	stdClient, err := ssh.Dial("tcp", addr.String(), &ssh.ClientConfig{
		User:            "dev",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(stdCert)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         2 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial stdCert: %v", err)
	}
	defer stdClient.Close()

	envSess, _ := stdClient.NewSession()
	if err := envSess.Setenv("OPENAI_API_KEY", "sk-illegal"); err == nil {
		t.Fatal("expected Setenv(OPENAI_API_KEY) to be rejected by SSH env allowlist")
	}
	if err := envSess.Setenv("NO_PROXY", "*"); err == nil {
		t.Fatal("expected Setenv(NO_PROXY) to be rejected by SSH env allowlist")
	}
	if err := envSess.Setenv("LC_CTYPE", "C.UTF-8"); err != nil {
		t.Fatalf("expected Setenv(LC_CTYPE) allowed, got %v", err)
	}
	_ = envSess.Close()

	if _, err := stdClient.Dial("tcp", "169.254.169.254:80"); err == nil {
		t.Fatal("expected direct-tcpip to Cloud IMDS 169.254.169.254:80 to be blocked")
	}
	if _, err := stdClient.Dial("tcp", "10.0.0.5:22"); err == nil {
		t.Fatal("expected direct-tcpip to non-loopback 10.0.0.5:22 to be blocked by default")
	}
}
