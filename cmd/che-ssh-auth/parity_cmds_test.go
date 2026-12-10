// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/elazzi/che-microk8s-extensions/pkg/agent"
	"github.com/elazzi/che-microk8s-extensions/pkg/sshca"
)

func TestCLI_StatAndPortForwardOverEntraCertSSH(t *testing.T) {
	// 1. Test `che-ssh-auth stat` against live che-agent HTTP handler
	tracker := agent.NewActivityTracker("ws-stat", "alice-che", "alice@corp.example")
	agentHTTP := httptest.NewServer(agent.NewHTTPHandlerWithOptions(tracker, nil, nil))
	defer agentHTTP.Close()

	var statOut, statErr bytes.Buffer
	if err := run([]string{"stat", "--agent-url", agentHTTP.URL}, &statOut, &statErr); err != nil {
		t.Fatalf("stat failed: %v (stderr=%s)", err, statErr.String())
	}
	if !strings.Contains(statOut.String(), "alice-che/ws-stat") || !strings.Contains(statOut.String(), "CPUs") {
		t.Fatalf("unexpected stat output:\n%s", statOut.String())
	}

	// 2. Test `che-ssh-auth port-forward` through a live Entra-cert che-agent SSH server
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "FORWARDED_PONG")
	}))
	defer backend.Close()
	bu, _ := url.Parse(backend.URL)

	ca, err := sshca.NewCA(sshca.CAConfig{DefaultTTL: time.Hour})
	if err != nil {
		t.Fatalf("new CA: %v", err)
	}

	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "che_ed25519")
	pubLine, err := ensureEd25519Keypair(keyPath)
	if err != nil {
		t.Fatalf("ensure keypair: %v", err)
	}
	userPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pubLine))
	if err != nil {
		t.Fatalf("parse user pubkey: %v", err)
	}
	signed, err := ca.SignUserCert(&sshca.Claims{PreferredUsername: "alice@corp.example"}, userPub, time.Hour)
	if err != nil {
		t.Fatalf("sign user key: %v", err)
	}
	if err := writePrivateFile(keyPath+"-cert.pub", []byte(signed.Certificate+"\n"), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}

	sshSrv, err := agent.NewSSHServer(agent.SSHServerConfig{
		ListenAddr:  "127.0.0.1:0",
		CAPublicKey: ca.PublicKey(),
		OwnerUPN:    "alice@corp.example",
		Tracker:     tracker,
	})
	if err != nil {
		t.Fatalf("new ssh server: %v", err)
	}

	srvCtx, cancelSrv := context.WithCancel(context.Background())
	boundAddr, err := sshSrv.Start(srvCtx)
	if err != nil {
		cancelSrv()
		t.Fatalf("start ssh server: %v", err)
	}
	defer func() {
		cancelSrv()
		_ = sshSrv.Close()
		sshSrv.Wait()
	}()
	sshHost, sshPort, _ := net.SplitHostPort(boundAddr.String())

	// Pick a free local port
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick free port: %v", err)
	}
	localPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	pfCtx, cancelPF := context.WithCancel(context.Background())
	defer cancelPF()
	var pfOut, pfErr bytes.Buffer
	pfDone := make(chan error, 1)
	go func() {
		pfDone <- runPortForwardContext(pfCtx, []string{
			"--host", sshHost,
			"--port", sshPort,
			"--user", "dev",
			"--key", keyPath,
			"-L", fmt.Sprintf("%d:%s:%s", localPort, bu.Hostname(), bu.Port()),
		}, &pfOut, &pfErr)
	}()

	// Poll the forwarded local port until backend replies
	var body string
	for i := 0; i < 40; i++ {
		resp, err := http.Get("http://127.0.0.1:" + strconv.Itoa(localPort))
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			body = string(b)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancelPF()
	if err := <-pfDone; err != nil {
		t.Fatalf("port-forward exited with error: %v (stderr=%s)", err, pfErr.String())
	}
	if body != "FORWARDED_PONG" {
		t.Fatalf("expected FORWARDED_PONG through SSH port-forward, got %q (stdout=%s stderr=%s)", body, pfOut.String(), pfErr.String())
	}
}
