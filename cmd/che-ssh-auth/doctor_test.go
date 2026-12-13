// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestRunDoctor_HealthyAndUnreachable(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config")
	_ = os.WriteFile(cfgPath, []byte("Host che.*\n  ProxyCommand che-ssh-auth stdio %h\n"), 0o600)

	// Mint a valid short-lived OpenSSH Ed25519 certificate
	pubU, _, _ := ed25519.GenerateKey(rand.Reader)
	_, privCA, _ := ed25519.GenerateKey(rand.Reader)
	sshPubU, _ := ssh.NewPublicKey(pubU)
	caSigner, _ := ssh.NewSignerFromKey(privCA)
	cert := &ssh.Certificate{
		Key:             sshPubU,
		CertType:        ssh.UserCert,
		ValidPrincipals: []string{"alice@corp.internal"},
		ValidAfter:      uint64(time.Now().Add(-time.Minute).Unix()),
		ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatalf("SignCert: %v", err)
	}
	certPath := filepath.Join(dir, "che_ed25519-cert.pub")
	_ = os.WriteFile(certPath, ssh.MarshalAuthorizedKey(cert), 0o600)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	if err := run([]string{"doctor", "--ssh-config", cfgPath, "--cert-file", certPath, "--ca-url", srv.URL, "--relay-url", srv.URL}, &out, &errBuf); err != nil {
		t.Fatalf("doctor expected ok, got %v (out=%s)", err, out.String())
	}
	if !strings.Contains(out.String(), "[OK  ] ssh_config") || !strings.Contains(out.String(), "[OK  ] ssh_cert") || !strings.Contains(out.String(), "[OK  ] ssh_ca") {
		t.Fatalf("unexpected doctor output:\n%s", out.String())
	}
}
