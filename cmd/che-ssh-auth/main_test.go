// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/elazzi/che-microk8s-extensions/pkg/sshca"
)

func TestCLI_LoginConfigSSHAndURI(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	now := time.Now().UTC()
	ca, err := sshca.NewCA(sshca.CAConfig{
		AutoGenerate: true,
		DefaultTTL:   8 * time.Hour,
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	verifier, err := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{
		Issuer:   "https://login.microsoftonline.com/tenant/v2.0",
		Audience: "che-cli",
		StaticKeys: map[string]*rsa.PublicKey{
			"k1": &rsaKey.PublicKey,
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewOIDCVerifier: %v", err)
	}
	srv, err := sshca.NewServer(sshca.ServerConfig{
		CA:       ca,
		Verifier: verifier,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// Build a signed test RS256 JWT.
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "k1"})
	pay, _ := json.Marshal(map[string]any{
		"iss":                "https://login.microsoftonline.com/tenant/v2.0",
		"aud":                "che-cli",
		"exp":                now.Add(time.Hour).Unix(),
		"preferred_username": "alice@corp.example",
		"oid":                "oid-alice",
	})
	signingInput := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign JWT: %v", err)
	}
	jwtTok := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "che_ed25519")
	sshCfgPath := filepath.Join(tmpDir, "config")

	// 1. Test `login`
	var out, errBuf bytes.Buffer
	if err := run([]string{
		"login",
		"--ca-url", ts.URL,
		"--token", jwtTok,
		"--key", keyPath,
	}, &out, &errBuf); err != nil {
		t.Fatalf("login failed: %v (stderr=%s)", err, errBuf.String())
	}

	certBytes, err := os.ReadFile(keyPath + "-cert.pub")
	if err != nil {
		t.Fatalf("read cert file: %v", err)
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey(certBytes)
	if err != nil {
		t.Fatalf("parse cert file: %v", err)
	}
	if _, ok := parsed.(*ssh.Certificate); !ok {
		t.Fatalf("expected *ssh.Certificate in cert file, got %T", parsed)
	}

	// 2. Test `config-ssh` idempotency
	if err := os.WriteFile(sshCfgPath, []byte("Host personal\n  HostName 192.0.2.1\n"), 0o600); err != nil {
		t.Fatalf("seed ssh config: %v", err)
	}

	out.Reset()
	if err := run([]string{
		"config-ssh",
		"--workspace", "java-api",
		"--host", "10.220.42.17",
		"--port", "2222",
		"--user", "dev",
		"--key", keyPath,
		"--ssh-config", sshCfgPath,
	}, &out, &errBuf); err != nil {
		t.Fatalf("config-ssh #1 failed: %v", err)
	}

	// Update host IP idempotently — must replace block in-place without duplication.
	out.Reset()
	if err := run([]string{
		"config-ssh",
		"--workspace", "java-api",
		"--host", "10.220.42.99",
		"--port", "2222",
		"--user", "dev",
		"--key", keyPath,
		"--ssh-config", sshCfgPath,
	}, &out, &errBuf); err != nil {
		t.Fatalf("config-ssh #2 failed: %v", err)
	}

	cfgData, err := os.ReadFile(sshCfgPath)
	if err != nil {
		t.Fatalf("read ssh config: %v", err)
	}
	cfgText := string(cfgData)
	if !strings.Contains(cfgText, "Host personal") {
		t.Fatalf("existing user Host block was lost:\n%s", cfgText)
	}
	if strings.Count(cfgText, "Host che.java-api") != 1 {
		t.Fatalf("expected exactly 1 Host che.java-api block, got:\n%s", cfgText)
	}
	if !strings.Contains(cfgText, "HostName 10.220.42.99") || strings.Contains(cfgText, "10.220.42.17") {
		t.Fatalf("expected HostName updated to 10.220.42.99:\n%s", cfgText)
	}
	if !strings.Contains(cfgText, "IdentitiesOnly yes") {
		t.Fatalf("missing IdentitiesOnly yes:\n%s", cfgText)
	}

	// 3. Test `uri`
	out.Reset()
	if err := run([]string{
		"uri",
		"--workspace", "java-api",
		"--host", "10.220.42.99",
		"--port", "2222",
		"--folder", "/projects",
	}, &out, &errBuf); err != nil {
		t.Fatalf("uri failed: %v", err)
	}
	wantURI := "vscode://vscode-remote/ssh-remote+che.java-api/projects"
	if strings.TrimSpace(out.String()) != wantURI {
		t.Fatalf("uri=%q, want %q", strings.TrimSpace(out.String()), wantURI)
	}
}

func TestCLI_DoctorCanonicalAndAliasFlags(t *testing.T) {
	caSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer caSrv.Close()

	relaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer relaySrv.Close()

	now := time.Now().UTC()
	ca, err := sshca.NewCA(sshca.CAConfig{AutoGenerate: true, DefaultTTL: 8 * time.Hour, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	verifier, _ := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{
		Issuer:     "https://login.microsoftonline.com/tenant/v2.0",
		Audience:   "che-cli",
		StaticKeys: map[string]*rsa.PublicKey{"k1": &rsaKey.PublicKey},
		Now:        func() time.Time { return now },
	})
	caAuthSrv, err := sshca.NewServer(sshca.ServerConfig{CA: ca, Verifier: verifier})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	tsAuth := httptest.NewServer(caAuthSrv)
	defer tsAuth.Close()

	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "k1"})
	pay, _ := json.Marshal(map[string]any{
		"iss":                "https://login.microsoftonline.com/tenant/v2.0",
		"aud":                "che-cli",
		"exp":                now.Add(time.Hour).Unix(),
		"preferred_username": "alice@corp.example",
		"oid":                "oid-alice",
	})
	signingInput := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
	digest := sha256.Sum256([]byte(signingInput))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
	jwtTok := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "che_ed25519")
	certFile := keyPath + "-cert.pub"
	sshCfgPath := filepath.Join(tmpDir, "config")
	if err := os.WriteFile(sshCfgPath, []byte("Host che.*\n  User che\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if err := run([]string{"login", "--ca-url", tsAuth.URL, "--token", jwtTok, "--key", keyPath}, &out, &errBuf); err != nil {
		t.Fatalf("login failed: %v", err)
	}

	for _, tc := range []struct {
		name string
		args []string
	}{
		{
			name: "canonical flags",
			args: []string{"doctor", "--relay-url", relaySrv.URL, "--ca-url", caSrv.URL, "--cert-file", certFile, "--ssh-config", sshCfgPath},
		},
		{
			name: "alias flags",
			args: []string{"doctor", "--lifecycle-url", relaySrv.URL, "--ca-url", caSrv.URL, "--key", keyPath, "--ssh-config", sshCfgPath},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out.Reset()
			errBuf.Reset()
			if err := run(tc.args, &out, &errBuf); err != nil {
				t.Fatalf("doctor (%s) failed: %v\nstdout=%s\nstderr=%s", tc.name, err, out.String(), errBuf.String())
			}
			got := out.String()
			for _, check := range []string{"ssh_config", "ssh_cert", "ssh_ca", "ssh_relay"} {
				if !strings.Contains(got, check) || !strings.Contains(got, "[OK  ]") {
					t.Fatalf("doctor (%s) missing [OK  ] for %s in:\n%s", tc.name, check, got)
				}
			}
		})
	}
}

func TestPrepareWorkspaceKnownHostsFile_RotatesStaleAndPreservesBurst(t *testing.T) {
	home := t.TempDir()
	now := time.Now()

	prepareWorkspaceKnownHostsFile(home, "test2-426267-java-api", now)
	hostsDir := filepath.Join(home, ".ssh", "che_hosts")
	if st, err := os.Stat(hostsDir); err != nil || !st.IsDir() {
		t.Fatalf("expected %s directory to exist: %v", hostsDir, err)
	}

	khFile := filepath.Join(hostsDir, "che.test2-426267-java-api")
	if err := os.WriteFile(khFile, []byte("che.test2-426267-java-api ssh-ed25519 AAAA...\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Parallel burst connection 500ms later must preserve the fresh host key file.
	prepareWorkspaceKnownHostsFile(home, "test2-426267-java-api", now.Add(500*time.Millisecond))
	if _, err := os.Stat(khFile); err != nil {
		t.Fatalf("expected burst connection to keep fresh known_hosts file: %v", err)
	}

	// Connection >5s later must unlink stale host key so recreated workspaces never hit MitmPortForwardingDisabled.
	prepareWorkspaceKnownHostsFile(home, "test2-426267-java-api", now.Add(10*time.Second))
	if _, err := os.Stat(khFile); !os.IsNotExist(err) {
		t.Fatalf("expected stale per-workspace known_hosts file to be removed, err=%v", err)
	}
}
