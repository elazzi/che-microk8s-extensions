// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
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

func writeSelfSignedCert(t *testing.T, dir string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("x509.MarshalECPrivateKey: %v", err)
	}
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	return certPath, keyPath
}

func TestHelpersAndParseConfig(t *testing.T) {
	t.Setenv("TEST_CA_STR", " val ")
	if got := envOrDefault("TEST_CA_STR", "fb"); got != "val" {
		t.Fatalf("envOrDefault = %q", got)
	}
	t.Setenv("TEST_CA_STR", "")
	if got := envOrDefault("TEST_CA_STR", "fb"); got != "fb" {
		t.Fatalf("envOrDefault fallback = %q", got)
	}

	t.Setenv("TEST_CA_BOOL", "yes")
	if !envBoolOrDefault("TEST_CA_BOOL", false) {
		t.Fatal("expected true for yes")
	}
	t.Setenv("TEST_CA_BOOL", "false")
	if envBoolOrDefault("TEST_CA_BOOL", true) {
		t.Fatal("expected false for false")
	}
	t.Setenv("TEST_CA_BOOL", "")
	if !envBoolOrDefault("TEST_CA_BOOL", true) {
		t.Fatal("expected fallback true")
	}

	t.Setenv("TEST_CA_DUR", "2h")
	if got := envDurationOrDefault("TEST_CA_DUR", time.Hour); got != 2*time.Hour {
		t.Fatalf("envDurationOrDefault = %v", got)
	}
	t.Setenv("TEST_CA_DUR", "bad")
	if got := envDurationOrDefault("TEST_CA_DUR", time.Hour); got != time.Hour {
		t.Fatalf("envDurationOrDefault bad = %v", got)
	}
	t.Setenv("TEST_CA_DUR", "")
	if got := envDurationOrDefault("TEST_CA_DUR", time.Hour); got != time.Hour {
		t.Fatalf("envDurationOrDefault empty = %v", got)
	}

	iss, jwks := resolveEntraEndpoints("tenant-123", "", "")
	if iss != "https://login.microsoftonline.com/tenant-123/v2.0" || jwks != "https://login.microsoftonline.com/tenant-123/discovery/v2.0/keys" {
		t.Fatalf("resolveEntraEndpoints = (%q, %q)", iss, jwks)
	}
	iss2, jwks2 := resolveEntraEndpoints("tenant-123", "https://custom/iss", "https://custom/keys")
	if iss2 != "https://custom/iss" || jwks2 != "https://custom/keys" {
		t.Fatalf("resolveEntraEndpoints explicit = (%q, %q)", iss2, jwks2)
	}

	if _, err := parseConfig([]string{"--unknown-flag"}); err == nil {
		t.Fatal("expected unknown flag error")
	}
	cfg, err := parseConfig([]string{"--entra-tenant", "t1", "--audience", "aud1", "--extra-principals", "dev, ubuntu"})
	if err != nil || cfg.EntraTenant != "t1" || cfg.Audience != "aud1" {
		t.Fatalf("parseConfig: %v %+v", err, cfg)
	}
}

func TestBuildHandlerAndRun_HTTPAndTLS(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	nB64 := base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes())
	eB64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.PublicKey.E)).Bytes())

	mockControl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k1", "n": nB64, "e": eB64}},
			})
		case "/v1/scim/revoked":
			_ = json.NewEncoder(w).Encode(map[string]any{"revoked": []string{}})
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer mockControl.Close()

	// Error paths in buildHandler / run
	if err := run(context.Background(), []string{"--bad-flag"}, nil); err == nil {
		t.Fatal("expected bad flag error")
	}
	if err := run(context.Background(), []string{"--auto-generate-key=false", "--ca-key", "/nonexistent/ca_key"}, nil); err == nil {
		t.Fatal("expected missing CA key error when auto-generate-key=false")
	}
	if err := run(context.Background(), []string{"--issuer", "", "--audience", ""}, nil); err == nil {
		t.Fatal("expected missing OIDC issuer/audience error")
	}
	if err := run(context.Background(), []string{
		"--listen", "127.0.0.1:99999",
		"--issuer", mockControl.URL,
		"--audience", "che-cli",
		"--jwks-url", mockControl.URL + "/keys",
	}, nil); err == nil {
		t.Fatal("expected invalid listen port error")
	}

	// 1. Live HTTP server + real /v1/sign certificate minting
	tmpDir := t.TempDir()
	caKeyFile := filepath.Join(tmpDir, "ca_ed25519")
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, []string{
			"--listen", "127.0.0.1:0",
			"--ca-key", caKeyFile,
			"--issuer", mockControl.URL,
			"--audience", "che-cli",
			"--jwks-url", mockControl.URL + "/keys",
			"--audit-url", mockControl.URL,
			"--lifecycle-url", mockControl.URL,
			"--internal-api-token", "tok-internal",
			"--extra-principals", "dev,ubuntu",
		}, ready)
	}()

	addr := <-ready
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "k1"})
	claims, _ := json.Marshal(map[string]any{
		"iss":                mockControl.URL,
		"aud":                "che-cli",
		"sub":                "sub-alice",
		"oid":                "oid-alice",
		"preferred_username": "alice@corp.internal",
		"exp":                time.Now().Add(time.Hour).Unix(),
	})
	sigIn := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(claims)
	dig := sha256.Sum256([]byte(sigIn))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, dig[:])
	jwt := sigIn + "." + base64.RawURLEncoding.EncodeToString(sig)

	userPub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(userPub)
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	reqBody, _ := json.Marshal(map[string]any{"public_key": pubLine})
	req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/v1/sign", bytes.NewReader(reqBody))
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /v1/sign: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/sign status = %d", resp.StatusCode)
	}
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("HTTP run returned error: %v", err)
	}

	// 2. Live TLS 1.3 server
	certFile, keyFile := writeSelfSignedCert(t, tmpDir)
	tlsCtx, tlsCancel := context.WithCancel(context.Background())
	tlsReady := make(chan string, 1)
	tlsErrCh := make(chan error, 1)
	go func() {
		tlsErrCh <- run(tlsCtx, []string{
			"--listen", "127.0.0.1:0",
			"--ca-key", caKeyFile,
			"--issuer", mockControl.URL,
			"--audience", "che-cli",
			"--jwks-url", mockControl.URL + "/keys",
			"--tls-cert", certFile,
			"--tls-key", keyFile,
		}, tlsReady)
	}()
	tlsAddr := <-tlsReady
	tlsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true},
		},
	}
	hResp, err := tlsClient.Get("https://" + tlsAddr + "/healthz")
	if err != nil {
		t.Fatalf("TLS GET /healthz: %v", err)
	}
	_ = hResp.Body.Close()
	if hResp.StatusCode != http.StatusOK {
		t.Fatalf("TLS /healthz status = %d", hResp.StatusCode)
	}
	tlsCancel()
	if err := <-tlsErrCh; err != nil {
		t.Fatalf("TLS run returned error: %v", err)
	}
}
