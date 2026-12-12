// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/policy"
)

func writeWebhookTestCert(t *testing.T, dir string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa: %v", err)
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
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(priv)
	certPath := filepath.Join(dir, "wh.crt")
	keyPath := filepath.Join(dir, "wh.key")
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	return certPath, keyPath
}

func TestParseConfigAndHelpers(t *testing.T) {
	t.Setenv("POLICY_WEBHOOK_ADDR", "127.0.0.1:18443")
	cfg, err := parseConfig([]string{"--lifecycle-url", "http://127.0.0.1:18090", "--internal-api-token", "tok1"})
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.Addr != "127.0.0.1:18443" || cfg.LifecycleURL != "http://127.0.0.1:18090" || cfg.InternalToken != "tok1" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if _, err := parseConfig([]string{"--unknown-flag"}); err == nil {
		t.Fatal("expected unknown flag error")
	}

	tmpDir := t.TempDir()
	tokFile := filepath.Join(tmpDir, "int.tok")
	_ = os.WriteFile(tokFile, []byte("file-tok\n"), 0o600)
	if got := resolveInternalToken("raw-tok", tokFile); got != "file-tok" {
		t.Fatalf("resolveInternalToken file = %q", got)
	}
	if got := resolveInternalToken(" raw-tok ", ""); got != "raw-tok" {
		t.Fatalf("resolveInternalToken raw = %q", got)
	}
}

func TestRun_ControlPlaneHotSyncAdmissionReloadAndTLS(t *testing.T) {
	tmpDir := t.TempDir()
	policyFile := filepath.Join(tmpDir, "policy.yaml")
	initialYAML := `requireCatalogTemplate: true
copilotEntraGroups:
  - copilot-team
templates:
  base-tpl:
    allowedEntraGroups:
      - devs
    copilotPolicy: group-required
`
	if err := os.WriteFile(policyFile, []byte(initialYAML), 0o600); err != nil {
		t.Fatalf("write policy.yaml: %v", err)
	}
	stampFile := filepath.Join(tmpDir, "stamp.secret")
	_ = os.WriteFile(stampFile, []byte("super-secret-hmac-stamp-key-32b!\n"), 0o600)
	tokFile := filepath.Join(tmpDir, "internal.tok")
	_ = os.WriteFile(tokFile, []byte("internal-sync-token\n"), 0o600)

	var syncPolls atomic.Int32
	lcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/internal/runtime-policy" {
			if r.Header.Get("X-Che-Internal-Token") != "internal-sync-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			syncPolls.Add(1)
			blockAI := true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"template_rules": map[string]any{
					"ui-hot-tpl": map[string]any{
						"allowedEntraGroups": []string{"devs"},
						"copilotPolicy":      "allowed",
					},
				},
				"copilot_groups":        []string{"copilot-team"},
				"block_third_party_ai":  &blockAI,
				"copilot_enterprise_host": "corp.ghe.com",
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
	if err := run(context.Background(), []string{"--stamp-secret-file", filepath.Join(tmpDir, "missing")}, nil); err == nil {
		t.Fatal("expected missing stamp-secret-file error")
	}
	if err := run(context.Background(), []string{"--policy-config", filepath.Join(tmpDir, "missing.yaml")}, nil); err == nil {
		t.Fatal("expected missing policy-config error when lifecycle-url is unset")
	}
	if err := run(context.Background(), []string{"--policy-config", policyFile, "--addr", "127.0.0.1:99999"}, nil); err == nil {
		t.Fatal("expected invalid listen address error")
	}

	// 1. Live HTTP webhook with control-plane hot-sync + file reload
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, []string{
			"--addr", "127.0.0.1:0",
			"--policy-config", policyFile,
			"--stamp-secret-file", stampFile,
			"--lifecycle-url", lcSrv.URL,
			"--internal-api-token-file", tokFile,
			"--sync-interval", "25ms",
			"--reload-interval", "30ms",
			"--audit-file", filepath.Join(tmpDir, "audit.jsonl"),
		}, ready)
	}()

	whAddr := <-ready
	for i := 0; i < 40 && syncPolls.Load() == 0; i++ {
		time.Sleep(15 * time.Millisecond)
	}
	if syncPolls.Load() == 0 {
		t.Fatal("expected policy webhook to poll GET /v1/internal/runtime-policy")
	}

	// Validate a DevWorkspace referencing UI-published `ui-hot-tpl` (not in initial YAML!)
	dwObj, _ := json.Marshal(map[string]any{
		"apiVersion": "workspace.devfile.io/v1alpha2",
		"kind":       "DevWorkspace",
		"metadata": map[string]any{
			"name":      "ws-hot",
			"namespace": "alice-che",
			"annotations": map[string]string{
				policy.AnnotationTemplateName: "ui-hot-tpl",
			},
		},
		"spec": map[string]any{
			"template": map[string]any{},
		},
	})
	arReq, _ := json.Marshal(policy.AdmissionReview{
		APIVersion: policy.AdmissionReviewAPIVersion,
		Kind:       policy.AdmissionReviewKind,
		Request: &policy.AdmissionRequest{
			UID:       "req-1",
			Operation: "CREATE",
			UserInfo: policy.UserInfo{
				Username: "alice@corp.internal",
				Groups:   []string{"devs"},
			},
			Object: dwObj,
		},
	})
	resp, err := http.Post("http://"+whAddr+"/mutate", "application/json", bytes.NewReader(arReq))
	if err != nil {
		t.Fatalf("POST /mutate: %v", err)
	}
	var arResp policy.AdmissionReview
	_ = json.NewDecoder(resp.Body).Decode(&arResp)
	_ = resp.Body.Close()
	if arResp.Response == nil || !arResp.Response.Allowed {
		t.Fatalf("expected hot-synced template ui-hot-tpl to be allowed, got %+v", arResp.Response)
	}

	time.Sleep(45 * time.Millisecond) // allow at least one file Reload() tick too
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("HTTP webhook run error: %v", err)
	}

	// 2. Live TLS 1.3 webhook server (and missing local policy file fallback when --lifecycle-url is set)
	certFile, keyFile := writeWebhookTestCert(t, tmpDir)
	tlsCtx, tlsCancel := context.WithCancel(context.Background())
	tlsReady := make(chan string, 1)
	tlsErrCh := make(chan error, 1)
	go func() {
		tlsErrCh <- run(tlsCtx, []string{
			"--addr", "127.0.0.1:0",
			"--policy-config", filepath.Join(tmpDir, "nonexistent-optional.yaml"),
			"--lifecycle-url", lcSrv.URL,
			"--internal-api-token", "internal-sync-token",
			"--reload-interval", "0",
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
		t.Fatalf("TLS /healthz = %d", hResp.StatusCode)
	}
	tlsCancel()
	if err := <-tlsErrCh; err != nil {
		t.Fatalf("TLS webhook run error: %v", err)
	}
}
