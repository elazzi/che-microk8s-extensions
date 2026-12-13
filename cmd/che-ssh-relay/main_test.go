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
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/sshrelay"
)

func writeRelayTestCert(t *testing.T, dir string) (string, string) {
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
	certPath := filepath.Join(dir, "relay.crt")
	keyPath := filepath.Join(dir, "relay.key")
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	return certPath, keyPath
}

func TestHelpers_EnvSecretsAndInstanceID(t *testing.T) {
	t.Setenv("TEST_REL_K", " val ")
	if got := envOr("TEST_REL_K", "fb"); got != "val" {
		t.Fatalf("envOr = %q", got)
	}
	t.Setenv("TEST_REL_K", "")
	if got := envOr("TEST_REL_K", "fb"); got != "fb" {
		t.Fatalf("envOr fallback = %q", got)
	}

	t.Setenv("TEST_REL_DUR", "3s")
	if got := envDurationOr("TEST_REL_DUR", time.Second); got != 3*time.Second {
		t.Fatalf("envDurationOr = %v", got)
	}
	t.Setenv("TEST_REL_DUR", "invalid")
	if got := envDurationOr("TEST_REL_DUR", time.Second); got != time.Second {
		t.Fatalf("envDurationOr invalid = %v", got)
	}

	tmpDir := t.TempDir()
	f1 := filepath.Join(tmpDir, "s1")
	f2 := filepath.Join(tmpDir, "s2")
	_ = os.WriteFile(f1, []byte("from-flag-file\n"), 0o600)
	_ = os.WriteFile(f2, []byte("from-env-file\n"), 0o600)

	if got := readSecretValue("raw", f1, "TEST_SECRET_FILE_ENV"); got != "from-flag-file" {
		t.Fatalf("readSecretValue fileFlag = %q", got)
	}
	t.Setenv("TEST_SECRET_FILE_ENV", f2)
	if got := readSecretValue("raw", "", "TEST_SECRET_FILE_ENV"); got != "from-env-file" {
		t.Fatalf("readSecretValue fileEnv = %q", got)
	}
	t.Setenv("TEST_SECRET_FILE_ENV", "")
	if got := readSecretValue(" raw-val ", "", "TEST_SECRET_FILE_ENV"); got != "raw-val" {
		t.Fatalf("readSecretValue raw = %q", got)
	}

	if id := defaultRelayInstanceID("127.0.0.1:28191"); !strings.Contains(id, "127.0.0.1:28191") {
		t.Fatalf("defaultRelayInstanceID = %q", id)
	}

	if _, err := parseConfig([]string{"--unknown-flag"}); err == nil {
		t.Fatal("expected parseConfig error for unknown flag")
	}
}

func TestBuildHandler_FailClosedAuthAndDynamicResolverCache(t *testing.T) {
	var epHits, wsHits atomic.Int32
	lcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Che-Internal-Token") != "int-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/ssh-endpoints/ws-ep":
			epHits.Add(1)
			_ = json.NewEncoder(w).Encode(sshrelay.Endpoint{
				Workspace: "ws-ep",
				Host:      "127.0.0.1",
				Port:      2222,
				OwnerUPN:  "alice@corp.internal",
			})
		case "/v1/ws/ws-fallback":
			wsHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":      "ws-fallback",
				"owner_upn": "bob@corp.internal",
				"pod_ip":    "",
				"ssh_port":  0,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer lcSrv.Close()

	// 1. Fail-closed when relay token is empty and DevAllowUnauth=false
	_, closedMux, _, _ := buildHandler(relayConfig{LifecycleURL: lcSrv.URL})
	rec := httptest.NewRecorder()
	closedMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/ssh-relay/stats", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 fail-closed when relay token empty, got %d", rec.Code)
	}

	// 2. Configured tokens + dynamic resolver cache hits
	relay, mux, _, _ := buildHandler(relayConfig{
		LifecycleURL:  lcSrv.URL,
		RelayToken:    "rel-tok",
		InternalToken: "int-tok",
	})

	// /healthz is unauthenticated
	hRec := httptest.NewRecorder()
	mux.ServeHTTP(hRec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if hRec.Code != http.StatusOK || !strings.Contains(hRec.Body.String(), `"che-ssh-relay"`) {
		t.Fatalf("/healthz unexpected: %d %s", hRec.Code, hRec.Body.String())
	}

	// POST /v1/ssh-endpoints requires X-Che-Internal-Token (rejects relay bearer token)
	epBody, _ := json.Marshal(sshrelay.Endpoint{Workspace: "ws-reg", Host: "127.0.0.1", Port: 2222})
	badWrite := httptest.NewRequest(http.MethodPost, "/v1/ssh-endpoints", bytes.NewReader(epBody))
	badWrite.Header.Set("Authorization", "Bearer rel-tok")
	wRec := httptest.NewRecorder()
	mux.ServeHTTP(wRec, badWrite)
	if wRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without internal token on POST /v1/ssh-endpoints, got %d", wRec.Code)
	}

	okWrite := httptest.NewRequest(http.MethodPost, "/v1/ssh-endpoints", bytes.NewReader(epBody))
	okWrite.Header.Set("X-Che-Internal-Token", "int-tok")
	wRec2 := httptest.NewRecorder()
	mux.ServeHTTP(wRec2, okWrite)
	if wRec2.Code != http.StatusCreated {
		t.Fatalf("expected 201 with internal token, got %d", wRec2.Code)
	}

	// Lookup via /v1/ssh-endpoints/ws-ep twice -> hits upstream only once (cached!)
	ep1, ok1 := relay.Lookup("ws-ep")
	ep2, ok2 := relay.Lookup("ws-ep")
	if !ok1 || !ok2 || ep1.Port != 2222 || ep2.OwnerUPN != "alice@corp.internal" || epHits.Load() != 1 {
		t.Fatalf("ws-ep lookup/cache unexpected: ok1=%v ok2=%v hits=%d ep=%+v", ok1, ok2, epHits.Load(), ep1)
	}

	// Lookup via /v1/ws/ws-fallback -> defaults empty PodIP to 127.0.0.1 and SSHPort 0 to 2222
	fb, okFB := relay.Lookup("ws-fallback")
	if !okFB || fb.Host != "127.0.0.1" || fb.Port != 2222 || wsHits.Load() != 1 {
		t.Fatalf("ws-fallback lookup unexpected: ok=%v ep=%+v hits=%d", okFB, fb, wsHits.Load())
	}

	// Negative cache on missing workspace + empty key
	if _, ok := relay.Lookup(""); ok {
		t.Fatal("expected empty workspace lookup to return false")
	}
	if _, ok := relay.Lookup("ws-missing"); ok {
		t.Fatal("expected missing workspace lookup to return false")
	}
}

func TestRun_LiveSSHUpgradeTelemetryReportingAndTLS(t *testing.T) {
	// Start local echo TCP backend representing workspace che-agent :2222
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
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
				buf := make([]byte, 1024)
				n, _ := conn.Read(buf)
				if n > 0 {
					_, _ = conn.Write([]byte("AGENT:" + string(buf[:n])))
				}
			}(c)
		}
	}()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	var reportCalls, connCalls, insightCalls atomic.Int32
	var reportedInstance atomic.Value
	lcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Che-Internal-Token") != "int-secret" {
			http.Error(w, "forbidden", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/ws/ws-live":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":      "ws-live",
				"owner_upn": "alice@corp.internal",
				"pod_ip":    "127.0.0.1",
				"ssh_port":  echoPort,
			})
		case "/v1/ssh-relay/report":
			var rep sshrelay.RelayStatsReport
			if json.NewDecoder(r.Body).Decode(&rep) == nil {
				reportedInstance.Store(rep.InstanceID)
				reportCalls.Add(1)
			}
			w.WriteHeader(http.StatusOK)
		case "/v1/connections":
			connCalls.Add(1)
			w.WriteHeader(http.StatusCreated)
		case "/v1/insights/record":
			insightCalls.Add(1)
			w.WriteHeader(http.StatusCreated)
		default:
			http.NotFound(w, r)
		}
	}))
	defer lcSrv.Close()

	// Error paths
	if err := run(context.Background(), []string{"--bad-flag"}, nil); err == nil {
		t.Fatal("expected flag error")
	}
	if err := run(context.Background(), []string{"--addr", "127.0.0.1:99999"}, nil); err == nil {
		t.Fatal("expected listen error")
	}

	// 1. Live HTTP relay tunnel + telemetry report + connection hook
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, []string{
			"--addr", "127.0.0.1:0",
			"--lifecycle-url", lcSrv.URL,
			"--relay-token", "edge-tok",
			"--internal-api-token", "int-secret",
			"--instance-id", "che-ssh-relay-1",
			"--report-interval", "25ms",
		}, ready)
	}()

	relayAddr := <-ready
	conn, br, err := sshrelay.DialRelay("http://"+relayAddr, "ws-live", "edge-tok")
	if err != nil {
		t.Fatalf("DialRelay: %v", err)
	}
	_, _ = conn.Write([]byte("HELLO_SSH"))
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	reply, err := io.ReadAll(br)
	_ = conn.Close()
	if err != nil || string(reply) != "AGENT:HELLO_SSH" {
		t.Fatalf("unexpected relay payload: err=%v reply=%q", err, string(reply))
	}

	for i := 0; i < 40 && (reportCalls.Load() == 0 || connCalls.Load() == 0 || insightCalls.Load() == 0); i++ {
		time.Sleep(15 * time.Millisecond)
	}
	if reportCalls.Load() == 0 || connCalls.Load() == 0 || insightCalls.Load() == 0 {
		t.Fatalf("expected telemetry report + connection + insight hooks to fire (reports=%d conns=%d insights=%d)",
			reportCalls.Load(), connCalls.Load(), insightCalls.Load())
	}
	if got, _ := reportedInstance.Load().(string); got != "che-ssh-relay-1" {
		t.Fatalf("reported instance_id = %q, want che-ssh-relay-1", got)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("HTTP relay run error: %v", err)
	}

	// 2. Live TLS 1.3 relay server with auto-derived instance ID
	tmpDir := t.TempDir()
	certFile, keyFile := writeRelayTestCert(t, tmpDir)
	tlsCtx, tlsCancel := context.WithCancel(context.Background())
	tlsReady := make(chan string, 1)
	tlsErrCh := make(chan error, 1)
	go func() {
		tlsErrCh <- run(tlsCtx, []string{
			"--addr", "127.0.0.1:0",
			"--lifecycle-url", "",
			"--dev-allow-unauthenticated",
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
	resp, err := tlsClient.Get("https://" + tlsAddr + "/healthz")
	if err != nil {
		t.Fatalf("TLS GET /healthz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("TLS /healthz = %d", resp.StatusCode)
	}
	tlsCancel()
	if err := <-tlsErrCh; err != nil {
		t.Fatalf("TLS relay run error: %v", err)
	}
}

func TestBuildHandler_DynamicResolverFallbackToExternalWorkspaces(t *testing.T) {
	lc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/workspaces":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"count":1,"workspaces":[{"workspace":"lab-default","actor":"admin@corp.internal","stopped":false}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer lc.Close()

	_, mux, _, _ := buildHandler(relayConfig{
		Addr:           ":0",
		LifecycleURL:   lc.URL,
		RelayToken:     "tok",
		InternalToken:  "int-tok",
		DevAllowUnauth: false,
	})
	req := httptest.NewRequest(http.MethodGet, "/v1/ssh-relay/lab-default", nil)
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "che-ssh-relay")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code == http.StatusNotFound {
		t.Fatalf("expected /v1/workspaces fallback to resolve lab-default (not 404), got 404")
	}
}
