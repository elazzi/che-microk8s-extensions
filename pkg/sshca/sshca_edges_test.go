// SPDX-License-Identifier: EPL-2.0

package sshca_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/elazzi/che-microk8s-extensions/pkg/sshca"
)

func TestSSHCA_KeyPersistenceClaimsAudienceRevocationAndHTTPBranches(t *testing.T) {
	// 1. AudienceClaim & Claims.Principal fallbacks
	var aud sshca.AudienceClaim
	if err := json.Unmarshal([]byte(`"single-aud"`), &aud); err != nil || !aud.Contains("single-aud") {
		t.Fatalf("Unmarshal single aud: %v (%v)", err, aud)
	}
	if err := json.Unmarshal([]byte(`""`), &aud); err != nil || len(aud) != 0 {
		t.Fatalf("Unmarshal empty aud: %v (%v)", err, aud)
	}
	if err := json.Unmarshal([]byte(`["aud-1","aud-2"]`), &aud); err != nil || !aud.Contains("aud-2") {
		t.Fatalf("Unmarshal array aud: %v (%v)", err, aud)
	}
	if err := json.Unmarshal([]byte(`123`), &aud); err == nil {
		t.Fatal("expected error unmarshaling integer into AudienceClaim")
	}
	if p := (&sshca.Claims{UPN: "upn@corp.internal"}).Principal(); p != "upn@corp.internal" {
		t.Fatalf("expected UPN principal, got %q", p)
	}
	if p := (&sshca.Claims{Email: "mail@corp.internal"}).Principal(); p != "mail@corp.internal" {
		t.Fatalf("expected Email principal, got %q", p)
	}
	if p := (&sshca.Claims{Subject: "sub-only"}).Principal(); p != "sub-only" {
		t.Fatalf("expected Subject principal, got %q", p)
	}
	if p := (&sshca.Claims{}).Principal(); p != "" {
		t.Fatalf("expected empty principal, got %q", p)
	}

	// 2. CA key persistence, reload, clamping, agent forwarding, and error branches
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "nested", "ca_ed25519.pem")
	if _, err := sshca.NewCA(sshca.CAConfig{PrivateKeyPath: keyPath, AutoGenerate: false}); err == nil {
		t.Fatal("expected error when key missing and AutoGenerate=false")
	}
	ca1, err := sshca.NewCA(sshca.CAConfig{
		PrivateKeyPath:        keyPath,
		AutoGenerate:          true,
		DefaultTTL:            10 * time.Hour,
		MaxTTL:                4 * time.Hour, // DefaultTTL clamped to MaxTTL
		PermitAgentForwarding: true,
		IncludeGroupsMetadata: true,
	})
	if err != nil {
		t.Fatalf("NewCA auto-generate & persist: %v", err)
	}
	ca2, err := sshca.NewCA(sshca.CAConfig{PrivateKeyPath: keyPath, AutoGenerate: false})
	if err != nil || ca2.FingerprintSHA256() != ca1.FingerprintSHA256() {
		t.Fatalf("expected reloaded CA key to match fingerprint: err=%v", err)
	}
	badKeyPath := filepath.Join(dir, "bad.pem")
	_ = os.WriteFile(badKeyPath, []byte("not-a-private-key"), 0o600)
	if _, err := sshca.NewCA(sshca.CAConfig{PrivateKeyPath: badKeyPath, AutoGenerate: true}); err == nil {
		t.Fatal("expected error on corrupt CA private key file")
	}
	if _, err := sshca.NewCAFromSigner(nil, sshca.CAConfig{}); err == nil {
		t.Fatal("expected error on nil signer")
	}

	userPub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshUserPub, _ := ssh.NewPublicKey(userPub)
	if _, err := ca1.SignUserCert(nil, sshUserPub, 0); err == nil {
		t.Fatal("expected error on nil claims")
	}
	if _, err := ca1.SignUserCert(&sshca.Claims{UPN: "a@b"}, nil, 0); err == nil {
		t.Fatal("expected error on nil userPubKey")
	}
	if _, err := ca1.SignUserCert(&sshca.Claims{}, sshUserPub, 0); err == nil {
		t.Fatal("expected ErrMissingPrincipal")
	}
	signedRes, err := ca1.SignUserCert(&sshca.Claims{UPN: "alice@corp.internal", OID: "oid-1", Groups: []string{"g1"}}, sshUserPub, 24*time.Hour)
	if err != nil {
		t.Fatalf("SignUserCert: %v", err)
	}
	if _, hasAgentFwd := signedRes.Extensions["permit-agent-forwarding"]; !hasAgentFwd {
		t.Fatalf("expected permit-agent-forwarding extension, got %+v", signedRes.Extensions)
	}
	parsedCert, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(signedRes.Certificate))
	if _, err := ca1.SignUserCert(&sshca.Claims{UPN: "alice@corp.internal"}, parsedCert, 0); err == nil {
		t.Fatal("expected signing an existing SSH certificate to fail")
	}

	// 3. OIDCVerifier edge cases (weak key, single-key kid="" JWKS fallback, bad JWKS responses)
	if _, err := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{}); err == nil {
		t.Fatal("expected error when Issuer missing")
	}
	if _, err := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{Issuer: "iss"}); err == nil {
		t.Fatal("expected error when Audience missing")
	}
	if _, err := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{Issuer: "iss", Audience: "aud"}); err == nil {
		t.Fatal("expected error when neither JWKSURL nor StaticKeys configured")
	}
	weakKey, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{
		Issuer:     "iss",
		Audience:   "aud",
		StaticKeys: map[string]*rsa.PublicKey{"weak": &weakKey.PublicKey},
	}); err == nil {
		t.Fatal("expected ErrWeakKey on 1024-bit RSA key")
	}

	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	var jwksMode atomic.Int32
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch jwksMode.Load() {
		case 1:
			http.Error(w, "jwks down", http.StatusBadGateway)
		case 2:
			_, _ = w.Write([]byte(`{"keys":[{"kty":"EC"},{"kty":"RSA","use":"enc","n":"aa","e":"bb"}]}`))
		default:
			n := base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes())
			e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.PublicKey.E)).Bytes())
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]string{{"kty": "RSA", "use": "sig", "kid": "only-kid", "n": n, "e": e}},
			})
		}
	}))
	defer jwksSrv.Close()

	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	verifier, err := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{
		Issuer:   "https://issuer.example",
		Audience: "che-ssh",
		JWKSURL:  jwksSrv.URL,
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewOIDCVerifier: %v", err)
	}

	jwksMode.Store(1)
	noKidJWT := signTestRS256JWT(t, rsaKey, "RS256", "", map[string]any{
		"iss": "https://issuer.example", "aud": "che-ssh", "upn": "alice@corp.internal", "exp": now.Add(time.Hour).Unix(),
	})
	if _, err := verifier.Verify(context.Background(), noKidJWT); err == nil {
		t.Fatal("expected JWKS HTTP 502 error")
	}
	jwksMode.Store(2)
	if _, err := verifier.Verify(context.Background(), noKidJWT); err == nil {
		t.Fatal("expected error when JWKS has no usable RSA keys")
	}
	jwksMode.Store(0)
	if claims, err := verifier.Verify(context.Background(), noKidJWT); err != nil || claims.Principal() != "alice@corp.internal" {
		t.Fatalf("expected kid=\"\" single-key JWKS fallback to succeed: claims=%+v err=%v", claims, err)
	}

	// 4. Server HTTP routes, SCIM revocation check, audit sink, and metrics
	if _, err := sshca.NewServer(sshca.ServerConfig{}); err == nil {
		t.Fatal("expected error when CA is nil")
	}
	if _, err := sshca.NewServer(sshca.ServerConfig{CA: ca1}); err == nil {
		t.Fatal("expected error when Verifier is nil")
	}

	var auditMu sync.Mutex
	var auditEvents []map[string]any
	var failRevoked atomic.Bool
	cpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Che-Internal-Token") != "ca-int-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/scim/revoked":
			if failRevoked.Load() {
				http.Error(w, "db down", http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"revoked": []string{"revoked@corp.internal"}})
		case "/v1/audit":
			var ev map[string]any
			_ = json.NewDecoder(r.Body).Decode(&ev)
			auditMu.Lock()
			auditEvents = append(auditEvents, ev)
			auditMu.Unlock()
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	defer cpSrv.Close()

	srv, err := sshca.NewServer(sshca.ServerConfig{
		CA:               ca1,
		Verifier:         verifier,
		AuditURL:         cpSrv.URL + "/v1/audit",
		LifecycleURL:     cpSrv.URL,
		InternalAPIToken: "ca-int-tok",
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	doCA := func(method, path, body, auth string) *httptest.ResponseRecorder {
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, path, bytes.NewBufferString(body))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, r)
		return rec
	}

	if rec := doCA(http.MethodPost, "/healthz", "", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /healthz, got %d", rec.Code)
	}
	if rec := doCA(http.MethodHead, "/ca.pub", "", ""); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("expected 200 empty body on HEAD /ca.pub, got %d len=%d", rec.Code, rec.Body.Len())
	}
	if rec := doCA(http.MethodPost, "/ca.pub", "", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /ca.pub, got %d", rec.Code)
	}
	if rec := doCA(http.MethodGet, "/v1/sign", "", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /v1/sign, got %d", rec.Code)
	}
	if rec := doCA(http.MethodPost, "/v1/sign", `{}`, "Basic abc"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on non-Bearer Authorization, got %d", rec.Code)
	}

	// Revoked SCIM user -> 403 Forbidden + audit event
	revokedJWT := signTestRS256JWT(t, rsaKey, "RS256", "only-kid", map[string]any{
		"iss": "https://issuer.example", "aud": "che-ssh", "upn": "revoked@corp.internal", "exp": now.Add(time.Hour).Unix(),
	})
	if rec := doCA(http.MethodPost, "/v1/sign", `{"public_key":"x"}`, "Bearer "+revokedJWT); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for SCIM-revoked user, got %d: %s", rec.Code, rec.Body.String())
	}

	// Valid user: malformed JSON, empty public_key, invalid public_key -> 400; valid public_key -> 200
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshUserPub)))
	for _, badBody := range []string{"{bad", `{"public_key":""}`, `{"public_key":"not-an-ssh-key"}`} {
		if rec := doCA(http.MethodPost, "/v1/sign", badBody, "Bearer "+noKidJWT); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on body %s, got %d", badBody, rec.Code)
		}
	}
	okRec := doCA(http.MethodPost, "/v1/sign", `{"public_key":"`+pubLine+`","ttl_seconds":1800}`, "Bearer "+noKidJWT)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 signing valid user cert, got %d: %s", okRec.Code, okRec.Body.String())
	}
	metricsRec := doCA(http.MethodGet, "/metrics", "", "")
	if metricsRec.Code != http.StatusOK || !strings.Contains(metricsRec.Body.String(), "che_ssh_ca_sign_requests_total") {
		t.Fatalf("unexpected /metrics: %d %s", metricsRec.Code, metricsRec.Body.String())
	}
	auditMu.Lock()
	evCount := len(auditEvents)
	auditMu.Unlock()
	if evCount < 2 {
		t.Fatalf("expected >= 2 audit events emitted, got %d", evCount)
	}
}
