// SPDX-License-Identifier: EPL-2.0

package sshca_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/elazzi/che-microk8s-extensions/pkg/sshca"
)

func signTestRS256JWT(t *testing.T, priv *rsa.PrivateKey, alg, kid string, payload map[string]any) string {
	t.Helper()
	hdrBytes, err := json.Marshal(map[string]string{
		"alg": alg,
		"typ": "JWT",
		"kid": kid,
	})
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign RS256: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func makeTestJWKSHandler(kid string, pub *rsa.PublicKey) http.Handler {
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
	doc := map[string]any{
		"keys": []map[string]string{
			{
				"kty": "RSA",
				"use": "sig",
				"alg": "RS256",
				"kid": kid,
				"n":   n,
				"e":   e,
			},
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	})
}

func TestOIDCVerifier_EntraIDRS256(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	otherRSAKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate second RSA key: %v", err)
	}

	const (
		issuer   = "https://login.microsoftonline.com/tenant-123/v2.0"
		audience = "app-client-456"
		kid      = "entra-key-2026"
	)

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	jwksSrv := httptest.NewServer(makeTestJWKSHandler(kid, &rsaKey.PublicKey))
	defer jwksSrv.Close()

	verifier, err := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{
		Issuer:    issuer,
		Audience:  audience,
		JWKSURL:   jwksSrv.URL,
		ClockSkew: 10 * time.Second,
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewOIDCVerifier: %v", err)
	}

	t.Run("valid token via JWKS", func(t *testing.T) {
		tok := signTestRS256JWT(t, rsaKey, "RS256", kid, map[string]any{
			"iss":                issuer,
			"sub":                "sub-alice",
			"aud":                audience,
			"exp":                now.Add(15 * time.Minute).Unix(),
			"nbf":                now.Add(-1 * time.Minute).Unix(),
			"preferred_username": "alice@corp.example",
			"oid":                "oid-alice-111",
			"groups":             []string{"group-dev-oid", "group-copilot-oid"},
		})

		claims, err := verifier.Verify(context.Background(), tok)
		if err != nil {
			t.Fatalf("Verify valid token failed: %v", err)
		}
		if claims.Principal() != "alice@corp.example" {
			t.Fatalf("got principal %q, want alice@corp.example", claims.Principal())
		}
		if claims.OID != "oid-alice-111" {
			t.Fatalf("got OID %q, want oid-alice-111", claims.OID)
		}
		if len(claims.Groups) != 2 || claims.Groups[0] != "group-dev-oid" || claims.Groups[1] != "group-copilot-oid" {
			t.Fatalf("unexpected groups: %v", claims.Groups)
		}
	})

	t.Run("expired token rejected", func(t *testing.T) {
		tok := signTestRS256JWT(t, rsaKey, "RS256", kid, map[string]any{
			"iss":                issuer,
			"aud":                audience,
			"exp":                now.Add(-2 * time.Minute).Unix(),
			"preferred_username": "alice@corp.example",
		})
		_, err := verifier.Verify(context.Background(), tok)
		if !errors.Is(err, sshca.ErrTokenExpired) {
			t.Fatalf("got error %v, want ErrTokenExpired", err)
		}
	})

	t.Run("not-yet-valid token rejected", func(t *testing.T) {
		tok := signTestRS256JWT(t, rsaKey, "RS256", kid, map[string]any{
			"iss":                issuer,
			"aud":                audience,
			"exp":                now.Add(10 * time.Minute).Unix(),
			"nbf":                now.Add(5 * time.Minute).Unix(),
			"preferred_username": "alice@corp.example",
		})
		_, err := verifier.Verify(context.Background(), tok)
		if !errors.Is(err, sshca.ErrTokenNotYetValid) {
			t.Fatalf("got error %v, want ErrTokenNotYetValid", err)
		}
	})

	t.Run("wrong audience rejected", func(t *testing.T) {
		tok := signTestRS256JWT(t, rsaKey, "RS256", kid, map[string]any{
			"iss":                issuer,
			"aud":                "different-client-id",
			"exp":                now.Add(10 * time.Minute).Unix(),
			"preferred_username": "alice@corp.example",
		})
		_, err := verifier.Verify(context.Background(), tok)
		if !errors.Is(err, sshca.ErrInvalidAudience) {
			t.Fatalf("got error %v, want ErrInvalidAudience", err)
		}
	})

	t.Run("wrong issuer rejected", func(t *testing.T) {
		tok := signTestRS256JWT(t, rsaKey, "RS256", kid, map[string]any{
			"iss":                "https://login.microsoftonline.com/wrong-tenant/v2.0",
			"aud":                audience,
			"exp":                now.Add(10 * time.Minute).Unix(),
			"preferred_username": "alice@corp.example",
		})
		_, err := verifier.Verify(context.Background(), tok)
		if !errors.Is(err, sshca.ErrInvalidIssuer) {
			t.Fatalf("got error %v, want ErrInvalidIssuer", err)
		}
	})

	t.Run("invalid signature rejected", func(t *testing.T) {
		tok := signTestRS256JWT(t, otherRSAKey, "RS256", kid, map[string]any{
			"iss":                issuer,
			"aud":                audience,
			"exp":                now.Add(10 * time.Minute).Unix(),
			"preferred_username": "alice@corp.example",
		})
		_, err := verifier.Verify(context.Background(), tok)
		if !errors.Is(err, sshca.ErrInvalidSignature) {
			t.Fatalf("got error %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("unsupported alg rejected", func(t *testing.T) {
		tok := signTestRS256JWT(t, rsaKey, "HS256", kid, map[string]any{
			"iss":                issuer,
			"aud":                audience,
			"exp":                now.Add(10 * time.Minute).Unix(),
			"preferred_username": "alice@corp.example",
		})
		_, err := verifier.Verify(context.Background(), tok)
		if !errors.Is(err, sshca.ErrUnsupportedAlg) {
			t.Fatalf("got error %v, want ErrUnsupportedAlg", err)
		}
	})
}

func TestCASignAndHTTPServer(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	now := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)
	caKeyFile := filepath.Join(t.TempDir(), "ca_ed25519.pem")

	ca, err := sshca.NewCA(sshca.CAConfig{
		PrivateKeyPath:        caKeyFile,
		AutoGenerate:          true,
		DefaultTTL:            8 * time.Hour,
		MaxTTL:                12 * time.Hour,
		ExtraPrincipals:       []string{"dev"},
		IncludeGroupsMetadata: true,
		Now:                   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}

	// Verify reloading from disk preserves the exact same CA public key.
	reloadedCA, err := sshca.NewCA(sshca.CAConfig{
		PrivateKeyPath: caKeyFile,
		AutoGenerate:   false,
	})
	if err != nil {
		t.Fatalf("reload CA key from PEM: %v", err)
	}
	if reloadedCA.AuthorizedPublicKey() != ca.AuthorizedPublicKey() {
		t.Fatalf("reloaded CA pubkey mismatch")
	}

	verifier, err := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{
		Issuer:   "https://login.microsoftonline.com/t1/v2.0",
		Audience: "che-app",
		StaticKeys: map[string]*rsa.PublicKey{
			"k1": &rsaKey.PublicKey,
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewOIDCVerifier: %v", err)
	}

	srvHandler, err := sshca.NewServer(sshca.ServerConfig{
		CA:       ca,
		Verifier: verifier,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srvHandler)
	defer ts.Close()

	// 1. GET /healthz
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz status=%d, want 200", resp.StatusCode)
	}

	// 2. GET /ca.pub
	resp, err = http.Get(ts.URL + "/ca.pub")
	if err != nil {
		t.Fatalf("GET /ca.pub: %v", err)
	}
	var caPubBuf bytes.Buffer
	_, _ = caPubBuf.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /ca.pub status=%d, want 200", resp.StatusCode)
	}
	caPubParsed, _, _, _, err := ssh.ParseAuthorizedKey(caPubBuf.Bytes())
	if err != nil {
		t.Fatalf("parse /ca.pub output: %v", err)
	}
	if !bytes.Equal(caPubParsed.Marshal(), ca.PublicKey().Marshal()) {
		t.Fatalf("/ca.pub key does not match CA public key")
	}

	// 3. POST /v1/sign with valid Entra ID JWT
	userPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate user key: %v", err)
	}
	userSSHPub, err := ssh.NewPublicKey(userPub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}

	jwtTok := signTestRS256JWT(t, rsaKey, "RS256", "k1", map[string]any{
		"iss":                "https://login.microsoftonline.com/t1/v2.0",
		"aud":                "che-app",
		"exp":                now.Add(time.Hour).Unix(),
		"preferred_username": "alice@corp.example",
		"oid":                "oid-alice",
		"groups":             []string{"sg-devs", "sg-copilot"},
	})

	reqBody, _ := json.Marshal(sshca.SignHTTPRequest{
		PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(userSSHPub))),
	})
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/sign", bytes.NewReader(reqBody))
	req.Header.Set("Authorization", "Bearer "+jwtTok)
	req.Header.Set("Content-Type", "application/json")

	signResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /v1/sign: %v", err)
	}
	defer signResp.Body.Close()
	if signResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/sign status=%d, want 200", signResp.StatusCode)
	}

	var result sshca.SignResult
	if err := json.NewDecoder(signResp.Body).Decode(&result); err != nil {
		t.Fatalf("decode SignResult: %v", err)
	}

	if result.KeyID != "entra:alice@corp.example" {
		t.Fatalf("got KeyID %q, want entra:alice@corp.example", result.KeyID)
	}
	if len(result.Principals) != 2 || result.Principals[0] != "alice@corp.example" || result.Principals[1] != "dev" {
		t.Fatalf("unexpected principals: %v", result.Principals)
	}

	parsedKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(result.Certificate))
	if err != nil {
		t.Fatalf("parse issued certificate: %v", err)
	}
	cert, ok := parsedKey.(*ssh.Certificate)
	if !ok {
		t.Fatalf("expected *ssh.Certificate, got %T", parsedKey)
	}

	checker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return bytes.Equal(auth.Marshal(), ca.PublicKey().Marshal())
		},
		Clock: func() time.Time { return now },
	}
	if err := checker.CheckCert("alice@corp.example", cert); err != nil {
		t.Fatalf("CertChecker rejected valid issued cert: %v", err)
	}
	if cert.Extensions[sshca.EntraGroupsExtension] != "sg-devs,sg-copilot" {
		t.Fatalf("got groups extension %q, want sg-devs,sg-copilot", cert.Extensions[sshca.EntraGroupsExtension])
	}
	if _, ok := cert.Extensions["permit-pty"]; !ok {
		t.Fatalf("missing permit-pty extension")
	}
	if _, ok := cert.Extensions["permit-port-forwarding"]; !ok {
		t.Fatalf("missing permit-port-forwarding extension")
	}
	if _, ok := cert.Extensions["permit-agent-forwarding"]; ok {
		t.Fatalf("expected permit-agent-forwarding disabled by default")
	}

	// 4. POST /v1/sign without Authorization header -> 401
	unauthReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/sign", bytes.NewReader(reqBody))
	unauthResp, err := http.DefaultClient.Do(unauthReq)
	if err != nil {
		t.Fatalf("unauth POST /v1/sign: %v", err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth status=%d, want 401", unauthResp.StatusCode)
	}
}

func TestSSHCA_H05_RequiresIssuerAudienceRejectsWeakRSAAndRevokedSCIMUsers(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	// 1. Empty Issuer or Audience must fail closed!
	if _, err := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{
		Audience:   "app",
		StaticKeys: map[string]*rsa.PublicKey{"k": &rsaKey.PublicKey},
	}); err == nil {
		t.Fatal("expected NewOIDCVerifier with empty Issuer to fail closed")
	}
	if _, err := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{
		Issuer:     "https://login.example/v2.0",
		StaticKeys: map[string]*rsa.PublicKey{"k": &rsaKey.PublicKey},
	}); err == nil {
		t.Fatal("expected NewOIDCVerifier with empty Audience to fail closed")
	}

	// 2. Weak 1024-bit RSA key must be rejected!
	weakKey, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{
		Issuer:     "https://login.example/v2.0",
		Audience:   "app",
		StaticKeys: map[string]*rsa.PublicKey{"weak": &weakKey.PublicKey},
	}); !errors.Is(err, sshca.ErrWeakKey) {
		t.Fatalf("expected ErrWeakKey for 1024-bit RSA key, got %v", err)
	}

	// 3. SCIM-revoked user must be denied SSH certificate signing (403) with X-Che-Internal-Token verified!
	var gotInternalTok string
	lcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotInternalTok = r.Header.Get("X-Che-Internal-Token")
		if r.URL.Path == "/v1/scim/revoked" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"revoked":["revoked-user@corp.example"]}`))
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer lcSrv.Close()

	ca, _ := sshca.NewCA(sshca.CAConfig{AutoGenerate: true})
	verifier, _ := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{
		Issuer:     "https://login.example/v2.0",
		Audience:   "app",
		StaticKeys: map[string]*rsa.PublicKey{"k1": &rsaKey.PublicKey},
	})
	srv, _ := sshca.NewServer(sshca.ServerConfig{
		CA:               ca,
		Verifier:         verifier,
		LifecycleURL:     lcSrv.URL,
		AuditURL:         lcSrv.URL,
		InternalAPIToken: "sshca-internal-secret",
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	userPub, _, _ := ed25519.GenerateKey(rand.Reader)
	userSSHPub, _ := ssh.NewPublicKey(userPub)
	jwtTok := signTestRS256JWT(t, rsaKey, "RS256", "k1", map[string]any{
		"iss":                "https://login.example/v2.0",
		"aud":                "app",
		"exp":                time.Now().Add(time.Hour).Unix(),
		"preferred_username": "revoked-user@corp.example",
	})
	reqBody, _ := json.Marshal(sshca.SignHTTPRequest{
		PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(userSSHPub))),
	})
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/sign", bytes.NewReader(reqBody))
	req.Header.Set("Authorization", "Bearer "+jwtTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /v1/sign: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected SCIM-revoked user denied SSH cert (403), got %d", resp.StatusCode)
	}
	if gotInternalTok != "sshca-internal-secret" {
		t.Fatalf("expected X-Che-Internal-Token sent to lifecycle controller, got %q", gotInternalTok)
	}
}

func TestInternalSignEndpoint_AuthRevocationAndSuccess(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	ca, _ := sshca.NewCA(sshca.CAConfig{AutoGenerate: true, ExtraPrincipals: []string{"che", "dev"}})
	verifier, _ := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{
		Issuer:     "https://login.example/v2.0",
		Audience:   "app",
		StaticKeys: map[string]*rsa.PublicKey{"k1": &rsaKey.PublicKey},
	})

	lcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/scim/revoked" {
			_, _ = w.Write([]byte(`{"revoked":["revoked@corp.internal"]}`))
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer lcSrv.Close()

	// 1. Fails closed (503) when InternalAPIToken is not configured.
	srvUnconf, _ := sshca.NewServer(sshca.ServerConfig{CA: ca, Verifier: verifier})
	tsUnconf := httptest.NewServer(srvUnconf)
	defer tsUnconf.Close()

	userPub, _, _ := ed25519.GenerateKey(rand.Reader)
	userSSHPub, _ := ssh.NewPublicKey(userPub)
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(userSSHPub)))

	body, _ := json.Marshal(sshca.InternalSignHTTPRequest{Principal: "dev@corp.internal", PublicKey: pubLine})
	resp, err := http.Post(tsUnconf.URL+"/v1/internal/sign", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured internal token status = %d, want 503", resp.StatusCode)
	}

	// 2. Rejects missing/wrong token (401), revoked user (403), and signs active user (200).
	srv, _ := sshca.NewServer(sshca.ServerConfig{
		CA:               ca,
		Verifier:         verifier,
		LifecycleURL:     lcSrv.URL,
		AuditURL:         lcSrv.URL,
		InternalAPIToken: "internal-test-secret",
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	doPost := func(tok string, reqBody sshca.InternalSignHTTPRequest) *http.Response {
		b, _ := json.Marshal(reqBody)
		r, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/internal/sign", bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		if tok != "" {
			r.Header.Set("X-Che-Internal-Token", tok)
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	r401 := doPost("wrong-token", sshca.InternalSignHTTPRequest{Principal: "dev@corp.internal", PublicKey: pubLine})
	r401.Body.Close()
	if r401.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong internal token status = %d, want 401", r401.StatusCode)
	}

	r403 := doPost("internal-test-secret", sshca.InternalSignHTTPRequest{Principal: "revoked@corp.internal", PublicKey: pubLine})
	r403.Body.Close()
	if r403.StatusCode != http.StatusForbidden {
		t.Fatalf("revoked user internal sign status = %d, want 403", r403.StatusCode)
	}

	r200 := doPost("internal-test-secret", sshca.InternalSignHTTPRequest{
		Principal: "dev@corp.internal",
		Groups:    []string{"local-devs"},
		PublicKey: pubLine,
	})
	defer r200.Body.Close()
	if r200.StatusCode != http.StatusOK {
		t.Fatalf("valid internal sign status = %d, want 200", r200.StatusCode)
	}
	var out sshca.SignResult
	if err := json.NewDecoder(r200.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	parsedKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(out.Certificate))
	if err != nil {
		t.Fatalf("parse returned SSH cert: %v", err)
	}
	cert, ok := parsedKey.(*ssh.Certificate)
	if !ok {
		t.Fatalf("expected *ssh.Certificate, got %T", parsedKey)
	}
	if len(cert.ValidPrincipals) == 0 || cert.ValidPrincipals[0] != "dev@corp.internal" {
		t.Fatalf("unexpected principals %v", cert.ValidPrincipals)
	}
}
