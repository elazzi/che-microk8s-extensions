// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIsLoopbackListenAddr(t *testing.T) {
	for _, okAddr := range []string{"127.0.0.1:18080", "127.0.0.53:8080", "[::1]:18080", "localhost:18080"} {
		if !isLoopbackListenAddr(okAddr) {
			t.Fatalf("expected %q to be recognized as loopback", okAddr)
		}
	}
	for _, badAddr := range []string{"", "invalid-no-port", ":18080", "0.0.0.0:18080", "[::]:18080", "10.50.10.104:18080", "example.com:18080"} {
		if isLoopbackListenAddr(badAddr) {
			t.Fatalf("expected non-loopback %q to be rejected by default", badAddr)
		}
	}
}

func TestParseConfigAndDefaultLocalUser(t *testing.T) {
	t.Setenv("USER", "")
	if got := defaultLocalUser(); got != "dev@localhost" {
		t.Fatalf("defaultLocalUser with empty USER = %q, want dev@localhost", got)
	}

	t.Setenv("USER", "alice")
	t.Setenv("CHE_LOCAL_OIDC_TOKEN_SECRET", "env-secret-123")
	cfg, err := parseConfig([]string{"--addr", "127.0.0.1:0", "--audience", "custom-aud"})
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.LocalUser != "alice@localhost" || cfg.TokenSecret != "env-secret-123" || cfg.Audience != "custom-aud" {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	if _, err := parseConfig([]string{"--unknown-flag"}); err == nil {
		t.Fatal("expected error for unknown flag")
	}
}

func TestBuildHandler_DiscoveryTokenAuthAndSignatureVerification(t *testing.T) {
	cfg := oidcConfig{
		TokenSecret: "top-secret",
		Issuer:      "http://127.0.0.1:18080/local-tenant/v2.0",
		Audience:    "che-local-client",
		LocalUser:   "bob@localhost",
		Groups:      "grp-a, grp-b",
	}
	h, err := buildHandler(cfg, nil)
	if err != nil {
		t.Fatalf("buildHandler: %v", err)
	}

	// 1. /healthz
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok"`) {
		t.Fatalf("/healthz unexpected: %d %s", rec.Code, rec.Body.String())
	}

	// 2. /discovery/v2.0/keys
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/discovery/v2.0/keys", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/discovery/v2.0/keys status = %d", rec.Code)
	}
	var jwks struct {
		Keys []struct {
			Kty string `json:"kty"`
			Alg string `json:"alg"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &jwks); err != nil || len(jwks.Keys) != 1 {
		t.Fatalf("decode JWKS: %v (%+v)", err, jwks)
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(jwks.Keys[0].N)
	if err != nil {
		t.Fatalf("decode N: %v", err)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(jwks.Keys[0].E)
	if err != nil {
		t.Fatalf("decode E: %v", err)
	}
	pub := &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: int(new(big.Int).SetBytes(eBytes).Int64()),
	}

	// 3. /token rejects missing or wrong bearer secret
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/token", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without secret, got %d", rec.Code)
	}

	// 4. /token issues valid RS256 JWT with defaults and with query overrides + nonce
	req := httptest.NewRequest(http.MethodGet, "/token", nil)
	req.Header.Set("Authorization", "Bearer top-secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("default /token status = %d: %s", rec.Code, rec.Body.String())
	}

	req2 := httptest.NewRequest(http.MethodGet, "/token?user=carol@corp.internal&groups=eng,copilot&nonce=n-42", nil)
	req2.Header.Set("Authorization", "Bearer top-secret")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("override /token status = %d: %s", rec2.Code, rec2.Body.String())
	}
	var tokResp struct {
		IDToken string   `json:"id_token"`
		User    string   `json:"user"`
		Groups  []string `json:"groups"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("decode /token response: %v", err)
	}
	if tokResp.User != "carol@corp.internal" || len(tokResp.Groups) != 2 {
		t.Fatalf("unexpected token metadata: %+v", tokResp)
	}

	parts := strings.Split(tokResp.IDToken, ".")
	if len(parts) != 3 {
		t.Fatalf("invalid JWT structure: %q", tokResp.IDToken)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode JWT sig: %v", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("JWT RS256 signature verification against JWKS failed: %v", err)
	}
	claimsRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode JWT claims: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(claimsRaw, &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	if claims["nonce"] != "n-42" || claims["iss"] != cfg.Issuer || claims["aud"] != cfg.Audience {
		t.Fatalf("unexpected JWT claims: %+v", claims)
	}
}

func TestRun_LoopbackGuardAndLiveLifecycle(t *testing.T) {
	// Non-loopback rejected unless --allow-non-loopback
	if err := run(context.Background(), []string{"--addr", "0.0.0.0:18080"}, nil); err == nil {
		t.Fatal("expected non-loopback address without --allow-non-loopback to fail")
	}
	// Invalid flag rejected
	if err := run(context.Background(), []string{"--bad-flag"}, nil); err == nil {
		t.Fatal("expected invalid flag error")
	}

	// Live server start on 127.0.0.1:0 and clean context shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, []string{"--addr", "127.0.0.1:0"}, ready)
	}()

	addr := <-ready
	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz status = %d", resp.StatusCode)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("run exited with error: %v", err)
	}
}
