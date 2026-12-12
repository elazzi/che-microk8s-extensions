// SPDX-License-Identifier: EPL-2.0

package sshca

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

var (
	// ErrMalformedToken indicates a JWT does not have three valid segments or valid JSON.
	ErrMalformedToken = errors.New("malformed JWT")
	// ErrUnsupportedAlg indicates a JWT uses an algorithm other than RS256.
	ErrUnsupportedAlg = errors.New("unsupported JWT algorithm")
	// ErrKeyNotFound indicates the JWT signing key ID could not be resolved.
	ErrKeyNotFound = errors.New("signing key not found")
	// ErrInvalidSignature indicates RS256 cryptographic signature verification failed.
	ErrInvalidSignature = errors.New("invalid JWT signature")
	// ErrTokenExpired indicates the JWT exp claim is missing or in the past.
	ErrTokenExpired = errors.New("token expired")
	// ErrTokenNotYetValid indicates the JWT nbf claim is in the future.
	ErrTokenNotYetValid = errors.New("token not yet valid")
	// ErrInvalidIssuer indicates the JWT iss claim does not match the configured issuer.
	ErrInvalidIssuer = errors.New("invalid token issuer")
	// ErrInvalidAudience indicates the JWT aud claim does not include the configured audience.
	ErrInvalidAudience = errors.New("invalid token audience")
	// ErrMissingPrincipal indicates the token contains no usable user principal claim.
	ErrMissingPrincipal = errors.New("token missing user principal")
	// ErrWeakKey indicates an RSA signing key has fewer than 2048 bits.
	ErrWeakKey = errors.New("RSA signing key below 2048-bit minimum")
)

const (
	defaultJWKSCacheTTL   = time.Hour
	defaultClockSkew      = 30 * time.Second
	minForceRefreshWindow = 10 * time.Second
	maxJWKSBodyBytes      = 1 << 20 // 1 MiB
)

// AudienceClaim handles RFC 7519 "aud" claims encoded as either a single JSON string or a string array.
type AudienceClaim []string

// UnmarshalJSON decodes a string or array of strings into AudienceClaim.
func (a *AudienceClaim) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		if single != "" {
			*a = AudienceClaim{single}
		} else {
			*a = nil
		}
		return nil
	}
	var multi []string
	if err := json.Unmarshal(data, &multi); err != nil {
		return fmt.Errorf("decode aud claim: %w", err)
	}
	*a = AudienceClaim(multi)
	return nil
}

// Contains reports whether target is present in the audience list.
func (a AudienceClaim) Contains(target string) bool {
	for _, v := range a {
		if v == target {
			return true
		}
	}
	return false
}

// Claims holds the verified Azure Entra ID OIDC JWT claims used for SSH certificate issuance.
type Claims struct {
	Issuer            string        `json:"iss"`
	Subject           string        `json:"sub"`
	Audience          AudienceClaim `json:"aud"`
	ExpiresAt         int64         `json:"exp"`
	NotBefore         int64         `json:"nbf,omitempty"`
	IssuedAt          int64         `json:"iat,omitempty"`
	PreferredUsername string        `json:"preferred_username,omitempty"`
	UPN               string        `json:"upn,omitempty"`
	Email             string        `json:"email,omitempty"`
	OID               string        `json:"oid,omitempty"`
	TenantID          string        `json:"tid,omitempty"`
	Nonce             string        `json:"nonce,omitempty"`
	Groups            []string      `json:"groups,omitempty"`
}

// Principal returns the normalized user principal identifier from the verified claims.
func (c *Claims) Principal() string {
	for _, candidate := range []string{c.PreferredUsername, c.UPN, c.Email, c.Subject} {
		trimmed := strings.TrimSpace(candidate)
		if trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// OIDCVerifierConfig configures the Azure Entra ID RS256 JWT/JWKS verifier.
type OIDCVerifierConfig struct {
	// Issuer is the expected "iss" claim (e.g. https://login.microsoftonline.com/<tenant>/v2.0).
	Issuer string
	// Audience is the expected "aud" claim (Azure Entra ID Application/Client ID).
	Audience string
	// JWKSURL is the Entra ID JWKS discovery endpoint
	// (e.g. https://login.microsoftonline.com/<tenant>/discovery/v2.0/keys).
	JWKSURL string
	// StaticKeys provides preloaded RSA public keys keyed by "kid" (or "" as fallback)
	// for offline tests or air-gapped deployments.
	StaticKeys map[string]*rsa.PublicKey
	// HTTPClient is used to fetch remote JWKS documents. Defaults to a 10s timeout client.
	HTTPClient *http.Client
	// CacheTTL controls how long remote JWKS keys stay cached. Defaults to 1 hour.
	CacheTTL time.Duration
	// ClockSkew is the allowed clock drift for exp/nbf validation. Defaults to 30 seconds.
	ClockSkew time.Duration
	// Now returns the current time. Defaults to time.Now.
	Now func() time.Time
}

// OIDCVerifier verifies RS256 Azure Entra ID JWTs using pure Go stdlib cryptography.
type OIDCVerifier struct {
	issuer     string
	audience   string
	jwksURL    string
	staticKeys map[string]*rsa.PublicKey
	httpClient *http.Client
	cacheTTL   time.Duration
	clockSkew  time.Duration
	now        func() time.Time

	mu          sync.RWMutex
	cachedKeys  map[string]*rsa.PublicKey
	cacheExpiry time.Time
	lastFetch   time.Time
}

// NewOIDCVerifier constructs a configured OIDCVerifier, failing closed if Issuer or Audience is empty.
func NewOIDCVerifier(cfg OIDCVerifierConfig) (*OIDCVerifier, error) {
	if strings.TrimSpace(cfg.Issuer) == "" {
		return nil, errors.New("OIDC Issuer is required")
	}
	if strings.TrimSpace(cfg.Audience) == "" {
		return nil, errors.New("OIDC Audience is required")
	}
	if cfg.JWKSURL == "" && len(cfg.StaticKeys) == 0 {
		return nil, errors.New("either JWKSURL or StaticKeys must be configured")
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}

	cacheTTL := cfg.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = defaultJWKSCacheTTL
	}

	clockSkew := cfg.ClockSkew
	if clockSkew < 0 {
		clockSkew = 0
	}
	if cfg.ClockSkew == 0 {
		clockSkew = defaultClockSkew
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	staticCopy := make(map[string]*rsa.PublicKey, len(cfg.StaticKeys))
	for k, v := range cfg.StaticKeys {
		if v != nil {
			if v.N == nil || v.N.BitLen() < 2048 {
				return nil, fmt.Errorf("%w: static key %q has %d bits", ErrWeakKey, k, v.N.BitLen())
			}
			staticCopy[k] = v
		}
	}

	return &OIDCVerifier{
		issuer:     strings.TrimSpace(cfg.Issuer),
		audience:   strings.TrimSpace(cfg.Audience),
		jwksURL:    strings.TrimSpace(cfg.JWKSURL),
		staticKeys: staticCopy,
		httpClient: client,
		cacheTTL:   cacheTTL,
		clockSkew:  clockSkew,
		now:        nowFn,
		cachedKeys: make(map[string]*rsa.PublicKey),
	}, nil
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ,omitempty"`
	Kid string `json:"kid,omitempty"`
}

// Verify parses and cryptographically verifies an RS256 JWT and validates its standard Entra ID claims.
func (v *OIDCVerifier) Verify(ctx context.Context, rawToken string) (*Claims, error) {
	rawToken = strings.TrimSpace(rawToken)
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, ErrMalformedToken
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid header encoding: %v", ErrMalformedToken, err)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return nil, fmt.Errorf("%w: invalid header JSON: %v", ErrMalformedToken, err)
	}
	if hdr.Alg != "RS256" {
		return nil, fmt.Errorf("%w: got %q, want RS256", ErrUnsupportedAlg, hdr.Alg)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid signature encoding: %v", ErrMalformedToken, err)
	}

	pubKey, err := v.resolveKey(ctx, hdr.Kid)
	if err != nil {
		return nil, err
	}

	signingInput := parts[0] + "." + parts[1]
	digest := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, digest[:], sigBytes); err != nil {
		return nil, ErrInvalidSignature
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid payload encoding: %v", ErrMalformedToken, err)
	}

	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("%w: invalid payload JSON: %v", ErrMalformedToken, err)
	}

	if err := v.validateClaims(&claims); err != nil {
		return nil, err
	}

	return &claims, nil
}

func (v *OIDCVerifier) validateClaims(claims *Claims) error {
	now := v.now()

	if claims.ExpiresAt <= 0 {
		return fmt.Errorf("%w: missing exp claim", ErrTokenExpired)
	}
	if now.After(time.Unix(claims.ExpiresAt, 0).Add(v.clockSkew)) {
		return ErrTokenExpired
	}

	if claims.NotBefore > 0 {
		if now.Add(v.clockSkew).Before(time.Unix(claims.NotBefore, 0)) {
			return ErrTokenNotYetValid
		}
	}

	if claims.Issuer != v.issuer {
		return fmt.Errorf("%w: got %q, want %q", ErrInvalidIssuer, claims.Issuer, v.issuer)
	}

	if !claims.Audience.Contains(v.audience) {
		return fmt.Errorf("%w: token aud %v does not contain %q", ErrInvalidAudience, []string(claims.Audience), v.audience)
	}

	if claims.Principal() == "" {
		return ErrMissingPrincipal
	}

	return nil
}

func (v *OIDCVerifier) resolveKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	if key, ok := v.staticKeys[kid]; ok {
		return key, nil
	}
	if kid == "" {
		if key, ok := v.staticKeys[""]; ok {
			return key, nil
		}
	}
	if key, ok := v.staticKeys[""]; ok && v.jwksURL == "" {
		return key, nil
	}

	if v.jwksURL == "" {
		return nil, fmt.Errorf("%w: kid=%q", ErrKeyNotFound, kid)
	}

	now := v.now()

	v.mu.RLock()
	if now.Before(v.cacheExpiry) {
		if key, ok := v.cachedKeys[kid]; ok {
			v.mu.RUnlock()
			return key, nil
		}
		if kid == "" && len(v.cachedKeys) == 1 {
			for _, key := range v.cachedKeys {
				v.mu.RUnlock()
				return key, nil
			}
		}
	}
	lastFetch := v.lastFetch
	v.mu.RUnlock()

	if !lastFetch.IsZero() && now.Before(lastFetch.Add(minForceRefreshWindow)) && now.Before(v.cacheExpiry) {
		return nil, fmt.Errorf("%w: kid=%q", ErrKeyNotFound, kid)
	}

	keys, err := v.fetchJWKS(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS: %w", err)
	}

	v.mu.Lock()
	v.cachedKeys = keys
	v.lastFetch = now
	v.cacheExpiry = now.Add(v.cacheTTL)
	v.mu.Unlock()

	if key, ok := keys[kid]; ok {
		return key, nil
	}
	if kid == "" && len(keys) == 1 {
		for _, key := range keys {
			return key, nil
		}
	}
	return nil, fmt.Errorf("%w: kid=%q", ErrKeyNotFound, kid)
}

type jwksDocument struct {
	Keys []jwkEntry `json:"keys"`
}

type jwkEntry struct {
	Kty string `json:"kty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (v *OIDCVerifier) fetchJWKS(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := v.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS endpoint returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBodyBytes))
	if err != nil {
		return nil, err
	}

	var doc jwksDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("parse JWKS JSON: %w", err)
	}

	parsed := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, entry := range doc.Keys {
		if entry.Kty != "RSA" || entry.N == "" || entry.E == "" {
			continue
		}
		if entry.Use != "" && entry.Use != "sig" {
			continue
		}
		pub, err := parseRSAPublicKeyFromJWK(entry.N, entry.E)
		if err != nil {
			continue
		}
		parsed[entry.Kid] = pub
	}
	if len(parsed) == 0 {
		return nil, errors.New("JWKS document contained no usable RSA signing keys")
	}
	return parsed, nil
}

func parseRSAPublicKeyFromJWK(nStr, eStr string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(nStr)
	if err != nil {
		return nil, fmt.Errorf("decode JWK n: %w", err)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eStr)
	if err != nil {
		return nil, fmt.Errorf("decode JWK e: %w", err)
	}

	n := new(big.Int).SetBytes(nBytes)
	eBig := new(big.Int).SetBytes(eBytes)
	if n.Sign() <= 0 || !eBig.IsInt64() {
		return nil, errors.New("invalid RSA modulus or exponent")
	}
	if n.BitLen() < 2048 {
		return nil, fmt.Errorf("%w: got %d bits", ErrWeakKey, n.BitLen())
	}
	e := int(eBig.Int64())
	if e < 3 || e%2 == 0 {
		return nil, errors.New("invalid RSA public exponent")
	}
	return &rsa.PublicKey{N: n, E: e}, nil
}
