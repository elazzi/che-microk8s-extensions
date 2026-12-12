// SPDX-License-Identifier: EPL-2.0

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/netguard"
	"github.com/elazzi/che-microk8s-extensions/pkg/sshca"
)

const (
	oidcStateCookieName = "che_oidc_state"
	maxOIDCRespBytes    = 256 << 10 // 256 KiB
)

// OIDCConfig holds hot-reloadable Microsoft Entra ID OIDC settings managed via Admin UI.
type OIDCConfig struct {
	Enabled      bool   `json:"enabled"`
	TenantID     string `json:"tenant_id"`
	IssuerURL    string `json:"issuer_url"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret,omitempty"`
	RedirectURI  string `json:"redirect_uri"`
	Scopes       string `json:"scopes"`
	GroupsClaim  string `json:"groups_claim"`
	AdminGroup   string `json:"admin_group"`
}

type oidcDiscoveryDoc struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

func (a *authConfig) getOIDC() OIDCConfig {
	a.syncOIDCStateFromLifecycle(false)
	a.mu.RLock()
	defer a.mu.RUnlock()
	cfg := a.OIDC
	if cfg.Scopes == "" {
		cfg.Scopes = "openid profile email"
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	if cfg.AdminGroup == "" {
		cfg.AdminGroup = "che-admins"
	}
	if cfg.IssuerURL == "" && cfg.TenantID != "" {
		cfg.IssuerURL = fmt.Sprintf("https://login.microsoftonline.com/%s/v2.0", strings.TrimSpace(cfg.TenantID))
	}
	return cfg
}

func (a *authConfig) setOIDC(in OIDCConfig) error {
	a.syncOIDCStateFromLifecycle(true)
	a.mu.Lock()
	if strings.TrimSpace(in.ClientSecret) == "" {
		in.ClientSecret = a.OIDC.ClientSecret
	}
	if strings.TrimSpace(in.IssuerURL) == "" && strings.TrimSpace(in.TenantID) != "" {
		in.IssuerURL = fmt.Sprintf("https://login.microsoftonline.com/%s/v2.0", strings.TrimSpace(in.TenantID))
	}
	if strings.TrimSpace(in.Scopes) == "" {
		in.Scopes = "openid profile email"
	}
	if strings.TrimSpace(in.GroupsClaim) == "" {
		in.GroupsClaim = "groups"
	}
	if strings.TrimSpace(in.AdminGroup) == "" {
		in.AdminGroup = "che-admins"
	}
	a.OIDC = in
	if in.AdminGroup != "" {
		a.AdminGroups = []string{in.AdminGroup}
	}
	err := a.persistOIDCLocked()
	a.mu.Unlock()
	if err == nil {
		a.pushOIDCStateToLifecycle()
	}
	return err
}

func (a *authConfig) oidcEncKey() []byte {
	a.ensureSecret()
	sum := sha256.Sum256(a.SigningSecret)
	return sum[:]
}

func (a *authConfig) loadOIDCFile() error {
	a.mu.Lock()
	if strings.TrimSpace(a.OIDCFile) != "" {
		raw, err := os.ReadFile(a.OIDCFile)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				a.mu.Unlock()
				return err
			}
		} else {
			blk, err := aes.NewCipher(a.oidcEncKey())
			if err != nil {
				a.mu.Unlock()
				return err
			}
			gcm, err := cipher.NewGCM(blk)
			if err != nil {
				a.mu.Unlock()
				return err
			}
			if len(raw) < gcm.NonceSize() {
				a.mu.Unlock()
				return errors.New("corrupt encrypted oidc config")
			}
			plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
			if err != nil {
				a.mu.Unlock()
				return err
			}
			var cfg OIDCConfig
			if err := json.Unmarshal(plain, &cfg); err != nil {
				a.mu.Unlock()
				return err
			}
			a.OIDC = cfg
		}
	}
	a.mu.Unlock()
	a.syncOIDCStateFromLifecycle(true)
	return nil
}

func (a *authConfig) persistOIDCLocked() error {
	if strings.TrimSpace(a.OIDCFile) == "" {
		return nil
	}
	plain, err := json.Marshal(a.OIDC)
	if err != nil {
		return err
	}
	blk, err := aes.NewCipher(a.oidcEncKey())
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	sealed := gcm.Seal(nonce, nonce, plain, nil)
	if dir := filepath.Dir(a.OIDCFile); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	tmp := a.OIDCFile + ".tmp"
	if err := os.WriteFile(tmp, sealed, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.OIDCFile)
}

func validateOIDCEndpointScheme(rawURL string, allowHTTP bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid OIDC endpoint URL %q", rawURL)
	}
	if u.Scheme == "https" {
		return nil
	}
	if allowHTTP && u.Scheme == "http" {
		return nil
	}
	return fmt.Errorf("OIDC URL %q must use https://", rawURL)
}

func isMultiTenantEntraBase(base string) (string, bool) {
	trimmed := strings.TrimRight(strings.TrimSpace(base), "/")
	lower := strings.ToLower(trimmed)
	for _, suffix := range []string{"/common/v2.0", "/organizations/v2.0"} {
		if strings.HasSuffix(lower, suffix) {
			return trimmed[:len(trimmed)-len(suffix)], true
		}
	}
	return "", false
}

func isCanonicalUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func resolveExpectedOIDCIssuer(cfg OIDCConfig, discoveredIssuer, rawIDToken string) (string, error) {
	prefix, multi := isMultiTenantEntraBase(cfg.IssuerURL)
	if !multi {
		return discoveredIssuer, nil
	}
	discClean := strings.TrimRight(strings.TrimSpace(discoveredIssuer), "/")
	if !strings.EqualFold(discClean, prefix+"/{tenantid}/v2.0") {
		return discoveredIssuer, nil
	}
	parts := strings.Split(strings.TrimSpace(rawIDToken), ".")
	if len(parts) != 3 || parts[1] == "" {
		return "", errors.New("malformed OIDC id_token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errors.New("invalid OIDC id_token payload encoding")
	}
	var unverified struct {
		Issuer   string `json:"iss"`
		TenantID string `json:"tid"`
	}
	if err := json.Unmarshal(payload, &unverified); err != nil {
		return "", errors.New("invalid OIDC id_token payload JSON")
	}
	issTrimmed := strings.TrimRight(strings.TrimSpace(unverified.Issuer), "/")
	wantPrefix := prefix + "/"
	const wantSuffix = "/v2.0"
	if len(issTrimmed) <= len(wantPrefix)+len(wantSuffix) ||
		!strings.EqualFold(issTrimmed[:len(wantPrefix)], wantPrefix) ||
		!strings.EqualFold(issTrimmed[len(issTrimmed)-len(wantSuffix):], wantSuffix) {
		return "", fmt.Errorf("OIDC id_token issuer %q does not match multi-tenant authority %q", unverified.Issuer, prefix)
	}
	tenantUUID := issTrimmed[len(wantPrefix) : len(issTrimmed)-len(wantSuffix)]
	if !isCanonicalUUID(tenantUUID) {
		return "", fmt.Errorf("OIDC id_token issuer tenant %q is not a valid UUID", tenantUUID)
	}
	if tid := strings.TrimSpace(unverified.TenantID); tid != "" && !strings.EqualFold(tid, tenantUUID) {
		return "", errors.New("OIDC id_token tid claim does not match issuer tenant UUID")
	}
	if cfgTenant := strings.TrimSpace(cfg.TenantID); cfgTenant != "" &&
		!strings.EqualFold(cfgTenant, "common") &&
		!strings.EqualFold(cfgTenant, "organizations") &&
		!strings.EqualFold(cfgTenant, tenantUUID) {
		return "", fmt.Errorf("OIDC id_token tenant %q does not match configured tenant_id %q", tenantUUID, cfgTenant)
	}
	return strings.TrimSpace(unverified.Issuer), nil
}

func fetchOIDCDiscovery(client *http.Client, issuerURL string, allowHTTP bool) (*oidcDiscoveryDoc, error) {
	base := strings.TrimRight(strings.TrimSpace(issuerURL), "/")
	if base == "" {
		return nil, errors.New("issuer_url is required")
	}
	if err := validateOIDCEndpointScheme(base, allowHTTP); err != nil {
		return nil, err
	}
	discURL := base + "/.well-known/openid-configuration"
	resp, err := client.Get(discURL)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return nil, fmt.Errorf("OIDC discovery endpoint returned HTTP %d", resp.StatusCode)
	}
	var doc oidcDiscoveryDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOIDCRespBytes)).Decode(&doc); err != nil {
		return nil, errors.New("invalid OIDC discovery JSON document")
	}
	gotIssuer := strings.TrimRight(strings.TrimSpace(doc.Issuer), "/")
	issuerMatches := gotIssuer == base
	if !issuerMatches {
		if prefix, multi := isMultiTenantEntraBase(base); multi {
			issuerMatches = strings.EqualFold(gotIssuer, prefix+"/{tenantid}/v2.0")
		}
	}
	if !issuerMatches {
		return nil, fmt.Errorf("OIDC discovery issuer mismatch: got %q, expected %q", doc.Issuer, base)
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.JWKSURI == "" {
		return nil, errors.New("discovery document missing required endpoints (authorization_endpoint, token_endpoint, jwks_uri)")
	}
	for _, ep := range []string{doc.AuthorizationEndpoint, doc.TokenEndpoint, doc.JWKSURI} {
		if err := validateOIDCEndpointScheme(ep, allowHTTP); err != nil {
			return nil, err
		}
	}
	return &doc, nil
}

func (a *authConfig) signOIDCStateCookie(state, codeVerifier, nonce string) string {
	payload := state + "." + codeVerifier + "." + nonce
	mac := hmac.New(sha256.New, a.SigningSecret)
	_, _ = mac.Write([]byte(payload))
	return payload + "." + hex.EncodeToString(mac.Sum(nil))
}

func (a *authConfig) parseOIDCStateCookie(val string) (state, codeVerifier, nonce string, ok bool) {
	parts := strings.Split(strings.TrimSpace(val), ".")
	if len(parts) != 4 || parts[0] == "" || parts[1] == "" || parts[2] == "" || parts[3] == "" {
		return "", "", "", false
	}
	payload := parts[0] + "." + parts[1] + "." + parts[2]
	mac := hmac.New(sha256.New, a.SigningSecret)
	_, _ = mac.Write([]byte(payload))
	expected := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(parts[3]), []byte(expected)) != 1 {
		return "", "", "", false
	}
	return parts[0], parts[1], parts[2], true
}

func (a *authConfig) registerOIDCRoutes(mux *http.ServeMux) {
	httpClient := a.HTTPClient
	allowHTTPForTest := a.HTTPClient != nil || a.AllowLoopbackOIDC
	if httpClient == nil {
		httpClient = netguard.NewSafeHTTPClient(10*time.Second, a.AllowLoopbackOIDC)
	}

	// Admin-only OIDC configuration CRUD (never returns plaintext client_secret)
	mux.HandleFunc("/admin/oidc", func(w http.ResponseWriter, r *http.Request) {
		u, ok := a.currentUser(r)
		if !ok {
			http.Error(w, `{"error":"authentication required"}`, http.StatusUnauthorized)
			return
		}
		if u.Role != "admin" {
			http.Error(w, `{"error":"forbidden: admin role required"}`, http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			a.syncOIDCStateFromLifecycle(true)
			cfg := a.getOIDC()
			hasSecret := strings.TrimSpace(cfg.ClientSecret) != ""
			cfg.ClientSecret = ""
			_ = json.NewEncoder(w).Encode(map[string]any{
				"enabled":           cfg.Enabled,
				"tenant_id":         cfg.TenantID,
				"issuer_url":        cfg.IssuerURL,
				"client_id":         cfg.ClientID,
				"client_secret_set": hasSecret,
				"redirect_uri":      cfg.RedirectURI,
				"scopes":            cfg.Scopes,
				"groups_claim":      cfg.GroupsClaim,
				"admin_group":       cfg.AdminGroup,
			})
		case http.MethodPut, http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
			var cfg OIDCConfig
			if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if iss := strings.TrimSpace(cfg.IssuerURL); iss != "" {
				if err := validateOIDCEndpointScheme(iss, allowHTTPForTest); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
			}
			if err := a.setOIDC(cfg); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "saved", "enabled": cfg.Enabled, "issuer_url": a.getOIDC().IssuerURL})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	// Admin-only live OIDC Discovery + JWKS connectivity test (SSRF-guarded, no raw body leak)
	mux.HandleFunc("/admin/oidc/test", func(w http.ResponseWriter, r *http.Request) {
		u, ok := a.currentUser(r)
		if !ok {
			http.Error(w, `{"error":"authentication required"}`, http.StatusUnauthorized)
			return
		}
		if u.Role != "admin" {
			http.Error(w, `{"error":"forbidden: admin role required"}`, http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
		var body struct {
			IssuerURL string `json:"issuer_url"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		issuer := strings.TrimSpace(body.IssuerURL)
		if issuer == "" {
			issuer = a.getOIDC().IssuerURL
		}
		doc, err := fetchOIDCDiscovery(httpClient, issuer, allowHTTPForTest)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		jwksResp, err := httpClient.Get(doc.JWKSURI)
		if err != nil {
			http.Error(w, "failed to reach JWKS endpoint", http.StatusBadGateway)
			return
		}
		defer jwksResp.Body.Close()
		if jwksResp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(jwksResp.Body, 4<<10))
			http.Error(w, fmt.Sprintf("JWKS endpoint returned HTTP %d", jwksResp.StatusCode), http.StatusBadGateway)
			return
		}
		var jwks struct {
			Keys []map[string]any `json:"keys"`
		}
		if err := json.NewDecoder(io.LimitReader(jwksResp.Body, maxOIDCRespBytes)).Decode(&jwks); err != nil {
			http.Error(w, "invalid JWKS JSON document", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":                 "ok",
			"issuer":                 doc.Issuer,
			"authorization_endpoint": doc.AuthorizationEndpoint,
			"token_endpoint":         doc.TokenEndpoint,
			"jwks_uri":               doc.JWKSURI,
			"jwks_keys":              len(jwks.Keys),
		})
	})

	// Initiate Entra ID OIDC Authorization Code redirect with HMAC-signed CSRF state, PKCE S256 & nonce
	mux.HandleFunc("/auth/oidc/login", func(w http.ResponseWriter, r *http.Request) {
		cfg := a.getOIDC()
		if !cfg.Enabled || cfg.IssuerURL == "" || cfg.ClientID == "" {
			http.Error(w, "Microsoft Entra ID OIDC is not enabled or configured", http.StatusBadRequest)
			return
		}
		doc, err := fetchOIDCDiscovery(httpClient, cfg.IssuerURL, allowHTTPForTest)
		if err != nil {
			http.Error(w, fmt.Sprintf("OIDC discovery failed: %v", err), http.StatusBadGateway)
			return
		}
		stateBytes := make([]byte, 16)
		_, _ = rand.Read(stateBytes)
		state := hex.EncodeToString(stateBytes)

		nonceBytes := make([]byte, 16)
		_, _ = rand.Read(nonceBytes)
		nonce := hex.EncodeToString(nonceBytes)

		// RFC 7636 PKCE (S256) code_verifier + code_challenge
		verifierBytes := make([]byte, 32)
		_, _ = rand.Read(verifierBytes)
		codeVerifier := base64.RawURLEncoding.EncodeToString(verifierBytes)
		challengeSum := sha256.Sum256([]byte(codeVerifier))
		codeChallenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])

		http.SetCookie(w, &http.Cookie{
			Name:     oidcStateCookieName,
			Value:    a.signOIDCStateCookie(state, codeVerifier, nonce),
			Path:     "/",
			HttpOnly: true,
			Secure:   a.isHTTPS(r),
			SameSite: http.SameSiteLaxMode,
			MaxAge:   600,
		})
		redirectURI := strings.TrimSpace(cfg.RedirectURI)
		if redirectURI == "" {
			baseURL, err := a.resolvePublicBaseURL(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			redirectURI = baseURL + "/auth/oidc/callback"
		}
		q := url.Values{}
		q.Set("client_id", cfg.ClientID)
		q.Set("response_type", "code")
		q.Set("scope", cfg.Scopes)
		q.Set("redirect_uri", redirectURI)
		q.Set("state", state)
		q.Set("nonce", nonce)
		q.Set("code_challenge", codeChallenge)
		q.Set("code_challenge_method", "S256")
		http.Redirect(w, r, doc.AuthorizationEndpoint+"?"+q.Encode(), http.StatusFound)
	})

	// Complete Entra ID OIDC Authorization Code callback: verify state, PKCE, RS256 JWKS, nonce & SCIM revocation!
	mux.HandleFunc("/auth/oidc/callback", func(w http.ResponseWriter, r *http.Request) {
		cfg := a.getOIDC()
		if !cfg.Enabled || cfg.IssuerURL == "" || cfg.ClientID == "" {
			http.Error(w, "OIDC not configured", http.StatusBadRequest)
			return
		}
		stateCookie, err := r.Cookie(oidcStateCookieName)
		gotState := r.URL.Query().Get("state")
		cookieState, codeVerifier, expectedNonce, validCookie := "", "", "", false
		if err == nil {
			cookieState, codeVerifier, expectedNonce, validCookie = a.parseOIDCStateCookie(stateCookie.Value)
		}
		if !validCookie || gotState == "" || subtle.ConstantTimeCompare([]byte(cookieState), []byte(gotState)) != 1 {
			http.Error(w, "invalid OIDC state parameter (CSRF check failed)", http.StatusBadRequest)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     oidcStateCookieName,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			Secure:   a.isHTTPS(r),
			SameSite: http.SameSiteLaxMode,
			MaxAge:   -1,
		})

		code := strings.TrimSpace(r.URL.Query().Get("code"))
		if code == "" {
			http.Error(w, "missing authorization code", http.StatusBadRequest)
			return
		}
		doc, err := fetchOIDCDiscovery(httpClient, cfg.IssuerURL, allowHTTPForTest)
		if err != nil {
			http.Error(w, "OIDC discovery failed", http.StatusBadGateway)
			return
		}
		redirectURI := strings.TrimSpace(cfg.RedirectURI)
		if redirectURI == "" {
			baseURL, err := a.resolvePublicBaseURL(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			redirectURI = baseURL + "/auth/oidc/callback"
		}

		form := url.Values{}
		form.Set("grant_type", "authorization_code")
		form.Set("code", code)
		form.Set("client_id", cfg.ClientID)
		if cfg.ClientSecret != "" {
			form.Set("client_secret", cfg.ClientSecret)
		}
		if codeVerifier != "" {
			form.Set("code_verifier", codeVerifier)
		}
		form.Set("redirect_uri", redirectURI)

		tokResp, err := httpClient.PostForm(doc.TokenEndpoint, form)
		if err != nil {
			http.Error(w, "OIDC token exchange failed", http.StatusBadGateway)
			return
		}
		defer tokResp.Body.Close()
		var tokDoc struct {
			IDToken string `json:"id_token"`
			Error   string `json:"error"`
		}
		if err := json.NewDecoder(io.LimitReader(tokResp.Body, maxOIDCRespBytes)).Decode(&tokDoc); err != nil || tokResp.StatusCode != http.StatusOK || tokDoc.IDToken == "" {
			errCode := strings.TrimSpace(tokDoc.Error)
			if errCode == "" || len(errCode) > 64 {
				errCode = "invalid_grant"
			}
			http.Error(w, fmt.Sprintf("OIDC token exchange rejected (%s)", errCode), http.StatusUnauthorized)
			return
		}

		expectedIssuer, err := resolveExpectedOIDCIssuer(cfg, doc.Issuer, tokDoc.IDToken)
		if err != nil {
			a.emitAuditEvent(r, "auth.login.failed", "", nil, "denied", "oidc_issuer_invalid")
			http.Error(w, fmt.Sprintf("id_token verification failed: %v", err), http.StatusUnauthorized)
			return
		}
		verifier, err := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{
			Issuer:     expectedIssuer,
			Audience:   cfg.ClientID,
			JWKSURL:    doc.JWKSURI,
			HTTPClient: httpClient,
		})
		if err != nil {
			http.Error(w, "OIDC verifier initialization failed", http.StatusInternalServerError)
			return
		}
		claims, err := verifier.Verify(r.Context(), tokDoc.IDToken)
		if err != nil {
			a.emitAuditEvent(r, "auth.login.failed", "", nil, "denied", "oidc_token_invalid")
			http.Error(w, fmt.Sprintf("id_token verification failed: %v", err), http.StatusUnauthorized)
			return
		}
		if expectedNonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
			a.emitAuditEvent(r, "auth.login.failed", claims.Principal(), nil, "denied", "oidc_nonce_mismatch")
			http.Error(w, "invalid or missing OIDC id_token nonce", http.StatusUnauthorized)
			return
		}

		email := claims.Principal()
		if a.isUserRevoked(email) {
			a.emitAuditEvent(r, "auth.login.failed", email, claims.Groups, "denied", "account_revoked")
			http.Error(w, "user account is deactivated or revoked", http.StatusForbidden)
			return
		}
		a.syncGroupsWithLifecycle(email, "oidc", claims.Groups)
		a.emitAuditEvent(r, "auth.oidc.login", email, claims.Groups, "allowed", "entra_oidc")
		tok := a.signSession(sessionUser{
			Email:  email,
			Groups: claims.Groups,
			Role:   a.roleForGroups(claims.Groups),
			Exp:    time.Now().Add(8 * time.Hour).Unix(),
		})
		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookieName,
			Value:    tok,
			Path:     "/",
			HttpOnly: true,
			Secure:   a.isHTTPS(r),
			SameSite: http.SameSiteLaxMode,
			MaxAge:   8 * 3600,
		})
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
}
