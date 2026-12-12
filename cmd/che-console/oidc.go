// SPDX-License-Identifier: EPL-2.0

package main

import (
	"crypto/aes"
	"crypto/cipher"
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

	"github.com/elazzi/che-microk8s-extensions/pkg/sshca"
)

const oidcStateCookieName = "che_oidc_state"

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
	return err
}

func (a *authConfig) oidcEncKey() []byte {
	a.ensureSecret()
	sum := sha256.Sum256(a.SigningSecret)
	return sum[:]
}

func (a *authConfig) loadOIDCFile() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if strings.TrimSpace(a.OIDCFile) == "" {
		return nil
	}
	raw, err := os.ReadFile(a.OIDCFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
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
	if len(raw) < gcm.NonceSize() {
		return errors.New("corrupt encrypted oidc config")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return err
	}
	var cfg OIDCConfig
	if err := json.Unmarshal(plain, &cfg); err != nil {
		return err
	}
	a.OIDC = cfg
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
		_ = os.MkdirAll(dir, 0o750)
	}
	tmp := a.OIDCFile + ".tmp"
	if err := os.WriteFile(tmp, sealed, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.OIDCFile)
}

func fetchOIDCDiscovery(client *http.Client, issuerURL string) (*oidcDiscoveryDoc, error) {
	base := strings.TrimRight(strings.TrimSpace(issuerURL), "/")
	if base == "" {
		return nil, errors.New("issuer_url is required")
	}
	discURL := base + "/.well-known/openid-configuration"
	resp, err := client.Get(discURL)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", discURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return nil, fmt.Errorf("discovery HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var doc oidcDiscoveryDoc
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode discovery doc: %w", err)
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.JWKSURI == "" {
		return nil, errors.New("discovery document missing required endpoints (authorization_endpoint, token_endpoint, jwks_uri)")
	}
	return &doc, nil
}

func (a *authConfig) registerOIDCRoutes(mux *http.ServeMux) {
	httpClient := a.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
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
			var cfg OIDCConfig
			if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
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

	// Admin-only live OIDC Discovery + JWKS connectivity test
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
		var body struct {
			IssuerURL string `json:"issuer_url"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		issuer := strings.TrimSpace(body.IssuerURL)
		if issuer == "" {
			issuer = a.getOIDC().IssuerURL
		}
		doc, err := fetchOIDCDiscovery(httpClient, issuer)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		jwksResp, err := httpClient.Get(doc.JWKSURI)
		if err != nil {
			http.Error(w, fmt.Sprintf("fetch JWKS %s: %v", doc.JWKSURI, err), http.StatusBadGateway)
			return
		}
		defer jwksResp.Body.Close()
		var jwks struct {
			Keys []map[string]any `json:"keys"`
		}
		if err := json.NewDecoder(jwksResp.Body).Decode(&jwks); err != nil {
			http.Error(w, fmt.Sprintf("decode JWKS: %v", err), http.StatusBadGateway)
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

	// Initiate Entra ID OIDC Authorization Code redirect with CSRF state cookie
	mux.HandleFunc("/auth/oidc/login", func(w http.ResponseWriter, r *http.Request) {
		cfg := a.getOIDC()
		if !cfg.Enabled || cfg.IssuerURL == "" || cfg.ClientID == "" {
			http.Error(w, "Microsoft Entra ID OIDC is not enabled or configured", http.StatusBadRequest)
			return
		}
		doc, err := fetchOIDCDiscovery(httpClient, cfg.IssuerURL)
		if err != nil {
			http.Error(w, fmt.Sprintf("OIDC discovery failed: %v", err), http.StatusBadGateway)
			return
		}
		stateBytes := make([]byte, 16)
		_, _ = rand.Read(stateBytes)
		state := hex.EncodeToString(stateBytes)

		// RFC 7636 PKCE (S256) code_verifier + code_challenge
		verifierBytes := make([]byte, 32)
		_, _ = rand.Read(verifierBytes)
		codeVerifier := base64.RawURLEncoding.EncodeToString(verifierBytes)
		challengeSum := sha256.Sum256([]byte(codeVerifier))
		codeChallenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])

		http.SetCookie(w, &http.Cookie{
			Name:     oidcStateCookieName,
			Value:    state + "." + codeVerifier,
			Path:     "/",
			HttpOnly: true,
			Secure:   isHTTPS(r),
			SameSite: http.SameSiteLaxMode,
			MaxAge:   600,
		})
		redirectURI := cfg.RedirectURI
		if redirectURI == "" {
			scheme := "http"
			if isHTTPS(r) {
				scheme = "https"
			}
			redirectURI = fmt.Sprintf("%s://%s/auth/oidc/callback", scheme, r.Host)
		}
		q := url.Values{}
		q.Set("client_id", cfg.ClientID)
		q.Set("response_type", "code")
		q.Set("scope", cfg.Scopes)
		q.Set("redirect_uri", redirectURI)
		q.Set("state", state)
		q.Set("code_challenge", codeChallenge)
		q.Set("code_challenge_method", "S256")
		http.Redirect(w, r, doc.AuthorizationEndpoint+"?"+q.Encode(), http.StatusFound)
	})

	// Complete Entra ID OIDC Authorization Code callback: verify state, exchange code + PKCE verifier, verify RS256 id_token via JWKS!
	mux.HandleFunc("/auth/oidc/callback", func(w http.ResponseWriter, r *http.Request) {
		cfg := a.getOIDC()
		if !cfg.Enabled || cfg.IssuerURL == "" || cfg.ClientID == "" {
			http.Error(w, "OIDC not configured", http.StatusBadRequest)
			return
		}
		stateCookie, err := r.Cookie(oidcStateCookieName)
		gotState := r.URL.Query().Get("state")
		cookieState, codeVerifier := "", ""
		if err == nil {
			cookieState, codeVerifier, _ = strings.Cut(stateCookie.Value, ".")
		}
		if err != nil || gotState == "" || cookieState == "" || subtle.ConstantTimeCompare([]byte(cookieState), []byte(gotState)) != 1 {
			http.Error(w, "invalid OIDC state parameter (CSRF check failed)", http.StatusBadRequest)
			return
		}
		// Clear state cookie
		http.SetCookie(w, &http.Cookie{Name: oidcStateCookieName, Value: "", Path: "/", HttpOnly: true, Secure: isHTTPS(r), MaxAge: -1})

		code := strings.TrimSpace(r.URL.Query().Get("code"))
		if code == "" {
			http.Error(w, "missing authorization code", http.StatusBadRequest)
			return
		}
		doc, err := fetchOIDCDiscovery(httpClient, cfg.IssuerURL)
		if err != nil {
			http.Error(w, fmt.Sprintf("OIDC discovery failed: %v", err), http.StatusBadGateway)
			return
		}
		redirectURI := cfg.RedirectURI
		if redirectURI == "" {
			scheme := "http"
			if isHTTPS(r) {
				scheme = "https"
			}
			redirectURI = fmt.Sprintf("%s://%s/auth/oidc/callback", scheme, r.Host)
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
			http.Error(w, fmt.Sprintf("token exchange failed: %v", err), http.StatusBadGateway)
			return
		}
		defer tokResp.Body.Close()
		var tokDoc struct {
			IDToken string `json:"id_token"`
			Error   string `json:"error"`
			Desc    string `json:"error_description"`
		}
		if err := json.NewDecoder(tokResp.Body).Decode(&tokDoc); err != nil || tokResp.StatusCode != http.StatusOK || tokDoc.IDToken == "" {
			http.Error(w, fmt.Sprintf("token exchange rejected (%s): %s", tokDoc.Error, tokDoc.Desc), http.StatusUnauthorized)
			return
		}

		verifier, err := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{
			Issuer:     doc.Issuer,
			Audience:   cfg.ClientID,
			JWKSURL:    doc.JWKSURI,
			HTTPClient: httpClient,
		})
		if err != nil {
			http.Error(w, fmt.Sprintf("init OIDC verifier: %v", err), http.StatusInternalServerError)
			return
		}
		claims, err := verifier.Verify(r.Context(), tokDoc.IDToken)
		if err != nil {
			http.Error(w, fmt.Sprintf("id_token verification failed: %v", err), http.StatusUnauthorized)
			return
		}

		email := claims.Principal()
		a.syncGroupsWithLifecycle(email, "oidc", claims.Groups)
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
			Secure:   isHTTPS(r),
			SameSite: http.SameSiteLaxMode,
			MaxAge:   8 * 3600,
		})
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
}
