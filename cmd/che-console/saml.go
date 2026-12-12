// SPDX-License-Identifier: EPL-2.0

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/samlsp"
)

const maxSAMLACSFormBytes = 2 << 20 // 2 MiB

func (a *authConfig) getSAML() samlsp.Config {
	a.syncSAMLStateFromLifecycle(false)
	a.mu.RLock()
	defer a.mu.RUnlock()
	cfg := a.SAML
	if cfg.AdminGroup == "" {
		cfg.AdminGroup = "che-admins"
	}
	if cfg.GroupAttribute == "" {
		cfg.GroupAttribute = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"
	}
	return cfg
}

func (a *authConfig) setSAML(in samlsp.Config) error {
	a.syncSAMLStateFromLifecycle(true)
	a.mu.Lock()
	if strings.TrimSpace(in.IDPCertificate) == "" {
		in.IDPCertificate = a.SAML.IDPCertificate
	}
	if strings.TrimSpace(in.AdminGroup) == "" {
		in.AdminGroup = "che-admins"
	}
	if strings.TrimSpace(in.GroupAttribute) == "" {
		in.GroupAttribute = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"
	}
	a.SAML = in
	err := a.persistSAMLLocked()
	a.mu.Unlock()
	if err == nil {
		a.pushSAMLStateToLifecycle()
	}
	return err
}

func (a *authConfig) loadSAMLFile() error {
	a.mu.Lock()
	if strings.TrimSpace(a.SAMLFile) != "" {
		raw, err := os.ReadFile(a.SAMLFile)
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
				return errors.New("corrupt encrypted saml file")
			}
			pt, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
			if err != nil {
				a.mu.Unlock()
				return err
			}
			var cfg samlsp.Config
			if err := json.Unmarshal(pt, &cfg); err != nil {
				a.mu.Unlock()
				return err
			}
			a.SAML = cfg
		}
	}
	a.mu.Unlock()
	a.syncSAMLStateFromLifecycle(true)
	return nil
}

func (a *authConfig) persistSAMLLocked() error {
	if strings.TrimSpace(a.SAMLFile) == "" {
		return nil
	}
	if dir := filepath.Dir(a.SAMLFile); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	pt, err := json.Marshal(a.SAML)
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
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	ct := gcm.Seal(nonce, nonce, pt, nil)
	tmp := a.SAMLFile + ".tmp"
	if err := os.WriteFile(tmp, ct, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.SAMLFile)
}

func (a *authConfig) syncGroupsWithLifecycle(email, source string, groups []string) {
	base := strings.TrimRight(strings.TrimSpace(a.LifecycleURL), "/")
	if base == "" || len(groups) == 0 {
		return
	}
	body, err := json.Marshal(map[string]any{
		"email":  email,
		"source": source,
		"groups": groups,
	})
	if err != nil {
		return
	}
	client := a.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	hdrs := map[string]string{"Content-Type": "application/json"}
	if tok := a.internalToken(); tok != "" {
		hdrs["X-Che-Internal-Token"] = tok
	}
	resp, err := doLifecycleRequest(client, base, http.MethodPost, "/v1/groups/sync", body, hdrs)
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}

func (a *authConfig) registerSAMLRoutes(mux *http.ServeMux) {
	if a.SAMLService == nil {
		a.SAMLService = samlsp.NewService()
	}

	// Admin-only SAML 2.0 configuration API
	mux.HandleFunc("/admin/saml", func(w http.ResponseWriter, r *http.Request) {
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
			a.syncSAMLStateFromLifecycle(true)
			cfg := a.getSAML()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"enabled":             cfg.Enabled,
				"entity_id":           cfg.EntityID,
				"idp_sso_url":         cfg.IDPSSOURL,
				"idp_certificate_set": strings.TrimSpace(cfg.IDPCertificate) != "",
				"acs_url":             cfg.ACSURL,
				"user_attribute":      cfg.UserAttribute,
				"group_attribute":     cfg.GroupAttribute,
				"auto_create_users":   cfg.AutoCreateUsers,
				"default_group":       cfg.DefaultGroup,
				"admin_group":         cfg.AdminGroup,
				"allow_idp_initiated": cfg.AllowIDPInit,
			})
		case http.MethodPut, http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
			var in samlsp.Config
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if strings.TrimSpace(in.IDPCertificate) != "" {
				if _, err := samlsp.ParseIDPCertificate(in.IDPCertificate); err != nil {
					http.Error(w, fmt.Sprintf("invalid IdP certificate: %v", err), http.StatusBadRequest)
					return
				}
			}
			if err := a.setSAML(in); err != nil {
				http.Error(w, fmt.Sprintf("persist saml config: %v", err), http.StatusInternalServerError)
				return
			}
			cfg := a.getSAML()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":    "saved",
				"enabled":   cfg.Enabled,
				"entity_id": cfg.EntityID,
			})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	// SAML 2.0 SP Metadata XML (public so Entra ID / Okta / ADFS can import it)
	mux.HandleFunc("/auth/saml/metadata", func(w http.ResponseWriter, r *http.Request) {
		cfg := a.getSAML()
		if cfg.EntityID == "" || cfg.ACSURL == "" {
			baseURL, err := a.resolvePublicBaseURL(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if cfg.EntityID == "" {
				cfg.EntityID = baseURL + "/auth/saml/metadata"
			}
			if cfg.ACSURL == "" {
				cfg.ACSURL = baseURL + "/auth/saml/acs"
			}
		}
		md, err := a.SAMLService.GenerateMetadata(cfg)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
		_, _ = io.WriteString(w, md)
	})

	// SP-initiated SAML 2.0 HTTP-Redirect login
	mux.HandleFunc("/auth/saml/login", func(w http.ResponseWriter, r *http.Request) {
		cfg := a.getSAML()
		if !cfg.Enabled || cfg.IDPSSOURL == "" {
			http.Error(w, "SAML 2.0 SSO is not enabled or configured", http.StatusBadRequest)
			return
		}
		if cfg.ACSURL == "" {
			baseURL, err := a.resolvePublicBaseURL(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			cfg.ACSURL = baseURL + "/auth/saml/acs"
		}
		if cfg.EntityID == "" {
			cfg.EntityID = strings.TrimSuffix(cfg.ACSURL, "/acs") + "/metadata"
		}
		redirURL, _, err := a.SAMLService.CreateRedirectURL(cfg, "/")
		if err != nil {
			http.Error(w, fmt.Sprintf("SAML AuthnRequest failed: %v", err), http.StatusBadRequest)
			return
		}
		a.recordSAMLRequestIDState()
		http.Redirect(w, r, redirURL, http.StatusFound)
	})

	// SAML 2.0 Assertion Consumer Service (HTTP-POST)
	mux.HandleFunc("/auth/saml/acs", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required for SAML ACS", http.StatusMethodNotAllowed)
			return
		}
		a.syncSAMLStateFromLifecycle(true)
		cfg := a.getSAML()
		if !cfg.Enabled {
			http.Error(w, "SAML 2.0 SSO is not enabled", http.StatusForbidden)
			return
		}
		if cfg.ACSURL == "" || cfg.EntityID == "" {
			baseURL, err := a.resolvePublicBaseURL(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if cfg.ACSURL == "" {
				cfg.ACSURL = baseURL + "/auth/saml/acs"
			}
			if cfg.EntityID == "" {
				cfg.EntityID = baseURL + "/auth/saml/metadata"
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxSAMLACSFormBytes)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid or oversized SAML form body", http.StatusBadRequest)
			return
		}
		samlResp := r.FormValue("SAMLResponse")
		if samlResp == "" {
			http.Error(w, "missing SAMLResponse", http.StatusBadRequest)
			return
		}
		a.syncSAMLStateBeforeACS()
		res, err := a.SAMLService.Authenticate(samlResp, cfg)
		if err != nil {
			a.emitAuditEvent(r, "auth.login.failed", "", nil, "denied", "saml_acs_failed")
			http.Error(w, fmt.Sprintf("SAML authentication failed: %v", err), http.StatusUnauthorized)
			return
		}
		a.pushSAMLStateAfterACS(res.InResponseTo)
		if a.isUserRevoked(res.Username) {
			a.emitAuditEvent(r, "auth.login.failed", res.Username, res.Groups, "denied", "account_revoked")
			http.Error(w, "user account is deactivated or revoked", http.StatusForbidden)
			return
		}

		// JIT auto-create local account if enabled
		if cfg.AutoCreateUsers {
			a.syncUsersStateFromLifecycle(true)
			key := strings.ToLower(res.Username)
			created := false
			a.mu.Lock()
			if a.Accounts == nil {
				a.Accounts = make(map[string]localAccount)
			}
			if _, exists := a.Accounts[key]; !exists {
				a.Accounts[key] = localAccount{
					Email:  res.Username,
					Groups: res.Groups,
					Active: true,
				}
				a.persistUsersFileOnlyLocked()
				created = true
			}
			a.mu.Unlock()
			if created {
				a.pushUsersStateToLifecycle()
			}
		}

		// Auto-sync SAML groups -> Enterprise Groups & Teams in che-lifecycle-controller
		a.syncGroupsWithLifecycle(res.Username, "saml", res.Groups)
		a.emitAuditEvent(r, "auth.saml.login", res.Username, res.Groups, "allowed", "saml2_acs")

		role := a.roleForGroups(res.Groups)
		if cfg.AdminGroup != "" {
			for _, g := range res.Groups {
				if strings.EqualFold(strings.TrimSpace(g), strings.TrimSpace(cfg.AdminGroup)) {
					role = "admin"
					break
				}
			}
		}

		tok := a.signSession(sessionUser{
			Email:  res.Username,
			Groups: res.Groups,
			Role:   role,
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
