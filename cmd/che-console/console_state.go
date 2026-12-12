// SPDX-License-Identifier: EPL-2.0

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/samlsp"
)

const consoleStateCacheTTL = 400 * time.Millisecond

type encryptedConsoleStateEnvelope struct {
	CiphertextB64 string `json:"ciphertext_b64"`
	UpdatedAt     int64  `json:"updated_at"`
}

type consoleRevocationState struct {
	RevokedJTIs  map[string]int64 `json:"revoked_jtis,omitempty"`
	RevokedUsers []string         `json:"revoked_users,omitempty"`
}

type consoleSAMLState struct {
	RequestIDs         map[string]int64 `json:"request_ids"`
	ConsumedAssertions map[string]int64 `json:"consumed_assertions,omitempty"`
}

func (a *authConfig) consoleStateClient() (string, *http.Client) {
	a.mu.RLock()
	base := strings.TrimRight(strings.TrimSpace(a.LifecycleURL), "/")
	client := a.HTTPClient
	a.mu.RUnlock()
	if client == nil {
		client = &http.Client{Timeout: 1200 * time.Millisecond}
	}
	return base, client
}

func (a *authConfig) consoleStateHeaders(jsonBody bool) map[string]string {
	hdrs := map[string]string{
		"X-Che-Role":        "admin",
		"X-Forwarded-Email": "system:che-console",
	}
	if jsonBody {
		hdrs["Content-Type"] = "application/json"
	}
	if tok := a.internalToken(); tok != "" {
		hdrs["X-Che-Internal-Token"] = tok
	}
	return hdrs
}

func (a *authConfig) getConsoleStateRaw(key string) ([]byte, int, error) {
	base, client := a.consoleStateClient()
	if base == "" || strings.TrimSpace(key) == "" {
		return nil, 0, nil
	}
	resp, err := doLifecycleRequest(client, base, http.MethodGet, "/v1/internal/console-state/"+strings.TrimSpace(key), nil, a.consoleStateHeaders(false))
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<10))
		return nil, resp.StatusCode, nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return raw, http.StatusOK, nil
}

func (a *authConfig) putConsoleStateRaw(key string, payload []byte) error {
	base, client := a.consoleStateClient()
	if base == "" || strings.TrimSpace(key) == "" || len(payload) == 0 {
		return nil
	}
	resp, err := doLifecycleRequest(client, base, http.MethodPut, "/v1/internal/console-state/"+strings.TrimSpace(key), payload, a.consoleStateHeaders(true))
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<10))
	_ = resp.Body.Close()
	return nil
}

// consoleStateEncKey derives a 32-byte AES-256-GCM key shared across all che-console
// replicas in an HA cluster (preferring shared CHE_INTERNAL_API_TOKEN when configured,
// falling back to the HMAC session SigningSecret).
func (a *authConfig) consoleStateEncKey() []byte {
	if tok := a.internalToken(); tok != "" {
		sum := sha256.Sum256([]byte("che-console-state-v1:" + tok))
		return sum[:]
	}
	a.mu.Lock()
	key := a.oidcEncKey()
	a.mu.Unlock()
	return key
}

func (a *authConfig) sealConsoleStateJSON(v any) ([]byte, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(a.consoleStateEncKey())
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nonce, nonce, plain, nil)
	return json.Marshal(encryptedConsoleStateEnvelope{
		CiphertextB64: base64.StdEncoding.EncodeToString(sealed),
		UpdatedAt:     time.Now().UnixMilli(),
	})
}

func (a *authConfig) openConsoleStateJSON(raw []byte, dst any) error {
	var env encryptedConsoleStateEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return err
	}
	if strings.TrimSpace(env.CiphertextB64) == "" {
		return errors.New("empty console-state ciphertext")
	}
	sealed, err := base64.StdEncoding.DecodeString(env.CiphertextB64)
	if err != nil {
		return err
	}
	blk, err := aes.NewCipher(a.consoleStateEncKey())
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return err
	}
	if len(sealed) < gcm.NonceSize() {
		return errors.New("corrupt console-state ciphertext")
	}
	plain, err := gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, dst)
}

func cloneLocalAccounts(src map[string]localAccount) map[string]localAccount {
	out := make(map[string]localAccount, len(src))
	for k, v := range src {
		cp := v
		if v.Groups != nil {
			cp.Groups = append([]string(nil), v.Groups...)
		}
		out[k] = cp
	}
	return out
}

func (a *authConfig) pushUsersStateToLifecycle() {
	a.mu.Lock()
	a.Accounts, _ = normalizeAccountHashes(a.Accounts)
	snap := cloneLocalAccounts(a.Accounts)
	a.usersStateSync = time.Now()
	a.usersStateSeeded = true
	a.mu.Unlock()

	raw, err := json.Marshal(snap)
	if err != nil {
		return
	}
	_ = a.putConsoleStateRaw("users", raw)
}

func (a *authConfig) syncUsersStateFromLifecycle(force bool) {
	a.mu.RLock()
	base := strings.TrimSpace(a.LifecycleURL)
	fresh := !force && !a.usersStateSync.IsZero() && time.Since(a.usersStateSync) < consoleStateCacheTTL
	a.mu.RUnlock()
	if base == "" || fresh {
		return
	}

	raw, status, err := a.getConsoleStateRaw("users")
	if err != nil {
		return
	}
	now := time.Now()
	if status == http.StatusOK && len(raw) > 0 {
		var loaded map[string]localAccount
		if json.Unmarshal(raw, &loaded) == nil && loaded != nil {
			normalized, _ := normalizeAccountHashes(loaded)
			a.mu.Lock()
			a.Accounts = normalized
			a.usersStateSync = now
			a.usersStateSeeded = true
			a.persistUsersFileOnlyLocked()
			a.mu.Unlock()
			return
		}
	}

	var seedPayload []byte
	a.mu.Lock()
	a.usersStateSync = now
	if status == http.StatusNotFound && !a.usersStateSeeded && len(a.Accounts) > 0 {
		a.Accounts, _ = normalizeAccountHashes(a.Accounts)
		seedPayload, _ = json.Marshal(cloneLocalAccounts(a.Accounts))
		a.usersStateSeeded = true
	}
	a.mu.Unlock()
	if len(seedPayload) > 0 {
		_ = a.putConsoleStateRaw("users", seedPayload)
	}
}

func (a *authConfig) pushOIDCStateToLifecycle() {
	a.mu.RLock()
	cfg := a.OIDC
	a.mu.RUnlock()

	raw, err := a.sealConsoleStateJSON(cfg)
	if err != nil {
		return
	}
	a.mu.Lock()
	a.oidcStateSync = time.Now()
	a.oidcStateSeeded = true
	a.mu.Unlock()
	_ = a.putConsoleStateRaw("oidc", raw)
}

func (a *authConfig) syncOIDCStateFromLifecycle(force bool) {
	a.mu.RLock()
	base := strings.TrimSpace(a.LifecycleURL)
	fresh := !force && !a.oidcStateSync.IsZero() && time.Since(a.oidcStateSync) < consoleStateCacheTTL
	a.mu.RUnlock()
	if base == "" || fresh {
		return
	}

	raw, status, err := a.getConsoleStateRaw("oidc")
	if err != nil {
		return
	}
	now := time.Now()
	if status == http.StatusOK && len(raw) > 0 {
		var cfg OIDCConfig
		if a.openConsoleStateJSON(raw, &cfg) == nil {
			a.mu.Lock()
			a.OIDC = cfg
			if cfg.AdminGroup != "" {
				a.AdminGroups = []string{cfg.AdminGroup}
			}
			a.oidcStateSync = now
			a.oidcStateSeeded = true
			_ = a.persistOIDCLocked()
			a.mu.Unlock()
			return
		}
	}

	var shouldSeed bool
	var seedCfg OIDCConfig
	a.mu.Lock()
	a.oidcStateSync = now
	if status == http.StatusNotFound && !a.oidcStateSeeded && (a.OIDC.Enabled || strings.TrimSpace(a.OIDC.IssuerURL) != "" || strings.TrimSpace(a.OIDC.ClientID) != "") {
		shouldSeed = true
		seedCfg = a.OIDC
		a.oidcStateSeeded = true
	}
	a.mu.Unlock()
	if shouldSeed {
		if payload, err := a.sealConsoleStateJSON(seedCfg); err == nil {
			_ = a.putConsoleStateRaw("oidc", payload)
		}
	}
}

func (a *authConfig) pushSAMLStateToLifecycle() {
	a.mu.RLock()
	cfg := a.SAML
	a.mu.RUnlock()

	raw, err := a.sealConsoleStateJSON(cfg)
	if err != nil {
		return
	}
	a.mu.Lock()
	a.samlCfgStateSync = time.Now()
	a.samlCfgStateSeeded = true
	a.mu.Unlock()
	_ = a.putConsoleStateRaw("saml", raw)
}

func (a *authConfig) syncSAMLStateFromLifecycle(force bool) {
	a.mu.RLock()
	base := strings.TrimSpace(a.LifecycleURL)
	fresh := !force && !a.samlCfgStateSync.IsZero() && time.Since(a.samlCfgStateSync) < consoleStateCacheTTL
	a.mu.RUnlock()
	if base == "" || fresh {
		return
	}

	raw, status, err := a.getConsoleStateRaw("saml")
	if err != nil {
		return
	}
	now := time.Now()
	if status == http.StatusOK && len(raw) > 0 {
		var cfg samlsp.Config
		if a.openConsoleStateJSON(raw, &cfg) == nil {
			a.mu.Lock()
			a.SAML = cfg
			a.samlCfgStateSync = now
			a.samlCfgStateSeeded = true
			_ = a.persistSAMLLocked()
			a.mu.Unlock()
			return
		}
	}

	var shouldSeed bool
	var seedCfg samlsp.Config
	a.mu.Lock()
	a.samlCfgStateSync = now
	if status == http.StatusNotFound && !a.samlCfgStateSeeded && (a.SAML.Enabled || strings.TrimSpace(a.SAML.IDPSSOURL) != "") {
		shouldSeed = true
		seedCfg = a.SAML
		a.samlCfgStateSeeded = true
	}
	a.mu.Unlock()
	if shouldSeed {
		if payload, err := a.sealConsoleStateJSON(seedCfg); err == nil {
			_ = a.putConsoleStateRaw("saml", payload)
		}
	}
}

func (a *authConfig) syncRevocationsFromLifecycle(force bool) {
	a.mu.RLock()
	base := strings.TrimSpace(a.LifecycleURL)
	fresh := !force && !a.revokedJTIStateSync.IsZero() && time.Since(a.revokedJTIStateSync) < consoleStateCacheTTL
	a.mu.RUnlock()
	if base == "" || fresh {
		return
	}

	raw, status, err := a.getConsoleStateRaw("revoked_jtis")
	if err != nil {
		return
	}
	now := time.Now()
	nowUnix := now.Unix()
	a.mu.Lock()
	a.revokedJTIStateSync = now
	if status == http.StatusOK && len(raw) > 0 {
		var doc consoleRevocationState
		if json.Unmarshal(raw, &doc) == nil {
			if a.revokedJTIs == nil {
				a.revokedJTIs = make(map[string]int64)
			}
			for k, exp := range doc.RevokedJTIs {
				if exp > nowUnix && exp > a.revokedJTIs[k] {
					a.revokedJTIs[k] = exp
				}
			}
			if a.revokedUsers == nil {
				a.revokedUsers = make(map[string]bool)
			}
			for _, u := range doc.RevokedUsers {
				if uk := strings.ToLower(strings.TrimSpace(u)); uk != "" {
					a.revokedUsers[uk] = true
				}
			}
		}
	}
	a.mu.Unlock()
}

func (a *authConfig) pushRevocationsToLifecycle() {
	a.syncRevocationsFromLifecycle(true)
	nowUnix := time.Now().Unix()

	a.mu.Lock()
	jtis := make(map[string]int64, len(a.revokedJTIs))
	for k, exp := range a.revokedJTIs {
		if exp > nowUnix {
			jtis[k] = exp
		} else {
			delete(a.revokedJTIs, k)
		}
	}
	users := make([]string, 0, len(a.revokedUsers))
	for u, rev := range a.revokedUsers {
		if rev && u != "" {
			users = append(users, u)
		}
	}
	a.revokedJTIStateSync = time.Now()
	a.mu.Unlock()

	sort.Strings(users)
	raw, err := json.Marshal(consoleRevocationState{
		RevokedJTIs:  jtis,
		RevokedUsers: users,
	})
	if err != nil {
		return
	}
	_ = a.putConsoleStateRaw("revoked_jtis", raw)
}

func (a *authConfig) recordSAMLRequestIDState() {
	if a.SAMLService == nil {
		return
	}
	nowUnix := time.Now().Unix()
	localReqs, localConsumed := a.SAMLService.ExportState()

	mergedReqs := make(map[string]int64, len(localReqs)+4)
	mergedConsumed := make(map[string]int64, len(localConsumed)+4)

	if raw, status, err := a.getConsoleStateRaw("saml_state"); err == nil && status == http.StatusOK && len(raw) > 0 {
		var remote consoleSAMLState
		if json.Unmarshal(raw, &remote) == nil {
			for k, exp := range remote.RequestIDs {
				if exp > nowUnix {
					mergedReqs[k] = exp
				}
			}
			for k, exp := range remote.ConsumedAssertions {
				if exp > nowUnix {
					mergedConsumed[k] = exp
				}
			}
		}
	}
	for k, exp := range localReqs {
		if exp > nowUnix {
			mergedReqs[k] = exp
		}
	}
	for k, exp := range localConsumed {
		if exp > nowUnix {
			mergedConsumed[k] = exp
		}
	}
	a.SAMLService.ImportState(mergedReqs, mergedConsumed)
	if payload, err := json.Marshal(consoleSAMLState{RequestIDs: mergedReqs, ConsumedAssertions: mergedConsumed}); err == nil {
		_ = a.putConsoleStateRaw("saml_state", payload)
	}
}

func (a *authConfig) syncSAMLStateBeforeACS() {
	if a.SAMLService == nil {
		return
	}
	raw, status, err := a.getConsoleStateRaw("saml_state")
	if err != nil || status != http.StatusOK || len(raw) == 0 {
		return
	}
	var remote consoleSAMLState
	if json.Unmarshal(raw, &remote) != nil {
		return
	}
	nowUnix := time.Now().Unix()
	localReqs, localConsumed := a.SAMLService.ExportState()
	mergedReqs := make(map[string]int64, len(remote.RequestIDs)+len(localReqs))
	for k, exp := range localReqs {
		if exp > nowUnix {
			mergedReqs[k] = exp
		}
	}
	for k, exp := range remote.RequestIDs {
		if exp > nowUnix {
			mergedReqs[k] = exp
		}
	}
	mergedConsumed := make(map[string]int64, len(remote.ConsumedAssertions)+len(localConsumed))
	for k, exp := range localConsumed {
		if exp > nowUnix {
			mergedConsumed[k] = exp
		}
	}
	for k, exp := range remote.ConsumedAssertions {
		if exp > nowUnix {
			mergedConsumed[k] = exp
		}
	}
	a.SAMLService.ImportState(mergedReqs, mergedConsumed)
}

func (a *authConfig) pushSAMLStateAfterACS(consumedInResponseTo string) {
	if a.SAMLService == nil {
		return
	}
	nowUnix := time.Now().Unix()
	localReqs, localConsumed := a.SAMLService.ExportState()

	mergedReqs := make(map[string]int64, len(localReqs)+4)
	mergedConsumed := make(map[string]int64, len(localConsumed)+4)

	if raw, status, err := a.getConsoleStateRaw("saml_state"); err == nil && status == http.StatusOK && len(raw) > 0 {
		var remote consoleSAMLState
		if json.Unmarshal(raw, &remote) == nil {
			for k, exp := range remote.RequestIDs {
				if exp > nowUnix && k != consumedInResponseTo {
					mergedReqs[k] = exp
				}
			}
			for k, exp := range remote.ConsumedAssertions {
				if exp > nowUnix {
					mergedConsumed[k] = exp
				}
			}
		}
	}
	for k, exp := range localReqs {
		if exp > nowUnix && k != consumedInResponseTo {
			mergedReqs[k] = exp
		}
	}
	for k, exp := range localConsumed {
		if exp > nowUnix {
			mergedConsumed[k] = exp
		}
	}
	if consumedInResponseTo != "" {
		delete(mergedReqs, consumedInResponseTo)
	}
	a.SAMLService.ImportState(mergedReqs, mergedConsumed)
	if payload, err := json.Marshal(consoleSAMLState{RequestIDs: mergedReqs, ConsumedAssertions: mergedConsumed}); err == nil {
		_ = a.putConsoleStateRaw("saml_state", payload)
	}
}

// emitAuditEvent submits a best-effort SIEM audit event to che-lifecycle-controller POST /v1/audit.
func (a *authConfig) emitAuditEvent(r *http.Request, action, actor string, groups []string, outcome, reason string) {
	a.mu.RLock()
	base := strings.TrimRight(strings.TrimSpace(a.LifecycleURL), "/")
	client := a.HTTPClient
	a.mu.RUnlock()
	if base == "" || strings.TrimSpace(action) == "" {
		return
	}
	if client == nil {
		client = &http.Client{Timeout: 600 * time.Millisecond}
	}
	srcIP := ""
	if r != nil {
		if ip := remoteClientIP(r); ip != nil {
			srcIP = ip.String()
		} else {
			srcIP = strings.TrimSpace(r.RemoteAddr)
		}
	}
	evt := map[string]any{
		"timestamp": time.Now().UTC().Format(time.RFC3339Nano),
		"action":    action,
		"actor":     strings.TrimSpace(actor),
		"outcome":   outcome,
	}
	if len(groups) > 0 {
		evt["groups"] = groups
	}
	if srcIP != "" {
		evt["source_ip"] = srcIP
	}
	if strings.TrimSpace(reason) != "" {
		evt["reason"] = strings.TrimSpace(reason)
	}
	body, err := json.Marshal(evt)
	if err != nil {
		return
	}
	resp, err := doLifecycleRequest(client, base, http.MethodPost, "/v1/audit", body, a.consoleStateHeaders(true))
	if err == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<10))
		_ = resp.Body.Close()
	}
}
