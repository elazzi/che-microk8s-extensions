// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	sshBootstrapTicketPrefix = "che_bt_"
	sshBootstrapTicketTTL    = 15 * time.Minute
	sshBootstrapTicketDomain = "ssh-bootstrap-v1:"
)

type sshBootstrapClaims struct {
	Email  string   `json:"email"`
	Role   string   `json:"role"`
	Groups []string `json:"groups,omitempty"`
	Exp    int64    `json:"exp"`
}

func (a *authConfig) signingKeyCopy() []byte {
	a.mu.RLock()
	secret := append([]byte(nil), a.SigningSecret...)
	a.mu.RUnlock()
	return secret
}

func (a *authConfig) issueSSHBootstrapTicket(u sessionUser) (string, error) {
	secret := a.signingKeyCopy()
	if len(secret) == 0 {
		return "", errors.New("signing secret unavailable")
	}
	claims := sshBootstrapClaims{
		Email:  strings.TrimSpace(u.Email),
		Role:   strings.TrimSpace(u.Role),
		Groups: append([]string(nil), u.Groups...),
		Exp:    time.Now().Add(sshBootstrapTicketTTL).Unix(),
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(sshBootstrapTicketDomain + payload))
	sig := hex.EncodeToString(mac.Sum(nil))
	return sshBootstrapTicketPrefix + payload + "." + sig, nil
}

func (a *authConfig) verifySSHBootstrapTicket(ticket string) (sshBootstrapClaims, bool) {
	trimmed := strings.TrimSpace(ticket)
	if !strings.HasPrefix(trimmed, sshBootstrapTicketPrefix) {
		return sshBootstrapClaims{}, false
	}
	rest := strings.TrimPrefix(trimmed, sshBootstrapTicketPrefix)
	payload, sigHex, ok := strings.Cut(rest, ".")
	if !ok || payload == "" || sigHex == "" {
		return sshBootstrapClaims{}, false
	}
	secret := a.signingKeyCopy()
	if len(secret) == 0 {
		return sshBootstrapClaims{}, false
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(sshBootstrapTicketDomain + payload))
	expected := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(sigHex)), []byte(expected)) != 1 {
		return sshBootstrapClaims{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return sshBootstrapClaims{}, false
	}
	var claims sshBootstrapClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return sshBootstrapClaims{}, false
	}
	if strings.TrimSpace(claims.Email) == "" || time.Now().Unix() > claims.Exp {
		return sshBootstrapClaims{}, false
	}
	return claims, true
}

func (a *authConfig) resolveSSHCAInternalURL() string {
	if v := strings.TrimRight(strings.TrimSpace(os.Getenv("CHE_SSH_CA_INTERNAL_URL")), "/"); v != "" {
		return v
	}
	return "http://127.0.0.1:18080"
}

func (a *authConfig) handleSSHPowerShellFix(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	u, ok := a.currentUser(r)
	if !ok {
		http.Error(w, `{"error":"authentication required"}`, http.StatusUnauthorized)
		return
	}
	ticket, err := a.issueSSHBootstrapTicket(u)
	if err != nil {
		http.Error(w, `{"error":"failed to issue SSH bootstrap ticket"}`, http.StatusInternalServerError)
		return
	}
	origin, relayURL, caURL := resolveCLIEndpoints(
		r,
		os.Getenv("CHE_CONSOLE_PUBLIC_BASE_URL"),
		os.Getenv("CHE_SSH_RELAY_PUBLIC_URL"),
		os.Getenv("CHE_SSH_CA_PUBLIC_URL"),
	)
	script := renderInstallPS1WithTicket(origin, relayURL, caURL, ticket)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ticket":             ticket,
		"expires_in_seconds": int(sshBootstrapTicketTTL.Seconds()),
		"filename":           "che-fix-ssh.ps1",
		"script":             script,
		"one_liner_win":      fmt.Sprintf("$env:CHE_BOOTSTRAP_TICKET='%s'; irm %s/cli/install.ps1 | iex", ticket, origin),
		"one_liner_unix":     fmt.Sprintf("CHE_BOOTSTRAP_TICKET='%s' sh -c 'curl -fsSL %s/cli/install.sh | sh'", ticket, origin),
	})
}

func (a *authConfig) handleSSHBootstrapExchange(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
	var req struct {
		Ticket    string `json:"ticket"`
		PublicKey string `json:"public_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid JSON request body"}`, http.StatusBadRequest)
		return
	}
	claims, ok := a.verifySSHBootstrapTicket(req.Ticket)
	if !ok {
		http.Error(w, `{"error":"invalid or expired SSH bootstrap ticket"}`, http.StatusUnauthorized)
		return
	}
	if a.isUserRevoked(claims.Email) {
		http.Error(w, `{"error":"user account is disabled or revoked"}`, http.StatusForbidden)
		return
	}
	pubKey := strings.TrimSpace(req.PublicKey)
	if pubKey == "" {
		http.Error(w, `{"error":"public_key is required"}`, http.StatusBadRequest)
		return
	}

	caBase := a.resolveSSHCAInternalURL()
	internalTok := a.internalToken()
	if internalTok == "" {
		http.Error(w, `{"error":"internal token unavailable"}`, http.StatusServiceUnavailable)
		return
	}

	signBody, err := json.Marshal(map[string]any{
		"principal":  claims.Email,
		"groups":     claims.Groups,
		"public_key": pubKey,
	})
	if err != nil {
		http.Error(w, `{"error":"encode sign request failed"}`, http.StatusInternalServerError)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	signReq, err := http.NewRequestWithContext(ctx, http.MethodPost, caBase+"/v1/internal/sign", bytes.NewReader(signBody))
	if err != nil {
		http.Error(w, `{"error":"build CA sign request failed"}`, http.StatusInternalServerError)
		return
	}
	signReq.Header.Set("Content-Type", "application/json")
	signReq.Header.Set("X-Che-Internal-Token", internalTok)

	httpClient := &http.Client{Timeout: 10 * time.Second}
	signResp, err := httpClient.Do(signReq)
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"SSH CA unreachable: %v"}`, err), http.StatusBadGateway)
		return
	}
	defer signResp.Body.Close()

	rawSign, _ := io.ReadAll(io.LimitReader(signResp.Body, 64<<10))
	if signResp.StatusCode != http.StatusOK {
		http.Error(w, fmt.Sprintf(`{"error":"SSH CA refused signing (%d): %s"}`, signResp.StatusCode, strings.TrimSpace(string(rawSign))), signResp.StatusCode)
		return
	}
	var signed struct {
		Certificate string    `json:"certificate"`
		Principals  []string  `json:"principals"`
		ValidBefore time.Time `json:"valid_before"`
	}
	if err := json.Unmarshal(rawSign, &signed); err != nil || strings.TrimSpace(signed.Certificate) == "" {
		http.Error(w, `{"error":"invalid response from SSH CA"}`, http.StatusBadGateway)
		return
	}

	caPubKey := ""
	if caReq, err := http.NewRequestWithContext(ctx, http.MethodGet, caBase+"/ca.pub", nil); err == nil {
		if caResp, err := httpClient.Do(caReq); err == nil {
			b, _ := io.ReadAll(io.LimitReader(caResp.Body, 16<<10))
			_ = caResp.Body.Close()
			if caResp.StatusCode == http.StatusOK {
				caPubKey = strings.TrimSpace(string(b))
			}
		}
	}

	_, relayURL, caURL := resolveCLIEndpoints(
		r,
		os.Getenv("CHE_CONSOLE_PUBLIC_BASE_URL"),
		os.Getenv("CHE_SSH_RELAY_PUBLIC_URL"),
		os.Getenv("CHE_SSH_CA_PUBLIC_URL"),
	)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"email":         claims.Email,
		"certificate":   strings.TrimSpace(signed.Certificate),
		"ca_public_key": caPubKey,
		"principals":    signed.Principals,
		"valid_before":  signed.ValidBefore.UTC().Format(time.RFC3339),
		"relay_token":   strings.TrimSpace(os.Getenv("CHE_SSH_RELAY_TOKEN")),
		"relay_url":     relayURL,
		"ca_url":        caURL,
	})
}
