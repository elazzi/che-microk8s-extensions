// SPDX-License-Identifier: EPL-2.0

// Package extauth provides a clean-room external Git/OAuth credential broker for
// workspaces enforcing GitHub Enterprise (*.ghe.com / enterprise host allowlist)
// and blocking personal github.com tokens when enterprise-only mode is enabled.
package extauth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// TokenRecord holds a short-lived workspace Git credential scoped to an Entra user + Git host.
type TokenRecord struct {
	UserUPN   string    `json:"user_upn"`
	Host      string    `json:"host"`
	Username  string    `json:"username"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Broker validates allowed enterprise Git hosts and dispenses short-lived credentials.
type Broker struct {
	mu             sync.RWMutex
	allowedHosts   map[string]struct{}
	enterpriseOnly bool
	tokens         map[string]TokenRecord // userUPN|host -> TokenRecord
	stateFile      string
	encKey         []byte // 32-byte AES-256-GCM key
	clock          func() time.Time
}

// SetEncryptedStateFile enables AES-256-GCM encrypted persistence of Git tokens at rest.
func (b *Broker) SetEncryptedStateFile(path string, passphrase string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stateFile = strings.TrimSpace(path)
	sum := sha256.Sum256([]byte(passphrase))
	b.encKey = sum[:]
	if b.stateFile == "" {
		return nil
	}
	raw, err := os.ReadFile(b.stateFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	blk, err := aes.NewCipher(b.encKey)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return err
	}
	if len(raw) < gcm.NonceSize() {
		return errors.New("corrupt encrypted token store")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return fmt.Errorf("decrypt extauth store: %w", err)
	}
	var m map[string]TokenRecord
	if err := json.Unmarshal(plain, &m); err != nil {
		return err
	}
	if m != nil {
		b.tokens = m
	}
	return nil
}

func (b *Broker) persistEncryptedLocked() {
	if b.stateFile == "" || len(b.encKey) != 32 {
		return
	}
	plain, err := json.Marshal(b.tokens)
	if err != nil {
		return
	}
	blk, err := aes.NewCipher(b.encKey)
	if err != nil {
		return
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return
	}
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	sealed := gcm.Seal(nonce, nonce, plain, nil)
	if dir := filepath.Dir(b.stateFile); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o750)
	}
	tmp := b.stateFile + ".tmp"
	if os.WriteFile(tmp, sealed, 0o600) == nil {
		_ = os.Rename(tmp, b.stateFile)
	}
}

// NewBroker constructs a Git external-auth Broker.
func NewBroker(allowedHosts []string, enterpriseOnly bool, clock func() time.Time) *Broker {
	if clock == nil {
		clock = time.Now
	}
	m := make(map[string]struct{}, len(allowedHosts))
	for _, h := range allowedHosts {
		if t := strings.ToLower(strings.TrimSpace(h)); t != "" {
			m[t] = struct{}{}
		}
	}
	return &Broker{
		allowedHosts:   m,
		enterpriseOnly: enterpriseOnly,
		tokens:         make(map[string]TokenRecord),
		clock:          clock,
	}
}

// IsHostAllowed checks whether host complies with GitHub Enterprise-only policy.
func (b *Broker) IsHostAllowed(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	if b.enterpriseOnly && (h == "github.com" || h == "gist.github.com") {
		return false
	}
	if _, ok := b.allowedHosts[h]; ok {
		return true
	}
	if strings.HasSuffix(h, ".ghe.com") {
		return true
	}
	return !b.enterpriseOnly && len(b.allowedHosts) == 0
}

// StoreToken registers a short-lived Git token for a user on an allowed enterprise host.
func (b *Broker) StoreToken(rec TokenRecord) error {
	rec.UserUPN = strings.TrimSpace(rec.UserUPN)
	rec.Host = strings.ToLower(strings.TrimSpace(rec.Host))
	if rec.UserUPN == "" || rec.Host == "" || strings.TrimSpace(rec.Token) == "" {
		return fmt.Errorf("user_upn, host, and token are required")
	}
	if !b.IsHostAllowed(rec.Host) {
		return fmt.Errorf("git host %q is blocked by GitHub Enterprise-only external auth policy", rec.Host)
	}
	if rec.Username == "" {
		rec.Username = "x-access-token"
	}
	if rec.ExpiresAt.IsZero() {
		rec.ExpiresAt = b.clock().UTC().Add(1 * time.Hour)
	}
	b.mu.Lock()
	b.tokens[rec.UserUPN+"|"+rec.Host] = rec
	b.persistEncryptedLocked()
	b.mu.Unlock()
	return nil
}

// Lookup retrieves an unexpired Git credential for userUPN + host.
func (b *Broker) Lookup(userUPN, host string) (TokenRecord, bool) {
	key := strings.TrimSpace(userUPN) + "|" + strings.ToLower(strings.TrimSpace(host))
	now := b.clock().UTC()
	b.mu.RLock()
	rec, ok := b.tokens[key]
	b.mu.RUnlock()
	if !ok || !now.Before(rec.ExpiresAt) {
		return TokenRecord{}, false
	}
	return rec, true
}

// HTTPHandler serves POST /v1/extauth/tokens and GET /v1/extauth/git-credential?user=...&host=...
func (b *Broker) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/extauth/tokens", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var rec TokenRecord
		if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := b.StoreToken(rec); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "stored", "host": rec.Host})
	})
	mux.HandleFunc("/v1/extauth/git-credential", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		user := r.URL.Query().Get("user")
		host := r.URL.Query().Get("host")
		if !b.IsHostAllowed(host) {
			http.Error(w, "host blocked by GitHub Enterprise-only policy", http.StatusForbidden)
			return
		}
		rec, ok := b.Lookup(user, host)
		if !ok {
			http.Error(w, "credential not found or expired", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "protocol=https\nhost=%s\nusername=%s\npassword=%s\n", rec.Host, rec.Username, rec.Token)
	})
	return mux
}
