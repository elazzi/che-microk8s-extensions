// SPDX-License-Identifier: EPL-2.0

// Package extauth provides a clean-room external Git/OAuth credential broker for
// workspaces enforcing GitHub Enterprise (*.ghe.com / enterprise host allowlist),
// strict per-user object authorization, CRLF injection blocking, and blocking
// personal github.com tokens when enterprise-only mode is enabled.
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

// KeyValuePersister abstracts pluggable HA state persistence (FileStore or PostgresStore).
type KeyValuePersister interface {
	LoadJSON(key string, dst any) (bool, error)
	SaveJSON(key string, val any) error
}

type versionedKeyValuePersister interface {
	PeekRevision(key string) (uint64, bool, error)
	LoadVersionedJSON(key string, dst any) (uint64, bool, error)
}

type encryptedExtAuthEnvelope struct {
	Ciphertext []byte `json:"ciphertext"`
}

// Broker validates allowed enterprise Git hosts and dispenses short-lived credentials.
type Broker struct {
	mu             sync.RWMutex
	allowedHosts   map[string]struct{}
	enterpriseOnly bool
	tokens         map[string]TokenRecord // lower(userUPN)|host -> TokenRecord
	stateFile      string
	encKey         []byte // 32-byte AES-256-GCM key for local file
	persister      KeyValuePersister
	persisterKey   []byte // 32-byte AES-256-GCM key for HA persister
	lastRev        uint64
	lastSync       time.Time
	clock          func() time.Time
}

func sealTokensGCM(key []byte, tokens map[string]TokenRecord) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("extauth AES-256-GCM key must be 32 bytes, got %d", len(key))
	}
	plain, err := json.Marshal(tokens)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

func openTokensGCM(key, raw []byte) (map[string]TokenRecord, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("extauth AES-256-GCM key must be 32 bytes, got %d", len(key))
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("corrupt encrypted token store")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt extauth store: %w", err)
	}
	var m map[string]TokenRecord
	if err := json.Unmarshal(plain, &m); err != nil {
		return nil, err
	}
	if m == nil {
		m = make(map[string]TokenRecord)
	}
	return m, nil
}

// SetEncryptedPersister attaches an HA Store (key "extauth") storing AES-256-GCM encrypted
// Git credentials at rest when len(key) == 32.
func (b *Broker) SetEncryptedPersister(p KeyValuePersister, key []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p == nil {
		b.persister = nil
		b.persisterKey = nil
		b.lastRev = 0
		b.lastSync = time.Time{}
		return nil
	}
	if len(key) != 32 {
		return fmt.Errorf("extauth AES-256-GCM key must be 32 bytes, got %d", len(key))
	}
	b.persister = p
	b.persisterKey = append([]byte(nil), key...)
	b.lastRev = 0
	b.lastSync = time.Time{}

	var env encryptedExtAuthEnvelope
	if vp, isVP := p.(versionedKeyValuePersister); isVP {
		rev, ok, err := vp.LoadVersionedJSON("extauth", &env)
		if err != nil {
			return err
		}
		if ok && len(env.Ciphertext) > 0 {
			m, derr := openTokensGCM(b.persisterKey, env.Ciphertext)
			if derr != nil {
				return derr
			}
			b.tokens = m
			b.lastRev = rev
			b.lastSync = time.Now()
			return nil
		}
	} else {
		ok, err := p.LoadJSON("extauth", &env)
		if err != nil {
			return err
		}
		if ok && len(env.Ciphertext) > 0 {
			m, derr := openTokensGCM(b.persisterKey, env.Ciphertext)
			if derr != nil {
				return derr
			}
			b.tokens = m
			b.lastSync = time.Now()
			return nil
		}
	}

	if len(b.tokens) > 0 {
		if sealed, serr := sealTokensGCM(b.persisterKey, b.tokens); serr == nil {
			_ = p.SaveJSON("extauth", encryptedExtAuthEnvelope{Ciphertext: sealed})
			if vp, isVP := p.(versionedKeyValuePersister); isVP {
				if rev, found, err := vp.PeekRevision("extauth"); err == nil && found {
					b.lastRev = rev
					b.lastSync = time.Now()
				}
			}
		}
	}
	return nil
}

// SetEncryptedStateFile enables AES-256-GCM encrypted persistence of Git tokens at rest.
// When an HA Persister is attached and already holds "extauth", PostgreSQL remains authoritative.
func (b *Broker) SetEncryptedStateFile(path string, passphrase string) error {
	if strings.TrimSpace(passphrase) == "" {
		return errors.New("extauth encryption passphrase must not be empty")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stateFile = strings.TrimSpace(path)
	sum := sha256.Sum256([]byte(passphrase))
	b.encKey = sum[:]
	if b.persister != nil && len(b.persisterKey) == 32 {
		if vp, isVP := b.persister.(versionedKeyValuePersister); isVP {
			if _, found, err := vp.PeekRevision("extauth"); err == nil && found {
				return nil
			}
		} else {
			var existing encryptedExtAuthEnvelope
			if ok, err := b.persister.LoadJSON("extauth", &existing); err == nil && ok && len(existing.Ciphertext) > 0 {
				return nil
			}
		}
	}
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
	m, err := openTokensGCM(b.encKey, raw)
	if err != nil {
		return err
	}
	b.tokens = m
	if b.persister != nil && len(b.persisterKey) == 32 {
		if sealed, serr := sealTokensGCM(b.persisterKey, b.tokens); serr == nil {
			_ = b.persister.SaveJSON("extauth", encryptedExtAuthEnvelope{Ciphertext: sealed})
			if vp, isVP := b.persister.(versionedKeyValuePersister); isVP {
				if rev, found, err := vp.PeekRevision("extauth"); err == nil && found {
					b.lastRev = rev
					b.lastSync = time.Now()
				}
			}
		}
	}
	return nil
}

func (b *Broker) persistEncryptedLocked() {
	if b.persister != nil && len(b.persisterKey) == 32 {
		if sealed, err := sealTokensGCM(b.persisterKey, b.tokens); err == nil {
			_ = b.persister.SaveJSON("extauth", encryptedExtAuthEnvelope{Ciphertext: sealed})
			if vp, ok := b.persister.(versionedKeyValuePersister); ok {
				if rev, found, err := vp.PeekRevision("extauth"); err == nil && found {
					b.lastRev = rev
					b.lastSync = time.Now()
				}
			}
		}
	}
	if b.stateFile == "" || len(b.encKey) != 32 {
		return
	}
	sealed, err := sealTokensGCM(b.encKey, b.tokens)
	if err != nil {
		return
	}
	if dir := filepath.Dir(b.stateFile); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	tmp := b.stateFile + ".tmp"
	if os.WriteFile(tmp, sealed, 0o600) == nil {
		_ = os.Rename(tmp, b.stateFile)
	}
}

func (b *Broker) syncFromPersister(force bool) {
	b.mu.RLock()
	p := b.persister
	hasKey := len(b.persisterKey) == 32
	lastRev := b.lastRev
	recent := !force && !b.lastSync.IsZero() && time.Since(b.lastSync) < 120*time.Millisecond
	b.mu.RUnlock()
	if p == nil || !hasKey || recent {
		return
	}
	vp, ok := p.(versionedKeyValuePersister)
	if !ok {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.lastSync = time.Now()
		var env encryptedExtAuthEnvelope
		if okLoad, err := p.LoadJSON("extauth", &env); err == nil && okLoad && len(env.Ciphertext) > 0 {
			if m, derr := openTokensGCM(b.persisterKey, env.Ciphertext); derr == nil {
				b.tokens = m
			}
		}
		return
	}
	rev, found, err := vp.PeekRevision("extauth")
	if err != nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lastSync = time.Now()
	if !found || (rev == b.lastRev && rev == lastRev) {
		return
	}
	var env encryptedExtAuthEnvelope
	loadedRev, okLoad, lerr := vp.LoadVersionedJSON("extauth", &env)
	if lerr != nil || !okLoad || len(env.Ciphertext) == 0 {
		return
	}
	if m, derr := openTokensGCM(b.persisterKey, env.Ciphertext); derr == nil {
		b.tokens = m
		b.lastRev = loadedRev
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

func hasControlChars(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

// SetAllowedHosts dynamically updates the allowed enterprise Git host list.
func (b *Broker) SetAllowedHosts(hosts []string) {
	m := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		if t := strings.ToLower(strings.TrimSpace(h)); t != "" {
			m[t] = struct{}{}
		}
	}
	b.mu.Lock()
	b.allowedHosts = m
	b.mu.Unlock()
}

// IsHostAllowed checks whether host complies with GitHub Enterprise-only policy.
func (b *Broker) IsHostAllowed(host string) bool {
	if hasControlChars(host) {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	b.mu.RLock()
	entOnly := b.enterpriseOnly
	_, explicitlyAllowed := b.allowedHosts[h]
	allowedCount := len(b.allowedHosts)
	b.mu.RUnlock()

	if entOnly && (h == "github.com" || h == "gist.github.com") {
		return false
	}
	if explicitlyAllowed {
		return true
	}
	if strings.HasSuffix(h, ".ghe.com") {
		return true
	}
	return !entOnly && allowedCount == 0
}

// StoreToken registers a short-lived Git token for a user on an allowed enterprise host.
func (b *Broker) StoreToken(rec TokenRecord) error {
	b.syncFromPersister(true)
	if hasControlChars(rec.UserUPN) || hasControlChars(rec.Host) || hasControlChars(rec.Username) || hasControlChars(rec.Token) {
		return errors.New("extauth fields must not contain CR/LF/NUL control characters")
	}
	rec.UserUPN = strings.TrimSpace(rec.UserUPN)
	rec.Host = strings.ToLower(strings.TrimSpace(rec.Host))
	rec.Username = strings.TrimSpace(rec.Username)
	rec.Token = strings.TrimSpace(rec.Token)
	if rec.UserUPN == "" || rec.Host == "" || rec.Token == "" {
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
	key := strings.ToLower(rec.UserUPN) + "|" + rec.Host
	b.mu.Lock()
	b.tokens[key] = rec
	b.persistEncryptedLocked()
	b.mu.Unlock()
	return nil
}

// Lookup retrieves an unexpired Git credential for userUPN + host.
func (b *Broker) Lookup(userUPN, host string) (TokenRecord, bool) {
	b.syncFromPersister(false)
	if hasControlChars(userUPN) || hasControlChars(host) {
		return TokenRecord{}, false
	}
	key := strings.ToLower(strings.TrimSpace(userUPN)) + "|" + strings.ToLower(strings.TrimSpace(host))
	now := b.clock().UTC()
	b.mu.RLock()
	rec, ok := b.tokens[key]
	b.mu.RUnlock()
	if !ok || !now.Before(rec.ExpiresAt) {
		return TokenRecord{}, false
	}
	return rec, true
}

func callerFromHeaders(r *http.Request) (email, role string) {
	email = strings.TrimSpace(r.Header.Get("X-Forwarded-Email"))
	if email == "" {
		email = strings.TrimSpace(r.Header.Get("X-Forwarded-User"))
	}
	role = strings.ToLower(strings.TrimSpace(r.Header.Get("X-Che-Role")))
	return email, role
}

// HTTPHandler serves POST /v1/extauth/tokens and GET /v1/extauth/git-credential?user=...&host=...,
// deriving the target user strictly from verified X-Forwarded-Email unless X-Che-Role == "admin".
func (b *Broker) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/extauth/tokens", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		caller, role := callerFromHeaders(r)
		if caller == "" && role != "admin" {
			http.Error(w, "authentication required (X-Forwarded-Email missing)", http.StatusUnauthorized)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		var rec TokenRecord
		if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if hasControlChars(rec.UserUPN) || hasControlChars(rec.Host) || hasControlChars(rec.Username) || hasControlChars(rec.Token) {
			http.Error(w, "control characters (CR/LF) are forbidden", http.StatusBadRequest)
			return
		}
		if role != "admin" {
			if strings.TrimSpace(rec.UserUPN) != "" && !strings.EqualFold(strings.TrimSpace(rec.UserUPN), caller) {
				http.Error(w, "forbidden: cannot store Git credentials for another user", http.StatusForbidden)
				return
			}
			rec.UserUPN = caller
		} else if strings.TrimSpace(rec.UserUPN) == "" {
			rec.UserUPN = caller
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
		caller, role := callerFromHeaders(r)
		if caller == "" && role != "admin" {
			http.Error(w, "authentication required (X-Forwarded-Email missing)", http.StatusUnauthorized)
			return
		}
		queryUser := strings.TrimSpace(r.URL.Query().Get("user"))
		host := r.URL.Query().Get("host")
		if hasControlChars(queryUser) || hasControlChars(host) {
			http.Error(w, "control characters (CR/LF) are forbidden", http.StatusBadRequest)
			return
		}
		targetUser := caller
		if role == "admin" {
			if queryUser != "" {
				targetUser = queryUser
			}
		} else if queryUser != "" && !strings.EqualFold(queryUser, caller) {
			http.Error(w, "forbidden: cannot access another user's Git credential", http.StatusForbidden)
			return
		}
		if !b.IsHostAllowed(host) {
			http.Error(w, "host blocked by GitHub Enterprise-only policy", http.StatusForbidden)
			return
		}
		rec, ok := b.Lookup(targetUser, host)
		if !ok {
			http.Error(w, "credential not found or expired", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "protocol=https\nhost=%s\nusername=%s\npassword=%s\n", rec.Host, rec.Username, rec.Token)
	})
	return mux
}
