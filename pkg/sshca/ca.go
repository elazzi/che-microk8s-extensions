// SPDX-License-Identifier: EPL-2.0

package sshca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// DefaultCertTTL is the default lifetime of issued OpenSSH user certificates.
	DefaultCertTTL = 8 * time.Hour
	// DefaultMaxCertTTL is the upper bound on requested certificate lifetimes.
	DefaultMaxCertTTL = 12 * time.Hour
	// DefaultBackdateSkew backdates ValidAfter slightly to absorb host clock drift.
	DefaultBackdateSkew = 30 * time.Second
	// EntraGroupsExtension is the OpenSSH certificate extension storing Entra ID group OIDs.
	EntraGroupsExtension = "entra-groups@che.eclipse.org"
	// EntraOIDExtension is the OpenSSH certificate extension storing the Entra ID user object ID.
	EntraOIDExtension = "entra-oid@che.eclipse.org"
)

// CAConfig configures the OpenSSH User Certificate Authority.
type CAConfig struct {
	// PrivateKeyPath is an optional path to a PEM-encoded Ed25519 (OpenSSH or PKCS#8) CA private key.
	PrivateKeyPath string
	// AutoGenerate generates an ephemeral Ed25519 CA key when PrivateKeyPath is empty or missing.
	// If PrivateKeyPath is set and does not exist, the generated key is persisted to PrivateKeyPath (0600).
	AutoGenerate bool
	// DefaultTTL is the default lifetime of issued certificates. Defaults to 8h.
	DefaultTTL time.Duration
	// MaxTTL is the maximum permitted certificate lifetime. Defaults to 12h.
	MaxTTL time.Duration
	// ExtraPrincipals are additional principals always included alongside the user's UPN (defaults to ["dev"]).
	ExtraPrincipals []string
	// IncludeGroupsMetadata embeds Entra ID group OIDs and user OID in certificate extensions.
	IncludeGroupsMetadata bool
	// PermitAgentForwarding enables OpenSSH agent forwarding on issued certificates (disabled by default).
	PermitAgentForwarding bool
	// Now returns the current time. Defaults to time.Now.
	Now func() time.Time
}

// SignResult contains a signed OpenSSH user certificate and its metadata.
type SignResult struct {
	Certificate string            `json:"certificate"`
	KeyID       string            `json:"key_id"`
	Serial      uint64            `json:"serial"`
	Principals  []string          `json:"principals"`
	ValidAfter  time.Time         `json:"valid_after"`
	ValidBefore time.Time         `json:"valid_before"`
	Extensions  map[string]string `json:"extensions,omitempty"`
}

// CA signs short-lived OpenSSH user certificates backed by an Ed25519 authority key.
type CA struct {
	mu                    sync.RWMutex
	signer                ssh.Signer
	pubKey                ssh.PublicKey
	defaultTTL            time.Duration
	maxTTL                time.Duration
	extraPrincipals       []string
	includeGroupsMetadata bool
	permitAgentForwarding bool
	now                   func() time.Time
	serial                atomic.Uint64
}

// NewCA initializes an OpenSSH User CA by loading PrivateKeyPath or generating a new Ed25519 CA keypair.
func NewCA(cfg CAConfig) (*CA, error) {
	var signer ssh.Signer
	var err error

	if cfg.PrivateKeyPath != "" {
		raw, readErr := os.ReadFile(cfg.PrivateKeyPath)
		if readErr == nil {
			signer, err = ssh.ParsePrivateKey(raw)
			if err != nil {
				return nil, fmt.Errorf("parse CA private key %q: %w", cfg.PrivateKeyPath, err)
			}
		} else if !errors.Is(readErr, os.ErrNotExist) || !cfg.AutoGenerate {
			return nil, fmt.Errorf("read CA private key %q: %w", cfg.PrivateKeyPath, readErr)
		}
	}

	if signer == nil {
		if !cfg.AutoGenerate && cfg.PrivateKeyPath != "" {
			return nil, errors.New("CA private key missing and AutoGenerate is false")
		}
		var priv ed25519.PrivateKey
		_, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate Ed25519 CA key: %w", err)
		}
		signer, err = ssh.NewSignerFromKey(priv)
		if err != nil {
			return nil, fmt.Errorf("build SSH signer from Ed25519 key: %w", err)
		}
		if cfg.PrivateKeyPath != "" {
			if err := savePKCS8PrivateKey(cfg.PrivateKeyPath, priv); err != nil {
				return nil, fmt.Errorf("persist generated CA key %q: %w", cfg.PrivateKeyPath, err)
			}
		}
	}

	return NewCAFromSigner(signer, cfg)
}

// NewCAFromSigner constructs a CA from an existing ssh.Signer.
func NewCAFromSigner(signer ssh.Signer, cfg CAConfig) (*CA, error) {
	if signer == nil {
		return nil, errors.New("CA signer must not be nil")
	}

	defaultTTL := cfg.DefaultTTL
	if defaultTTL <= 0 {
		defaultTTL = DefaultCertTTL
	}
	maxTTL := cfg.MaxTTL
	if maxTTL <= 0 {
		maxTTL = DefaultMaxCertTTL
	}
	if defaultTTL > maxTTL {
		defaultTTL = maxTTL
	}

	extra := cfg.ExtraPrincipals
	if extra == nil {
		extra = []string{"dev"}
	}
	extraCopy := make([]string, 0, len(extra))
	for _, p := range extra {
		p = strings.TrimSpace(p)
		if p != "" {
			extraCopy = append(extraCopy, p)
		}
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &CA{
		signer:                signer,
		pubKey:                signer.PublicKey(),
		defaultTTL:            defaultTTL,
		maxTTL:                maxTTL,
		extraPrincipals:       extraCopy,
		includeGroupsMetadata: cfg.IncludeGroupsMetadata,
		permitAgentForwarding: cfg.PermitAgentForwarding,
		now:                   nowFn,
	}, nil
}

// PublicKey returns the CA's ssh.PublicKey.
func (c *CA) PublicKey() ssh.PublicKey {
	return c.pubKey
}

// AuthorizedPublicKey returns the CA public key formatted as a single OpenSSH authorized_keys line.
func (c *CA) AuthorizedPublicKey() string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c.pubKey)))
}

// FingerprintSHA256 returns the SHA-256 fingerprint of the CA public key.
func (c *CA) FingerprintSHA256() string {
	return ssh.FingerprintSHA256(c.pubKey)
}

// SetDefaultTTL updates the default OpenSSH user certificate lifetime in a thread-safe manner.
// Non-positive durations are ignored; values above maxTTL are clamped to maxTTL.
func (c *CA) SetDefaultTTL(d time.Duration) {
	if d <= 0 {
		return
	}
	c.mu.Lock()
	if d > c.maxTTL {
		d = c.maxTTL
	}
	c.defaultTTL = d
	c.mu.Unlock()
}

// DefaultTTL returns the current default OpenSSH user certificate lifetime.
func (c *CA) DefaultTTL() time.Duration {
	c.mu.RLock()
	d := c.defaultTTL
	c.mu.RUnlock()
	return d
}

// SignUserCert signs an OpenSSH UserCert for the verified Entra ID claims and caller SSH public key.
func (c *CA) SignUserCert(claims *Claims, userPubKey ssh.PublicKey, requestedTTL time.Duration) (*SignResult, error) {
	if claims == nil {
		return nil, errors.New("claims must not be nil")
	}
	if userPubKey == nil {
		return nil, errors.New("user public key must not be nil")
	}
	if _, isCert := userPubKey.(*ssh.Certificate); isCert {
		return nil, errors.New("cannot sign an existing SSH certificate; provide a raw public key")
	}

	upn := claims.Principal()
	if upn == "" {
		return nil, ErrMissingPrincipal
	}

	c.mu.RLock()
	ttl := c.defaultTTL
	c.mu.RUnlock()
	if requestedTTL > 0 {
		if requestedTTL > c.maxTTL {
			ttl = c.maxTTL
		} else {
			ttl = requestedTTL
		}
	}

	principals := make([]string, 0, 1+len(c.extraPrincipals))
	seen := map[string]struct{}{upn: {}}
	principals = append(principals, upn)
	for _, extra := range c.extraPrincipals {
		if _, exists := seen[extra]; !exists {
			seen[extra] = struct{}{}
			principals = append(principals, extra)
		}
	}

	extensions := map[string]string{
		"permit-pty":             "",
		"permit-port-forwarding": "",
		"permit-user-rc":         "",
	}
	if c.permitAgentForwarding {
		extensions["permit-agent-forwarding"] = ""
	}
	if c.includeGroupsMetadata {
		if len(claims.Groups) > 0 {
			cleaned := make([]string, 0, len(claims.Groups))
			for _, g := range claims.Groups {
				g = strings.TrimSpace(g)
				if g != "" {
					cleaned = append(cleaned, g)
				}
			}
			if len(cleaned) > 0 {
				extensions[EntraGroupsExtension] = strings.Join(cleaned, ",")
			}
		}
		if oid := strings.TrimSpace(claims.OID); oid != "" {
			extensions[EntraOIDExtension] = oid
		}
	}

	now := c.now().UTC()
	validAfter := now.Add(-DefaultBackdateSkew)
	validBefore := now.Add(ttl)
	serial := c.serial.Add(1)
	keyID := "entra:" + upn

	cert := &ssh.Certificate{
		Key:             userPubKey,
		Serial:          serial,
		CertType:        ssh.UserCert,
		KeyId:           keyID,
		ValidPrincipals: principals,
		ValidAfter:      uint64(validAfter.Unix()),
		ValidBefore:     uint64(validBefore.Unix()),
		Permissions: ssh.Permissions{
			Extensions: extensions,
		},
	}

	if err := cert.SignCert(rand.Reader, c.signer); err != nil {
		return nil, fmt.Errorf("sign OpenSSH user certificate: %w", err)
	}

	extCopy := make(map[string]string, len(extensions))
	for k, v := range extensions {
		extCopy[k] = v
	}

	return &SignResult{
		Certificate: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))),
		KeyID:       keyID,
		Serial:      serial,
		Principals:  principals,
		ValidAfter:  validAfter.Truncate(time.Second),
		ValidBefore: validBefore.Truncate(time.Second),
		Extensions:  extCopy,
	}, nil
}

func savePKCS8PrivateKey(path string, priv ed25519.PrivateKey) error {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	block := &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0o600)
}
