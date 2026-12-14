// SPDX-License-Identifier: EPL-2.0

package sshca

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/elazzi/che-microk8s-extensions/pkg/metrics"
)

const maxSignRequestBytes = 64 << 10 // 64 KiB

// ServerConfig configures the che-ssh-ca HTTP API server.
type ServerConfig struct {
	CA               *CA
	Verifier         *OIDCVerifier
	AuditURL         string
	LifecycleURL     string
	InternalAPIToken string
	HTTPClient       *http.Client
	Logger           *log.Logger
}

// SignHTTPRequest is the JSON body accepted by POST /v1/sign.
type SignHTTPRequest struct {
	PublicKey  string `json:"public_key"`
	TTLSeconds int64  `json:"ttl_seconds,omitempty"`
}

// InternalSignHTTPRequest is the JSON body accepted by POST /v1/internal/sign.
// Only first-party control-plane callers presenting X-Che-Internal-Token may mint
// SSH certificates for authenticated non-OIDC users (e.g. bcrypt local / SAML console sessions).
type InternalSignHTTPRequest struct {
	Principal  string   `json:"principal"`
	Groups     []string `json:"groups,omitempty"`
	PublicKey  string   `json:"public_key"`
	TTLSeconds int64    `json:"ttl_seconds,omitempty"`
}

// Server exposes the che-ssh-ca HTTP endpoints (/healthz, /ca.pub, /v1/sign).
type Server struct {
	ca            *CA
	verifier      *OIDCVerifier
	auditURL      string
	lifecycleURL  string
	internalToken string
	httpClient    *http.Client
	logger        *log.Logger
	metrics       *metrics.Registry
	mux           *http.ServeMux

	revMu        sync.RWMutex
	revokedUsers map[string]bool
	revokedSync  time.Time
}

// NewServer constructs an HTTP handler for che-ssh-ca.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.CA == nil {
		return nil, errors.New("CA is required")
	}
	if cfg.Verifier == nil {
		return nil, errors.New("OIDCVerifier is required")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.Default()
	}

	auditBase := strings.TrimRight(strings.TrimSpace(cfg.AuditURL), "/")
	auditBase = strings.TrimSuffix(auditBase, "/v1/audit")
	lcBase := strings.TrimRight(strings.TrimSpace(cfg.LifecycleURL), "/")
	if lcBase == "" {
		lcBase = strings.TrimRight(strings.TrimSpace(os.Getenv("CHE_LIFECYCLE_URL")), "/")
	}
	if lcBase == "" && auditBase != "" {
		lcBase = auditBase
	}

	internalTok := strings.TrimSpace(cfg.InternalAPIToken)
	if internalTok == "" {
		internalTok = strings.TrimSpace(os.Getenv("CHE_INTERNAL_API_TOKEN"))
	}

	reg := metrics.NewRegistry()
	reg.RegisterHelp("che_ssh_ca_sign_requests_total", "counter", "Total OpenSSH user certificate sign requests handled by che-ssh-ca.")
	s := &Server{
		ca:            cfg.CA,
		verifier:      cfg.Verifier,
		auditURL:      auditBase,
		lifecycleURL:  lcBase,
		internalToken: internalTok,
		httpClient:    client,
		logger:        logger,
		metrics:       reg,
		mux:           http.NewServeMux(),
		revokedUsers:  make(map[string]bool),
	}

	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc("/ca.pub", s.handleCAPub)
	s.mux.HandleFunc("/v1/sign", s.handleSign)
	s.mux.HandleFunc("/v1/internal/sign", s.handleInternalSign)
	s.mux.Handle("/metrics", s.metrics)

	return s, nil
}

// ServeHTTP dispatches HTTP requests to the che-ssh-ca routes.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":         "ok",
		"ca_fingerprint": s.ca.FingerprintSHA256(),
	})
}

func (s *Server) handleCAPub(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = io.WriteString(w, s.ca.AuthorizedPublicKey()+"\n")
	}
}

// isUserRevoked checks live SCIM 2.0 user deactivation/deletion state from <lifecycleURL>/v1/scim/revoked.
func (s *Server) isUserRevoked(ctx context.Context, principal string) bool {
	key := strings.ToLower(strings.TrimSpace(principal))
	if key == "" {
		return true
	}
	if s.lifecycleURL == "" {
		return false
	}

	s.revMu.RLock()
	if !s.revokedSync.IsZero() && time.Since(s.revokedSync) <= time.Second {
		rev := s.revokedUsers[key]
		s.revMu.RUnlock()
		return rev
	}
	s.revMu.RUnlock()

	reqCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, s.lifecycleURL+"/v1/scim/revoked", nil)
	if err != nil {
		return false
	}
	if s.internalToken != "" {
		req.Header.Set("X-Che-Internal-Token", s.internalToken)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		s.revMu.RLock()
		rev := s.revokedUsers[key]
		s.revMu.RUnlock()
		return rev
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		s.revMu.RLock()
		rev := s.revokedUsers[key]
		s.revMu.RUnlock()
		return rev
	}
	var doc struct {
		Revoked []string `json:"revoked"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&doc); err != nil {
		return false
	}

	next := make(map[string]bool, len(doc.Revoked))
	for _, u := range doc.Revoked {
		if k := strings.ToLower(strings.TrimSpace(u)); k != "" {
			next[k] = true
		}
	}
	s.revMu.Lock()
	s.revokedUsers = next
	s.revokedSync = time.Now()
	rev := s.revokedUsers[key]
	s.revMu.Unlock()
	return rev
}

func (s *Server) handleSign(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	token, ok := extractBearerToken(r.Header.Get("Authorization"))
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "missing or invalid Authorization Bearer token")
		return
	}

	claims, err := s.verifier.Verify(r.Context(), token)
	if err != nil {
		s.logger.Printf("ssh-ca: rejected JWT from %s: %v", r.RemoteAddr, err)
		s.metrics.IncCounter("che_ssh_ca_sign_requests_total", map[string]string{"outcome": "denied"})
		s.emitAudit(r.Context(), auditPayload{
			Action:   "ssh.cert.denied",
			SourceIP: r.RemoteAddr,
			Outcome:  "denied",
			Reason:   err.Error(),
		})
		writeJSONError(w, http.StatusUnauthorized, fmt.Sprintf("token verification failed: %v", err))
		return
	}

	principal := claims.Principal()
	if s.isUserRevoked(r.Context(), principal) {
		s.logger.Printf("ssh-ca: denied cert for SCIM-revoked principal %q from %s", principal, r.RemoteAddr)
		s.metrics.IncCounter("che_ssh_ca_sign_requests_total", map[string]string{"outcome": "denied"})
		s.emitAudit(r.Context(), auditPayload{
			Action:   "ssh.cert.denied",
			Actor:    principal,
			Groups:   claims.Groups,
			SourceIP: r.RemoteAddr,
			Outcome:  "denied",
			Reason:   "SCIM user deactivated or revoked",
		})
		writeJSONError(w, http.StatusForbidden, "user account is deactivated or revoked")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxSignRequestBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "failed to read request body")
		return
	}

	var req SignHTTPRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON request body")
		return
	}
	s.signAndRespond(w, r, claims, req.PublicKey, req.TTLSeconds)
}

func (s *Server) handleInternalSign(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.internalToken == "" {
		writeJSONError(w, http.StatusServiceUnavailable, "internal signing unavailable: internal token not configured")
		return
	}
	got := strings.TrimSpace(r.Header.Get("X-Che-Internal-Token"))
	if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(s.internalToken)) != 1 {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized: valid X-Che-Internal-Token required")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxSignRequestBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	var req InternalSignHTTPRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON request body")
		return
	}
	principal := strings.TrimSpace(req.Principal)
	if principal == "" {
		writeJSONError(w, http.StatusBadRequest, "principal is required")
		return
	}
	if s.isUserRevoked(r.Context(), principal) {
		s.metrics.IncCounter("che_ssh_ca_sign_requests_total", map[string]string{"outcome": "denied"})
		s.emitAudit(r.Context(), auditPayload{
			Action:   "ssh.cert.denied",
			Actor:    principal,
			Groups:   req.Groups,
			SourceIP: r.RemoteAddr,
			Outcome:  "denied",
			Reason:   "SCIM user deactivated or revoked",
		})
		writeJSONError(w, http.StatusForbidden, "user account is deactivated or revoked")
		return
	}
	claims := &Claims{
		Subject:           principal,
		PreferredUsername: principal,
		UPN:               principal,
		Email:             principal,
		Groups:            req.Groups,
	}
	s.signAndRespond(w, r, claims, req.PublicKey, req.TTLSeconds)
}

func (s *Server) signAndRespond(w http.ResponseWriter, r *http.Request, claims *Claims, publicKey string, ttlSeconds int64) {
	if strings.TrimSpace(publicKey) == "" {
		writeJSONError(w, http.StatusBadRequest, "public_key is required")
		return
	}

	userPubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid SSH public key: %v", err))
		return
	}

	var requestedTTL time.Duration
	if ttlSeconds > 0 {
		requestedTTL = time.Duration(ttlSeconds) * time.Second
	}

	result, err := s.ca.SignUserCert(claims, userPubKey, requestedTTL)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("failed to sign certificate: %v", err))
		return
	}

	principal := claims.Principal()
	s.logger.Printf("ssh-ca: issued cert serial=%d key_id=%s principals=%v valid_before=%s",
		result.Serial, result.KeyID, result.Principals, result.ValidBefore.Format(time.RFC3339))

	s.metrics.IncCounter("che_ssh_ca_sign_requests_total", map[string]string{"outcome": "allowed"})
	s.emitAudit(r.Context(), auditPayload{
		Action:   "ssh.cert.issued",
		Actor:    principal,
		Groups:   claims.Groups,
		SourceIP: r.RemoteAddr,
		Outcome:  "allowed",
		Details: map[string]any{
			"serial":       result.Serial,
			"key_id":       result.KeyID,
			"principals":   result.Principals,
			"valid_before": result.ValidBefore.Format(time.RFC3339),
		},
	})

	writeJSON(w, http.StatusOK, result)
}

type auditPayload struct {
	Timestamp time.Time      `json:"timestamp"`
	Action    string         `json:"action"`
	Actor     string         `json:"actor,omitempty"`
	Groups    []string       `json:"groups,omitempty"`
	SourceIP  string         `json:"source_ip,omitempty"`
	Outcome   string         `json:"outcome"`
	Reason    string         `json:"reason,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
}

func (s *Server) emitAudit(ctx context.Context, ev auditPayload) {
	if s.auditURL == "" {
		return
	}
	ev.Timestamp = time.Now().UTC()
	data, err := json.Marshal(ev)
	if err != nil {
		return
	}
	postCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(postCtx, http.MethodPost, s.auditURL+"/v1/audit", bytes.NewReader(data))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if s.internalToken != "" {
		req.Header.Set("X-Che-Internal-Token", s.internalToken)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		s.logger.Printf("ssh-ca: audit emit warning: %v", err)
		return
	}
	_ = resp.Body.Close()
}

func extractBearerToken(authHeader string) (string, bool) {
	if authHeader == "" {
		return "", false
	}
	parts := strings.SplitN(strings.TrimSpace(authHeader), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	tok := strings.TrimSpace(parts[1])
	return tok, tok != ""
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
