// SPDX-License-Identifier: EPL-2.0

// Package enterprise implements clean-room EPL-2.0 Coder Enterprise parity modules:
// custom RBAC roles, revocable service-account API tokens, per-session connection
// logs (duration & bytes), and white-label appearance/banner configuration.
package enterprise

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const maxEnterpriseBodyBytes = 256 << 10 // 256 KiB

// CustomRole defines a named permission bundle (e.g. template-admin, auditor).
type CustomRole struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Permissions []string `json:"permissions"`
}

// RoleAssignment binds a CustomRole to an Entra UPN or group.
type RoleAssignment struct {
	Subject string `json:"subject"` // UPN or Entra group
	Role    string `json:"role"`
}

// ServiceAccount represents a non-human CI/CD identity with a SHA-256-hashed revocable token.
type ServiceAccount struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Role        string    `json:"role"`
	TokenPrefix string    `json:"token_prefix"`
	TokenHash   string    `json:"-"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	Revoked     bool      `json:"revoked"`
}

type persistedServiceAccount struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Role        string    `json:"role"`
	TokenPrefix string    `json:"token_prefix"`
	TokenHash   string    `json:"token_hash,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	Revoked     bool      `json:"revoked"`
}

// ConnectionRecord tracks an individual SSH/VS Code/Browser workspace session.
type ConnectionRecord struct {
	ID          string    `json:"id"`
	Workspace   string    `json:"workspace"`
	UserUPN     string    `json:"user_upn"`
	Protocol    string    `json:"protocol"` // ssh-relay | vscode-web | port-share
	SourceIP    string    `json:"source_ip,omitempty"`
	StartedAt   time.Time `json:"started_at"`
	DurationSec float64   `json:"duration_sec"`
	BytesIn     int64     `json:"bytes_in"`
	BytesOut    int64     `json:"bytes_out"`
	Status      string    `json:"status"` // closed | active
}

// Appearance configures white-label branding and announcement banners.
type Appearance struct {
	OrgName     string `json:"org_name"`
	BannerText  string `json:"banner_text"`
	BannerColor string `json:"banner_color"` // blue | amber | green
	SupportURL  string `json:"support_url,omitempty"`
}

// DeploymentSettings stores cluster-wide MicroK8s, Entra ID, PowerStore CSI, SSH, and Copilot settings.
type DeploymentSettings struct {
	EntraIssuerURL         string `json:"entra_issuer_url"`
	EntraClientID          string `json:"entra_client_id"`
	AdminEntraGroup        string `json:"admin_entra_group"`
	SCIMEnabled            bool   `json:"scim_enabled"`
	RoutableIPv4CIDR       string `json:"routable_ipv4_cidr"`
	SSHCertTTL             string `json:"ssh_cert_ttl"`
	SSHRelayDefault        bool   `json:"ssh_relay_default"`
	PowerStoreStorageClass string `json:"powerstore_storage_class"`
	PowerStoreSnapClass    string `json:"powerstore_snap_class"`
	DormancyPreDeleteSnap  bool   `json:"dormancy_pre_delete_snapshot"`
	CopilotEnterpriseHost  string `json:"copilot_enterprise_host"`
	BlockThirdPartyAI      bool   `json:"block_third_party_ai"`
	DefaultIdleTTL         string `json:"default_idle_ttl"`
	HardMaxDeadline        string `json:"hard_max_deadline"`
}

// Store holds custom roles, service accounts, connection logs, appearance, and deployment settings.
type Store struct {
	mu          sync.RWMutex
	roles       map[string]CustomRole
	assignments []RoleAssignment
	sa          map[string]*ServiceAccount
	saHashes    map[string]string // tokenHash -> saID
	conns       []ConnectionRecord
	appearance  Appearance
	settings    DeploymentSettings
	stateFile   string
	seq         uint64
}

// NewStore initializes the enterprise store with default built-in custom roles, branding, and settings.
func NewStore() *Store {
	return &Store{
		roles: map[string]CustomRole{
			"platform-admin": {Name: "platform-admin", Description: "Full control plane & security admin", Permissions: []string{"*"}},
			"template-admin": {Name: "template-admin", Description: "Publish & promote DevWorkspace templates", Permissions: []string{"templates:write", "prebuilds:write"}},
			"auditor":        {Name: "auditor", Description: "Read-only SIEM audit, insights, and connection logs", Permissions: []string{"audit:read", "insights:read", "connections:read"}},
		},
		sa:       make(map[string]*ServiceAccount),
		saHashes: make(map[string]string),
		appearance: Appearance{
			OrgName:     "Eclipse Che Enterprise",
			BannerText:  "",
			BannerColor: "blue",
		},
		settings: DeploymentSettings{
			EntraIssuerURL:         "https://login.microsoftonline.com/<tenant-id>/v2.0",
			EntraClientID:          "che-microk8s-enterprise",
			AdminEntraGroup:        "che-admins",
			SCIMEnabled:            true,
			RoutableIPv4CIDR:       "10.50.10.0/24",
			SSHCertTTL:             "8h",
			SSHRelayDefault:        true,
			PowerStoreStorageClass: "powerstore-ext4",
			PowerStoreSnapClass:    "powerstore-snapclass",
			DormancyPreDeleteSnap:  true,
			CopilotEnterpriseHost:  "corp.ghe.com",
			BlockThirdPartyAI:      true,
			DefaultIdleTTL:         "30m",
			HardMaxDeadline:        "12h",
		},
	}
}

// SetStateFile loads persisted enterprise config (including SA TokenHash index) and writes future updates atomically.
func (s *Store) SetStateFile(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stateFile = strings.TrimSpace(path)
	if s.stateFile == "" {
		return nil
	}
	raw, err := os.ReadFile(s.stateFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var snap struct {
		Roles       map[string]CustomRole               `json:"roles"`
		Assignments []RoleAssignment                    `json:"assignments"`
		SA          map[string]*persistedServiceAccount `json:"service_accounts"`
		Conns       []ConnectionRecord                  `json:"connections"`
		Appearance  Appearance                          `json:"appearance"`
		Settings    DeploymentSettings                  `json:"deployment_settings"`
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		return err
	}
	if len(snap.Roles) > 0 {
		s.roles = snap.Roles
	}
	if snap.Assignments != nil {
		s.assignments = snap.Assignments
	}
	if snap.SA != nil {
		s.sa = make(map[string]*ServiceAccount, len(snap.SA))
		s.saHashes = make(map[string]string, len(snap.SA))
		for id, psa := range snap.SA {
			if psa == nil {
				continue
			}
			acc := &ServiceAccount{
				ID:          psa.ID,
				Name:        psa.Name,
				Role:        psa.Role,
				TokenPrefix: psa.TokenPrefix,
				TokenHash:   psa.TokenHash,
				CreatedAt:   psa.CreatedAt,
				ExpiresAt:   psa.ExpiresAt,
				Revoked:     psa.Revoked,
			}
			if acc.ID == "" {
				acc.ID = id
			}
			s.sa[acc.ID] = acc
			if acc.TokenHash != "" {
				s.saHashes[acc.TokenHash] = acc.ID
			}
		}
	}
	if snap.Conns != nil {
		s.conns = snap.Conns
	}
	if snap.Appearance.OrgName != "" {
		s.appearance = snap.Appearance
	}
	if snap.Settings.EntraIssuerURL != "" {
		s.settings = snap.Settings
	}
	return nil
}

func (s *Store) persistLocked() {
	if s.stateFile == "" {
		return
	}
	if dir := filepath.Dir(s.stateFile); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	persistedSAs := make(map[string]*persistedServiceAccount, len(s.sa))
	for id, acc := range s.sa {
		if acc == nil {
			continue
		}
		persistedSAs[id] = &persistedServiceAccount{
			ID:          acc.ID,
			Name:        acc.Name,
			Role:        acc.Role,
			TokenPrefix: acc.TokenPrefix,
			TokenHash:   acc.TokenHash,
			CreatedAt:   acc.CreatedAt,
			ExpiresAt:   acc.ExpiresAt,
			Revoked:     acc.Revoked,
		}
	}
	raw, err := json.MarshalIndent(map[string]any{
		"roles":               s.roles,
		"assignments":         s.assignments,
		"service_accounts":    persistedSAs,
		"connections":         s.conns,
		"appearance":          s.appearance,
		"deployment_settings": s.settings,
	}, "", "  ")
	if err != nil {
		return
	}
	tmp := s.stateFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, s.stateFile)
	}
}

// RecordConnection appends a session record (called by sshrelay on tunnel close).
func (s *Store) RecordConnection(rec ConnectionRecord) {
	s.mu.Lock()
	s.seq++
	if rec.ID == "" {
		rec.ID = fmt.Sprintf("conn-%d", s.seq)
	}
	if rec.StartedAt.IsZero() {
		rec.StartedAt = time.Now().UTC()
	}
	if rec.Status == "" {
		rec.Status = "closed"
	}
	s.conns = append(s.conns, rec)
	if len(s.conns) > 1000 {
		s.conns = s.conns[len(s.conns)-1000:]
	}
	s.persistLocked()
	s.mu.Unlock()
}

// CreateServiceAccount mints a revocable API token (`che_sa_<hex>`), returning the raw token once.
func (s *Store) CreateServiceAccount(name, role string, ttlDays int) (ServiceAccount, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return ServiceAccount{}, "", fmt.Errorf("name is required")
	}
	if role == "" {
		role = "auditor"
	}
	if ttlDays <= 0 {
		ttlDays = 90
	}
	rnd := make([]byte, 24)
	_, _ = rand.Read(rnd)
	rawToken := "che_sa_" + hex.EncodeToString(rnd)
	sum := sha256.Sum256([]byte(rawToken))
	hashHex := hex.EncodeToString(sum[:])

	now := time.Now().UTC()
	s.mu.Lock()
	s.seq++
	acc := &ServiceAccount{
		ID:          fmt.Sprintf("sa-%d", s.seq),
		Name:        name,
		Role:        role,
		TokenPrefix: rawToken[:14] + "...",
		TokenHash:   hashHex,
		CreatedAt:   now,
		ExpiresAt:   now.Add(time.Duration(ttlDays) * 24 * time.Hour),
	}
	s.sa[acc.ID] = acc
	s.saHashes[hashHex] = acc.ID
	s.persistLocked()
	cp := *acc
	s.mu.Unlock()
	return cp, rawToken, nil
}

// VerifyServiceAccountToken checks a bearer token against active, non-revoked service accounts.
func (s *Store) VerifyServiceAccountToken(rawToken string) (ServiceAccount, bool) {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawToken)))
	hashHex := hex.EncodeToString(sum[:])
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.saHashes[hashHex]
	if !ok {
		return ServiceAccount{}, false
	}
	acc := s.sa[id]
	if acc == nil || acc.Revoked || time.Now().UTC().After(acc.ExpiresAt) {
		return ServiceAccount{}, false
	}
	return *acc, true
}

// AuthorizeServiceAccountRequest checks whether a verified ServiceAccount's CustomRole permits
// calling method + path, returning (allowed, isPlatformAdmin).
func (s *Store) AuthorizeServiceAccountRequest(sa ServiceAccount, method, path string) (bool, bool) {
	s.mu.RLock()
	rl, exists := s.roles[sa.Role]
	s.mu.RUnlock()
	if !exists {
		return false, false
	}
	for _, perm := range rl.Permissions {
		p := strings.TrimSpace(perm)
		if p == "*" {
			return true, true
		}
		switch p {
		case "templates:write":
			if strings.HasPrefix(path, "/v1/templates") {
				return true, false
			}
		case "templates:read":
			if method == http.MethodGet && strings.HasPrefix(path, "/v1/templates") {
				return true, false
			}
		case "prebuilds:write":
			if strings.HasPrefix(path, "/v1/prebuilds") {
				return true, false
			}
		case "prebuilds:read":
			if method == http.MethodGet && strings.HasPrefix(path, "/v1/prebuilds") {
				return true, false
			}
		case "audit:read":
			if method == http.MethodGet && strings.HasPrefix(path, "/v1/audit") {
				return true, false
			}
		case "insights:read":
			if method == http.MethodGet && strings.HasPrefix(path, "/v1/insights") {
				return true, false
			}
		case "connections:read":
			if method == http.MethodGet && strings.HasPrefix(path, "/v1/connections") {
				return true, false
			}
		}
	}
	return false, false
}

// HTTPHandler serves /v1/roles, /v1/role-assignments, /v1/service-accounts, /v1/connections, /v1/appearance.
func (s *Store) HTTPHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/v1/roles", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			s.mu.RLock()
			out := make([]CustomRole, 0, len(s.roles))
			for _, rl := range s.roles {
				out = append(out, rl)
			}
			s.mu.RUnlock()
			sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
			_ = json.NewEncoder(w).Encode(out)
		case http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, maxEnterpriseBodyBytes)
			var rl CustomRole
			if err := json.NewDecoder(r.Body).Decode(&rl); err != nil || strings.TrimSpace(rl.Name) == "" {
				http.Error(w, "valid role with name required", http.StatusBadRequest)
				return
			}
			s.mu.Lock()
			s.roles[rl.Name] = rl
			s.persistLocked()
			s.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(rl)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/v1/role-assignments", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			s.mu.RLock()
			out := append([]RoleAssignment(nil), s.assignments...)
			s.mu.RUnlock()
			_ = json.NewEncoder(w).Encode(out)
		case http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, maxEnterpriseBodyBytes)
			var ra RoleAssignment
			if err := json.NewDecoder(r.Body).Decode(&ra); err != nil || ra.Subject == "" || ra.Role == "" {
				http.Error(w, "subject and role required", http.StatusBadRequest)
				return
			}
			s.mu.Lock()
			s.assignments = append(s.assignments, ra)
			s.persistLocked()
			s.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(ra)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/v1/service-accounts", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			s.mu.RLock()
			out := make([]ServiceAccount, 0, len(s.sa))
			for _, a := range s.sa {
				out = append(out, *a)
			}
			s.mu.RUnlock()
			sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
			_ = json.NewEncoder(w).Encode(out)
		case http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, maxEnterpriseBodyBytes)
			var req struct {
				Name    string `json:"name"`
				Role    string `json:"role"`
				TTLDays int    `json:"ttl_days"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			acc, tok, err := s.CreateServiceAccount(req.Name, req.Role, req.TTLDays)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"account": acc, "token": tok})
		case http.MethodDelete:
			id := strings.TrimSpace(r.URL.Query().Get("id"))
			s.mu.Lock()
			if acc, ok := s.sa[id]; ok {
				acc.Revoked = true
				s.persistLocked()
			}
			s.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "revoked", "id": id})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/v1/connections", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			s.mu.RLock()
			out := append([]ConnectionRecord(nil), s.conns...)
			s.mu.RUnlock()
			_ = json.NewEncoder(w).Encode(out)
		case http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, maxEnterpriseBodyBytes)
			var rec ConnectionRecord
			if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			s.RecordConnection(rec)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(rec)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/v1/appearance", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			s.mu.RLock()
			ap := s.appearance
			s.mu.RUnlock()
			_ = json.NewEncoder(w).Encode(ap)
		case http.MethodPut, http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, maxEnterpriseBodyBytes)
			var ap Appearance
			if err := json.NewDecoder(r.Body).Decode(&ap); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if strings.TrimSpace(ap.OrgName) == "" {
				ap.OrgName = "Eclipse Che Enterprise"
			}
			s.mu.Lock()
			s.appearance = ap
			s.persistLocked()
			s.mu.Unlock()
			_ = json.NewEncoder(w).Encode(ap)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/v1/deployment-settings", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			s.mu.RLock()
			st := s.settings
			s.mu.RUnlock()
			_ = json.NewEncoder(w).Encode(st)
		case http.MethodPut, http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, maxEnterpriseBodyBytes)
			var st DeploymentSettings
			if err := json.NewDecoder(r.Body).Decode(&st); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			s.mu.Lock()
			s.settings = st
			s.persistLocked()
			s.mu.Unlock()
			_ = json.NewEncoder(w).Encode(st)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	return mux
}
