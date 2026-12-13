// SPDX-License-Identifier: EPL-2.0

// Package enterprise implements clean-room EPL-2.0 Enterprise CDE modules:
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

var (
	// ErrBuiltinRole is returned when attempting to delete a protected built-in role.
	ErrBuiltinRole = errors.New("cannot delete built-in role")
	// ErrRoleNotFound is returned when deleting a role that does not exist.
	ErrRoleNotFound = errors.New("role not found")
)

// KeyValuePersister abstracts pluggable HA state persistence (FileStore or PostgresStore).
type KeyValuePersister interface {
	LoadJSON(key string, dst any) (bool, error)
	SaveJSON(key string, val any) error
}

type versionedKeyValuePersister interface {
	PeekRevision(key string) (uint64, bool, error)
	LoadVersionedJSON(key string, dst any) (uint64, bool, error)
}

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

// DeploymentSettings stores cluster-wide MicroK8s, Entra ID, Storage, SSH, Lifecycle, Notification, and AI Governance settings.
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
	DefaultStorageGiB      int    `json:"default_storage_gib,omitempty"`
	MaxPrebuildClones      int    `json:"max_prebuild_clones,omitempty"`
	LabResourceCap         bool   `json:"lab_resource_cap,omitempty"`
	DormancyInactivityDays int    `json:"dormancy_inactivity_days,omitempty"`
	DormancyGraceDays      int    `json:"dormancy_grace_days,omitempty"`
	DormancyPreDeleteSnap  bool   `json:"dormancy_pre_delete_snapshot"`
	CopilotEnterpriseHost  string `json:"copilot_enterprise_host"`
	BlockThirdPartyAI      bool   `json:"block_third_party_ai"`
	RequireCatalogTemplate bool   `json:"require_catalog_template,omitempty"`
	RequireActiveTemplate  bool   `json:"require_active_template_version,omitempty"`
	EnforceNetworkPolicy   bool   `json:"enforce_network_policy,omitempty"`
	AllowedImageRegistries string `json:"allowed_image_registries,omitempty"`
	MaxPortShareLevel      string `json:"max_port_share_level,omitempty"`
	DefaultIdleTTL         string `json:"default_idle_ttl"`
	HardMaxDeadline        string `json:"hard_max_deadline"`
	NotifyWebhookURL       string `json:"notify_webhook_url,omitempty"`
}

type enterpriseSnapshot struct {
	Roles       map[string]CustomRole               `json:"roles"`
	Assignments []RoleAssignment                    `json:"assignments"`
	SA          map[string]*persistedServiceAccount `json:"service_accounts"`
	Conns       []ConnectionRecord                  `json:"connections"`
	Appearance  Appearance                          `json:"appearance"`
	Settings    DeploymentSettings                  `json:"deployment_settings"`
	Seq         uint64                              `json:"seq,omitempty"`
}

// Store holds custom roles, service accounts, connection logs, appearance, and deployment settings.
type Store struct {
	mu               sync.RWMutex
	roles            map[string]CustomRole
	assignments      []RoleAssignment
	sa               map[string]*ServiceAccount
	saHashes         map[string]string // tokenHash -> saID
	conns            []ConnectionRecord
	appearance       Appearance
	settings         DeploymentSettings
	stateFile        string
	persister        KeyValuePersister
	lastRev          uint64
	lastSync         time.Time
	onChange         func()
	onSettingsChange func(DeploymentSettings)
	seq              uint64
	hasNonFileChange bool
}

func builtinRoles() map[string]CustomRole {
	return map[string]CustomRole{
		"platform-admin": {Name: "platform-admin", Description: "Full control plane & security admin", Permissions: []string{"*"}},
		"template-admin": {Name: "template-admin", Description: "Publish & promote DevWorkspace templates", Permissions: []string{"templates:write", "prebuilds:write"}},
		"auditor":        {Name: "auditor", Description: "Read-only SIEM audit, insights, and connection logs", Permissions: []string{"audit:read", "insights:read", "connections:read"}},
	}
}

func isBuiltinRole(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "platform-admin", "template-admin", "auditor":
		return true
	default:
		return false
	}
}

// NewStore initializes the enterprise store with default built-in custom roles, branding, and settings.
func NewStore() *Store {
	return &Store{
		roles:    builtinRoles(),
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
			RoutableIPv4CIDR:       "",
			SSHCertTTL:             "8h",
			SSHRelayDefault:        true,
			PowerStoreStorageClass: "powerstore-ext4",
			PowerStoreSnapClass:    "powerstore-snapclass",
			DefaultStorageGiB:      30,
			MaxPrebuildClones:      0,
			LabResourceCap:         false,
			DormancyInactivityDays: 0,
			DormancyGraceDays:      0,
			DormancyPreDeleteSnap:  true,
			CopilotEnterpriseHost:  "corp.ghe.com",
			BlockThirdPartyAI:      true,
			RequireCatalogTemplate: true,
			RequireActiveTemplate:  false,
			EnforceNetworkPolicy:   true,
			AllowedImageRegistries: "",
			MaxPortShareLevel:      "authenticated",
			DefaultIdleTTL:         "30m",
			HardMaxDeadline:        "12h",
			NotifyWebhookURL:       "",
		},
	}
}

// SetOnChange registers an optional callback invoked after enterprise store mutations.
func (s *Store) SetOnChange(fn func()) {
	s.mu.Lock()
	s.onChange = fn
	s.mu.Unlock()
}

// SetOnDeploymentSettingsChange registers an optional callback invoked whenever DeploymentSettings change.
func (s *Store) SetOnDeploymentSettingsChange(fn func(DeploymentSettings)) {
	s.mu.Lock()
	s.onSettingsChange = fn
	s.mu.Unlock()
}

func (s *Store) buildSnapshotLocked() enterpriseSnapshot {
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
	return enterpriseSnapshot{
		Roles:       s.roles,
		Assignments: s.assignments,
		SA:          persistedSAs,
		Conns:       s.conns,
		Appearance:  s.appearance,
		Settings:    s.settings,
		Seq:         s.seq,
	}
}

func (s *Store) applySnapshotLocked(snap enterpriseSnapshot) {
	if len(snap.Roles) > 0 {
		merged := builtinRoles()
		for k, v := range snap.Roles {
			merged[k] = v
		}
		s.roles = merged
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
	if snap.Settings.EntraIssuerURL != "" || snap.Settings.PowerStoreStorageClass != "" || snap.Settings.DefaultIdleTTL != "" {
		s.settings = snap.Settings
	}
	if snap.Seq > s.seq {
		s.seq = snap.Seq
	}
	minSeq := uint64(len(s.sa) + len(s.conns))
	if minSeq > s.seq {
		s.seq = minSeq
	}
}

// SetPersister attaches an HA Store (e.g. PostgresStore) using key "enterprise".
func (s *Store) SetPersister(p KeyValuePersister) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.persister = p
	s.lastRev = 0
	s.lastSync = time.Time{}
	if p == nil {
		return nil
	}
	var snap enterpriseSnapshot
	if vp, isVP := p.(versionedKeyValuePersister); isVP {
		rev, ok, err := vp.LoadVersionedJSON("enterprise", &snap)
		if err != nil {
			return err
		}
		if ok {
			s.applySnapshotLocked(snap)
			s.lastRev = rev
			s.lastSync = time.Now()
			return nil
		}
	} else {
		ok, err := p.LoadJSON("enterprise", &snap)
		if err != nil {
			return err
		}
		if ok {
			s.applySnapshotLocked(snap)
			s.lastSync = time.Now()
			return nil
		}
	}
	if s.stateFile != "" || s.hasNonFileChange || len(s.sa) > 0 || len(s.conns) > 0 || len(s.roles) > 3 {
		_ = p.SaveJSON("enterprise", s.buildSnapshotLocked())
		if vp, isVP := p.(versionedKeyValuePersister); isVP {
			if rev, found, err := vp.PeekRevision("enterprise"); err == nil && found {
				s.lastRev = rev
				s.lastSync = time.Now()
			}
		}
	}
	return nil
}

// SetStateFile loads persisted enterprise config (including SA TokenHash index) and writes future updates atomically.
// When an HA Persister is attached and already holds "enterprise", PostgreSQL remains authoritative.
func (s *Store) SetStateFile(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stateFile = strings.TrimSpace(path)
	if s.persister != nil {
		if vp, isVP := s.persister.(versionedKeyValuePersister); isVP {
			if _, found, err := vp.PeekRevision("enterprise"); err == nil && found {
				return nil
			}
		} else {
			var existing enterpriseSnapshot
			if ok, err := s.persister.LoadJSON("enterprise", &existing); err == nil && ok {
				return nil
			}
		}
	}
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
	var snap enterpriseSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return err
	}
	s.applySnapshotLocked(snap)
	if s.persister != nil {
		_ = s.persister.SaveJSON("enterprise", s.buildSnapshotLocked())
		if vp, isVP := s.persister.(versionedKeyValuePersister); isVP {
			if rev, found, err := vp.PeekRevision("enterprise"); err == nil && found {
				s.lastRev = rev
				s.lastSync = time.Now()
			}
		}
	}
	return nil
}

func (s *Store) persistLocked() {
	s.hasNonFileChange = true
	snapshot := s.buildSnapshotLocked()
	if s.persister != nil {
		_ = s.persister.SaveJSON("enterprise", snapshot)
		if vp, ok := s.persister.(versionedKeyValuePersister); ok {
			if rev, found, err := vp.PeekRevision("enterprise"); err == nil && found {
				s.lastRev = rev
				s.lastSync = time.Now()
			}
		}
	}
	if s.onChange != nil {
		go s.onChange()
	}
	if s.stateFile == "" {
		return
	}
	if dir := filepath.Dir(s.stateFile); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	raw, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return
	}
	tmp := s.stateFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, s.stateFile)
	}
}

func (s *Store) syncFromPersister(force bool) {
	s.mu.RLock()
	p := s.persister
	lastRev := s.lastRev
	recent := !force && !s.lastSync.IsZero() && time.Since(s.lastSync) < 120*time.Millisecond
	s.mu.RUnlock()
	if p == nil || recent {
		return
	}
	vp, ok := p.(versionedKeyValuePersister)
	if !ok {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.lastSync = time.Now()
		var snap enterpriseSnapshot
		if okLoad, err := p.LoadJSON("enterprise", &snap); err == nil && okLoad {
			s.applySnapshotLocked(snap)
		}
		return
	}
	rev, found, err := vp.PeekRevision("enterprise")
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastSync = time.Now()
	if !found || (rev == s.lastRev && rev == lastRev) {
		return
	}
	var snap enterpriseSnapshot
	loadedRev, okLoad, lerr := vp.LoadVersionedJSON("enterprise", &snap)
	if lerr != nil || !okLoad {
		return
	}
	s.applySnapshotLocked(snap)
	s.lastRev = loadedRev
}

// ListRoles returns all built-in and custom RBAC roles sorted by name.
func (s *Store) ListRoles() []CustomRole {
	s.syncFromPersister(false)
	s.mu.RLock()
	out := make([]CustomRole, 0, len(s.roles))
	for _, rl := range s.roles {
		cp := rl
		cp.Permissions = append([]string(nil), rl.Permissions...)
		out = append(out, cp)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// UpsertRole creates or updates a CustomRole and persists it across HA replicas.
func (s *Store) UpsertRole(rl CustomRole) error {
	s.syncFromPersister(true)
	rl.Name = strings.TrimSpace(rl.Name)
	if rl.Name == "" {
		return fmt.Errorf("role name is required")
	}
	s.mu.Lock()
	s.roles[rl.Name] = rl
	s.persistLocked()
	s.mu.Unlock()
	return nil
}

// DeleteRole deletes a custom role while protecting built-ins (platform-admin, template-admin, auditor).
func (s *Store) DeleteRole(name string) error {
	s.syncFromPersister(true)
	target := strings.TrimSpace(name)
	if target == "" {
		return fmt.Errorf("role name is required")
	}
	if isBuiltinRole(target) {
		return fmt.Errorf("%w: %q", ErrBuiltinRole, target)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.roles[target]; !exists {
		return fmt.Errorf("%w: %q", ErrRoleNotFound, target)
	}
	delete(s.roles, target)
	s.persistLocked()
	return nil
}

// GetAppearance returns the current white-label branding and announcement banner configuration.
func (s *Store) GetAppearance() Appearance {
	s.syncFromPersister(false)
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.appearance
}

// SetAppearance updates white-label branding and persists across HA replicas.
func (s *Store) SetAppearance(ap Appearance) Appearance {
	s.syncFromPersister(true)
	if strings.TrimSpace(ap.OrgName) == "" {
		ap.OrgName = "Eclipse Che Enterprise"
	}
	s.mu.Lock()
	s.appearance = ap
	s.persistLocked()
	s.mu.Unlock()
	return ap
}

// GetDeploymentSettings returns the current cluster-wide DeploymentSettings across HA replicas.
func (s *Store) GetDeploymentSettings() DeploymentSettings {
	s.syncFromPersister(false)
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.settings
}

// SetDeploymentSettings updates DeploymentSettings, persists across HA replicas, and triggers any listener.
func (s *Store) SetDeploymentSettings(st DeploymentSettings) DeploymentSettings {
	s.syncFromPersister(true)
	s.mu.Lock()
	s.settings = st
	s.persistLocked()
	fn := s.onSettingsChange
	s.mu.Unlock()
	if fn != nil {
		fn(st)
	}
	return st
}

// RecordConnection appends a session record (called by sshrelay on tunnel close).
func (s *Store) RecordConnection(rec ConnectionRecord) {
	s.syncFromPersister(true)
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
	s.syncFromPersister(true)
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
	saID := fmt.Sprintf("sa-%d-%s", s.seq, hex.EncodeToString(rnd[:4]))
	acc := &ServiceAccount{
		ID:          saID,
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

// RevokeServiceAccount marks a service account token revoked immediately across all HA replicas.
func (s *Store) RevokeServiceAccount(id string) bool {
	s.syncFromPersister(true)
	key := strings.TrimSpace(id)
	if key == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, ok := s.sa[key]
	if !ok || acc == nil {
		return false
	}
	acc.Revoked = true
	s.persistLocked()
	return true
}

// VerifyServiceAccountToken checks a bearer token against active, non-revoked service accounts,
// forcing an HA revision check so newly minted and newly revoked tokens take effect immediately across replicas.
func (s *Store) VerifyServiceAccountToken(rawToken string) (ServiceAccount, bool) {
	s.syncFromPersister(true)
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
	s.syncFromPersister(false)
	if strings.HasPrefix(path, "/v1/internal/") {
		return false, false
	}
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
		if path == "/mcp" && (p != "") {
			return true, false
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
			if method == http.MethodGet && (strings.HasPrefix(path, "/v1/connections") || strings.HasPrefix(path, "/v1/ssh-relay/stats")) {
				return true, false
			}
		case "workspaces:write":
			if strings.HasPrefix(path, "/v1/ws") || strings.HasPrefix(path, "/v1/workspaces") {
				return true, false
			}
		case "workspaces:read":
			if method == http.MethodGet && (strings.HasPrefix(path, "/v1/ws") || strings.HasPrefix(path, "/v1/workspaces")) {
				return true, false
			}
		case "quotas:write":
			if strings.HasPrefix(path, "/v1/quotas") {
				return true, false
			}
		case "quotas:read":
			if method == http.MethodGet && strings.HasPrefix(path, "/v1/quotas") {
				return true, false
			}
		case "groups:write":
			if strings.HasPrefix(path, "/v1/groups") {
				return true, false
			}
		case "groups:read":
			if method == http.MethodGet && strings.HasPrefix(path, "/v1/groups") {
				return true, false
			}
		case "shares:write":
			if strings.HasPrefix(path, "/v1/shares") {
				return true, false
			}
		case "shares:read":
			if method == http.MethodGet && strings.HasPrefix(path, "/v1/shares") {
				return true, false
			}
		case "mcp:read", "mcp:write", "mcp:*":
			if path == "/mcp" {
				return true, false
			}
		}
	}
	return false, false
}

// HTTPHandler serves /v1/roles, /v1/role-assignments, /v1/service-accounts, /v1/connections,
// /v1/appearance, and /v1/deployment-settings.
func (s *Store) HTTPHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/v1/roles", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(s.ListRoles())
		case http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, maxEnterpriseBodyBytes)
			var rl CustomRole
			if err := json.NewDecoder(r.Body).Decode(&rl); err != nil || strings.TrimSpace(rl.Name) == "" {
				http.Error(w, "valid role with name required", http.StatusBadRequest)
				return
			}
			rl.Name = strings.TrimSpace(rl.Name)
			if err := s.UpsertRole(rl); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(rl)
		case http.MethodDelete:
			name := strings.TrimSpace(r.URL.Query().Get("name"))
			if name == "" {
				http.Error(w, "name query parameter is required", http.StatusBadRequest)
				return
			}
			if err := s.DeleteRole(name); err != nil {
				if errors.Is(err, ErrBuiltinRole) {
					http.Error(w, err.Error(), http.StatusForbidden)
					return
				}
				http.Error(w, err.Error(), http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "deleted", "name": name})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/v1/role-assignments", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			s.syncFromPersister(false)
			s.mu.RLock()
			out := append([]RoleAssignment(nil), s.assignments...)
			s.mu.RUnlock()
			_ = json.NewEncoder(w).Encode(out)
		case http.MethodPost:
			s.syncFromPersister(true)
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
			s.syncFromPersister(false)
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
			s.RevokeServiceAccount(id)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "revoked", "id": id})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/v1/connections", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			s.syncFromPersister(false)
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
			_ = json.NewEncoder(w).Encode(s.GetAppearance())
		case http.MethodPut, http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, maxEnterpriseBodyBytes)
			var ap Appearance
			if err := json.NewDecoder(r.Body).Decode(&ap); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			saved := s.SetAppearance(ap)
			_ = json.NewEncoder(w).Encode(saved)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/v1/deployment-settings", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(s.GetDeploymentSettings())
		case http.MethodPut, http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, maxEnterpriseBodyBytes)
			var st DeploymentSettings
			if err := json.NewDecoder(r.Body).Decode(&st); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			saved := s.SetDeploymentSettings(st)
			_ = json.NewEncoder(w).Encode(saved)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	return mux
}
