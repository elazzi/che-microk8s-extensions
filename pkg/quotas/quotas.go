// SPDX-License-Identifier: EPL-2.0

// Package quotas enforces clean-room per-Entra-group and per-user resource budgets
// (max workspaces / PVCs, vCPU, RAM GiB, and dedicated Dell PowerStore / K8s PVC GiB),
// keeping persistent volume storage accounted while workspaces are stopped until deleted.
package quotas

import (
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

// GroupQuota defines the maximum resource budget granted to each member of an Entra ID / SAML group.
type GroupQuota struct {
	EntraGroup    string `yaml:"entra_group" json:"entra_group"`
	MaxWorkspaces int    `yaml:"max_workspaces" json:"max_workspaces"`
	MaxCPU        int    `yaml:"max_cpu" json:"max_cpu"`
	MaxMemoryGiB  int    `yaml:"max_memory_gib" json:"max_memory_gib"`
	MaxStorageGiB int    `yaml:"max_storage_gib" json:"max_storage_gib"`
}

// UserQuota defines an individual per-user resource quota override (taking precedence over group quotas).
type UserQuota struct {
	UserUPN       string `yaml:"user_upn" json:"user_upn"`
	MaxWorkspaces int    `yaml:"max_workspaces" json:"max_workspaces"`
	MaxCPU        int    `yaml:"max_cpu" json:"max_cpu"`
	MaxMemoryGiB  int    `yaml:"max_memory_gib" json:"max_memory_gib"`
	MaxStorageGiB int    `yaml:"max_storage_gib" json:"max_storage_gib"`
}

// Allocation tracks resources consumed by a single workspace owned by an Entra ID / SAML user.
// When Stopped is true, CPU and MemoryGiB are released while StorageGiB (the dedicated PVC)
// remains counted against the user's storage quota until Delete() calls Release().
type Allocation struct {
	Workspace  string `json:"workspace"`
	OwnerUPN   string `json:"owner_upn"`
	CPU        int    `json:"cpu"`
	MemoryGiB  int    `json:"memory_gib"`
	StorageGiB int    `json:"storage_gib"`
	Stopped    bool   `json:"stopped,omitempty"`
}

// UsageSummary reports a user's current usage against their effective quota (user override or highest group).
type UsageSummary struct {
	OwnerUPN        string     `json:"owner_upn"`
	MatchedGroup    string     `json:"matched_group"`
	Workspaces      int        `json:"workspaces"`       // running workspaces
	TotalVolumes    int        `json:"total_volumes"`    // running + stopped dedicated PVCs
	CPU             int        `json:"cpu"`              // running vCPU
	MemoryGiB       int        `json:"memory_gib"`       // running RAM GiB
	StorageGiB      int        `json:"storage_gib"`      // total dedicated PVC GiB (running + stopped)
	EffectiveQuota  GroupQuota `json:"effective_quota"`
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

type casKeyValuePersister interface {
	versionedKeyValuePersister
	CompareAndSwapJSON(key string, expectedRev uint64, val any) (uint64, error)
}

// Manager stores group quotas, per-user overrides, and workspace allocations with atomic JSON or PostgreSQL persistence.
type Manager struct {
	mu             sync.RWMutex
	quotas         map[string]GroupQuota // entraGroup -> GroupQuota
	userQuotas     map[string]UserQuota  // lowercase userUPN -> UserQuota
	allocations    map[string]Allocation // owner/workspace -> Allocation
	defaultQ       GroupQuota
	stateFile      string
	persister      KeyValuePersister
	lastRev        uint64
	lastSync       time.Time
	onChange       func()
	onQuotaChanged func(target string, isUser bool)
}

// NewManager creates a quota Manager with a conservative default fallback quota.
func NewManager(defaultQuota GroupQuota) *Manager {
	if defaultQuota.MaxWorkspaces <= 0 {
		defaultQuota.MaxWorkspaces = 3
	}
	if defaultQuota.MaxCPU <= 0 {
		defaultQuota.MaxCPU = 16
	}
	if defaultQuota.MaxMemoryGiB <= 0 {
		defaultQuota.MaxMemoryGiB = 32
	}
	if defaultQuota.MaxStorageGiB <= 0 {
		defaultQuota.MaxStorageGiB = 100
	}
	if defaultQuota.EntraGroup == "" {
		defaultQuota.EntraGroup = "_default"
	}
	return &Manager{
		quotas:      make(map[string]GroupQuota),
		userQuotas:  make(map[string]UserQuota),
		allocations: make(map[string]Allocation),
		defaultQ:    defaultQuota,
	}
}

// SetPersister attaches an HA Store (e.g. PostgresStore) and loads existing quota state if present.
func (m *Manager) SetPersister(p KeyValuePersister) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.persister = p
	if p == nil {
		return nil
	}
	var snap struct {
		Quotas      map[string]GroupQuota `json:"quotas"`
		UserQuotas  map[string]UserQuota  `json:"user_quotas"`
		Allocations map[string]Allocation `json:"allocations"`
	}
	ok, err := p.LoadJSON("quotas", &snap)
	if err != nil || !ok {
		return err
	}
	if snap.Quotas != nil {
		m.quotas = snap.Quotas
	}
	if snap.UserQuotas != nil {
		m.userQuotas = snap.UserQuotas
	}
	if snap.Allocations != nil {
		m.allocations = snap.Allocations
	}
	return nil
}

// SetOnChange registers an optional callback invoked after quota/allocation mutations (e.g. for SSE delta push).
func (m *Manager) SetOnChange(fn func()) {
	m.mu.Lock()
	m.onChange = fn
	m.mu.Unlock()
}

// SetOnQuotaChanged registers an optional callback invoked after group or per-user quota mutations.
// When isUser is true, target is the user UPN; when false, target is the group name.
func (m *Manager) SetOnQuotaChanged(fn func(target string, isUser bool)) {
	m.mu.Lock()
	m.onQuotaChanged = fn
	m.mu.Unlock()
}

func (m *Manager) fireQuotaChanged(target string, isUser bool) {
	m.mu.RLock()
	fn := m.onQuotaChanged
	m.mu.RUnlock()
	if fn != nil {
		fn(target, isUser)
	}
}

// SetStateFile loads persisted quotas, user overrides, and allocations and persists future mutations atomically.
// When an HA Persister (e.g. PostgresStore) is attached:
//   - If PostgreSQL already holds "quotas", PostgreSQL remains authoritative.
//   - If PostgreSQL is empty on first upgrade, existing local JSON state is auto-migrated into PostgreSQL.
func (m *Manager) SetStateFile(path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stateFile = strings.TrimSpace(path)
	if m.persister != nil {
		var existing map[string]any
		if ok, err := m.persister.LoadJSON("quotas", &existing); err == nil && ok {
			return nil
		}
	}
	if m.stateFile == "" {
		return nil
	}
	raw, err := os.ReadFile(m.stateFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var snap struct {
		Quotas      map[string]GroupQuota `json:"quotas"`
		UserQuotas  map[string]UserQuota  `json:"user_quotas"`
		Allocations map[string]Allocation `json:"allocations"`
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		return fmt.Errorf("decode quotas state %q: %w", m.stateFile, err)
	}
	if snap.Quotas != nil {
		m.quotas = snap.Quotas
	}
	if snap.UserQuotas != nil {
		m.userQuotas = snap.UserQuotas
	}
	if snap.Allocations != nil {
		m.allocations = snap.Allocations
	}
	if m.persister != nil {
		_ = m.persister.SaveJSON("quotas", map[string]any{
			"quotas":      m.quotas,
			"user_quotas": m.userQuotas,
			"allocations": m.allocations,
		})
	}
	return nil
}

func (m *Manager) persistLocked() {
	snapshot := map[string]any{
		"quotas":      m.quotas,
		"user_quotas": m.userQuotas,
		"allocations": m.allocations,
	}
	if m.persister != nil {
		if cp, ok := m.persister.(casKeyValuePersister); ok {
			saved := false
			for attempt := 0; attempt < 5; attempt++ {
				newRev, err := cp.CompareAndSwapJSON("quotas", m.lastRev, snapshot)
				if err == nil {
					m.lastRev = newRev
					m.lastSync = time.Now()
					saved = true
					break
				}
				var remote struct {
					Quotas      map[string]GroupQuota `json:"quotas"`
					UserQuotas  map[string]UserQuota  `json:"user_quotas"`
					Allocations map[string]Allocation `json:"allocations"`
				}
				rev, found, loadErr := cp.LoadVersionedJSON("quotas", &remote)
				if loadErr != nil {
					break
				}
				if found {
					for k, v := range remote.Quotas {
						if _, exists := m.quotas[k]; !exists {
							m.quotas[k] = v
						}
					}
					for k, v := range remote.UserQuotas {
						if _, exists := m.userQuotas[k]; !exists {
							m.userQuotas[k] = v
						}
					}
					for k, a := range remote.Allocations {
						if _, exists := m.allocations[k]; !exists {
							m.allocations[k] = a
						}
					}
				}
				m.lastRev = rev
				snapshot = map[string]any{
					"quotas":      m.quotas,
					"user_quotas": m.userQuotas,
					"allocations": m.allocations,
				}
			}
			if !saved {
				_ = m.persister.SaveJSON("quotas", snapshot)
				if rev, found, err := cp.PeekRevision("quotas"); err == nil && found {
					m.lastRev = rev
					m.lastSync = time.Now()
				}
			}
		} else {
			_ = m.persister.SaveJSON("quotas", snapshot)
			if vp, ok := m.persister.(versionedKeyValuePersister); ok {
				if rev, found, err := vp.PeekRevision("quotas"); err == nil && found {
					m.lastRev = rev
					m.lastSync = time.Now()
				}
			}
		}
	}
	if m.onChange != nil {
		go m.onChange()
	}
	if m.stateFile == "" {
		return
	}
	if dir := filepath.Dir(m.stateFile); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o750)
	}
	raw, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return
	}
	tmp := m.stateFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o640) == nil {
		_ = os.Rename(tmp, m.stateFile)
	}
}

func (m *Manager) syncFromPersister(force bool) {
	m.mu.RLock()
	p := m.persister
	lastRev := m.lastRev
	recent := !force && !m.lastSync.IsZero() && time.Since(m.lastSync) < 120*time.Millisecond
	m.mu.RUnlock()
	if p == nil || recent {
		return
	}
	vp, ok := p.(versionedKeyValuePersister)
	if !ok {
		return
	}
	rev, found, err := vp.PeekRevision("quotas")
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastSync = time.Now()
	if !found || (rev == m.lastRev && rev == lastRev) {
		return
	}
	var snap struct {
		Quotas      map[string]GroupQuota `json:"quotas"`
		UserQuotas  map[string]UserQuota  `json:"user_quotas"`
		Allocations map[string]Allocation `json:"allocations"`
	}
	loadedRev, okLoad, lerr := vp.LoadVersionedJSON("quotas", &snap)
	if lerr != nil || !okLoad {
		return
	}
	if snap.Quotas != nil {
		m.quotas = snap.Quotas
	}
	if snap.UserQuotas != nil {
		m.userQuotas = snap.UserQuotas
	}
	if snap.Allocations != nil {
		m.allocations = snap.Allocations
	}
	m.lastRev = loadedRev
}

// SetGroupQuota creates or updates the quota budget for an Entra ID / SAML group.
func (m *Manager) SetGroupQuota(q GroupQuota) error {
	m.syncFromPersister(true)
	q.EntraGroup = strings.TrimSpace(q.EntraGroup)
	if q.EntraGroup == "" {
		return fmt.Errorf("entra_group is required")
	}
	m.mu.Lock()
	m.quotas[q.EntraGroup] = q
	m.persistLocked()
	m.mu.Unlock()
	m.fireQuotaChanged(q.EntraGroup, false)
	return nil
}

// DeleteGroupQuota removes a configured group quota budget (e.g. when quota enforcement is unchecked in Group Modal).
func (m *Manager) DeleteGroupQuota(group string) {
	m.syncFromPersister(true)
	target := strings.TrimSpace(group)
	if target == "" {
		return
	}
	removed := false
	m.mu.Lock()
	for k := range m.quotas {
		if k == target || strings.EqualFold(k, target) {
			delete(m.quotas, k)
			removed = true
		}
	}
	if removed {
		m.persistLocked()
	}
	m.mu.Unlock()
	m.fireQuotaChanged(target, false)
}

// ListQuotas returns all configured group quotas sorted by group name.
func (m *Manager) ListQuotas() []GroupQuota {
	m.syncFromPersister(false)
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]GroupQuota, 0, len(m.quotas))
	for _, q := range m.quotas {
		out = append(out, q)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EntraGroup < out[j].EntraGroup })
	return out
}

// SetUserQuota creates or updates an individual per-user quota override.
func (m *Manager) SetUserQuota(uq UserQuota) error {
	m.syncFromPersister(true)
	uq.UserUPN = strings.TrimSpace(uq.UserUPN)
	if uq.UserUPN == "" {
		return fmt.Errorf("user_upn is required")
	}
	if uq.MaxWorkspaces <= 0 {
		uq.MaxWorkspaces = m.defaultQ.MaxWorkspaces
	}
	if uq.MaxCPU <= 0 {
		uq.MaxCPU = m.defaultQ.MaxCPU
	}
	if uq.MaxMemoryGiB <= 0 {
		uq.MaxMemoryGiB = m.defaultQ.MaxMemoryGiB
	}
	if uq.MaxStorageGiB <= 0 {
		uq.MaxStorageGiB = m.defaultQ.MaxStorageGiB
	}
	m.mu.Lock()
	m.userQuotas[strings.ToLower(uq.UserUPN)] = uq
	m.persistLocked()
	m.mu.Unlock()
	m.fireQuotaChanged(uq.UserUPN, true)
	return nil
}

// DeleteUserQuota removes an individual per-user quota override so group quotas apply again.
func (m *Manager) DeleteUserQuota(userUPN string) {
	m.syncFromPersister(true)
	trimmed := strings.TrimSpace(userUPN)
	key := strings.ToLower(trimmed)
	if key == "" {
		return
	}
	m.mu.Lock()
	if _, ok := m.userQuotas[key]; ok {
		delete(m.userQuotas, key)
		m.persistLocked()
	}
	m.mu.Unlock()
	m.fireQuotaChanged(trimmed, true)
}

// ListUserQuotas returns all configured per-user quota overrides sorted by UPN.
func (m *Manager) ListUserQuotas() []UserQuota {
	m.syncFromPersister(false)
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]UserQuota, 0, len(m.userQuotas))
	for _, uq := range m.userQuotas {
		out = append(out, uq)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].UserUPN) < strings.ToLower(out[j].UserUPN) })
	return out
}

// EffectiveQuota resolves the highest allowance across all Entra groups the caller belongs to.
func (m *Manager) EffectiveQuota(groups []string) GroupQuota {
	m.syncFromPersister(false)
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.effectiveGroupQuotaLocked(groups)
}

// EffectiveQuotaForUser returns the user's explicit per-user override if configured,
// otherwise falling back to EffectiveQuota(groups).
func (m *Manager) EffectiveQuotaForUser(userUPN string, groups []string) GroupQuota {
	m.syncFromPersister(false)
	m.mu.RLock()
	defer m.mu.RUnlock()
	if uq, ok := m.userQuotas[strings.ToLower(strings.TrimSpace(userUPN))]; ok {
		return GroupQuota{
			EntraGroup:    "user:" + uq.UserUPN,
			MaxWorkspaces: uq.MaxWorkspaces,
			MaxCPU:        uq.MaxCPU,
			MaxMemoryGiB:  uq.MaxMemoryGiB,
			MaxStorageGiB: uq.MaxStorageGiB,
		}
	}
	return m.effectiveGroupQuotaLocked(groups)
}

func (m *Manager) effectiveGroupQuotaLocked(groups []string) GroupQuota {
	eff := m.defaultQ
	matched := false
	for _, g := range groups {
		q, ok := m.quotas[strings.TrimSpace(g)]
		if !ok {
			continue
		}
		if !matched {
			eff = q
			matched = true
			continue
		}
		if q.MaxWorkspaces > eff.MaxWorkspaces {
			eff.MaxWorkspaces = q.MaxWorkspaces
		}
		if q.MaxCPU > eff.MaxCPU {
			eff.MaxCPU = q.MaxCPU
		}
		if q.MaxMemoryGiB > eff.MaxMemoryGiB {
			eff.MaxMemoryGiB = q.MaxMemoryGiB
		}
		if q.MaxStorageGiB > eff.MaxStorageGiB {
			eff.MaxStorageGiB = q.MaxStorageGiB
		}
		eff.EntraGroup = eff.EntraGroup + "+" + q.EntraGroup
	}
	return eff
}

// Usage computes a user's live compute and persistent storage consumption.
func (m *Manager) Usage(ownerUPN string, groups []string) UsageSummary {
	ownerUPN = strings.TrimSpace(ownerUPN)
	eff := m.EffectiveQuotaForUser(ownerUPN, groups)
	m.mu.RLock()
	defer m.mu.RUnlock()
	var runWS, totVols, usedCPU, usedMem, usedStor int
	for _, existing := range m.allocations {
		if !strings.EqualFold(existing.OwnerUPN, ownerUPN) {
			continue
		}
		totVols++
		usedStor += existing.StorageGiB
		if !existing.Stopped {
			runWS++
			usedCPU += existing.CPU
			usedMem += existing.MemoryGiB
		}
	}
	return UsageSummary{
		OwnerUPN:       ownerUPN,
		MatchedGroup:   eff.EntraGroup,
		Workspaces:     runWS,
		TotalVolumes:   totVols,
		CPU:            usedCPU,
		MemoryGiB:      usedMem,
		StorageGiB:     usedStor,
		EffectiveQuota: eff,
	}
}

// CheckAndAllocate atomically validates a proposed workspace allocation against the user's
// effective quota (per-user override or group quota) and records it if permitted.
func (m *Manager) CheckAndAllocate(alloc Allocation, groups []string) (UsageSummary, error) {
	alloc.OwnerUPN = strings.TrimSpace(alloc.OwnerUPN)
	alloc.Workspace = strings.TrimSpace(alloc.Workspace)
	alloc.Stopped = false
	if alloc.OwnerUPN == "" || alloc.Workspace == "" {
		return UsageSummary{}, fmt.Errorf("owner_upn and workspace are required")
	}

	eff := m.EffectiveQuotaForUser(alloc.OwnerUPN, groups)
	key := strings.ToLower(alloc.OwnerUPN) + "/" + alloc.Workspace

	m.mu.Lock()
	defer m.mu.Unlock()

	var usedWS, totalVols, usedCPU, usedMem, usedStor int
	for k, existing := range m.allocations {
		if !strings.EqualFold(existing.OwnerUPN, alloc.OwnerUPN) || strings.EqualFold(k, key) {
			continue
		}
		// StorageGiB and TotalVolumes stay allocated even when a workspace is stopped!
		totalVols++
		usedStor += existing.StorageGiB
		if !existing.Stopped {
			usedWS++
			usedCPU += existing.CPU
			usedMem += existing.MemoryGiB
		}
	}

	nextWS := usedWS + 1
	nextVols := totalVols + 1
	nextCPU := usedCPU + alloc.CPU
	nextMem := usedMem + alloc.MemoryGiB
	nextStor := usedStor + alloc.StorageGiB

	summary := UsageSummary{
		OwnerUPN:       alloc.OwnerUPN,
		MatchedGroup:   eff.EntraGroup,
		Workspaces:     usedWS,
		TotalVolumes:   totalVols,
		CPU:            usedCPU,
		MemoryGiB:      usedMem,
		StorageGiB:     usedStor,
		EffectiveQuota: eff,
	}

	if nextWS > eff.MaxWorkspaces || nextVols > eff.MaxWorkspaces {
		return summary, fmt.Errorf("quota exceeded: max_workspaces %d reached for %s (%s)", eff.MaxWorkspaces, alloc.OwnerUPN, eff.EntraGroup)
	}
	if nextCPU > eff.MaxCPU {
		return summary, fmt.Errorf("quota exceeded: requested CPU %d exceeds limit %d for %s", nextCPU, eff.MaxCPU, alloc.OwnerUPN)
	}
	if nextMem > eff.MaxMemoryGiB {
		return summary, fmt.Errorf("quota exceeded: requested memory %dGi exceeds limit %dGi for %s", nextMem, eff.MaxMemoryGiB, alloc.OwnerUPN)
	}
	if nextStor > eff.MaxStorageGiB {
		return summary, fmt.Errorf("quota exceeded: requested dedicated storage %dGi exceeds limit %dGi for %s", nextStor, eff.MaxStorageGiB, alloc.OwnerUPN)
	}

	// Clean up any legacy case-sensitive key before writing canonical key
	for k := range m.allocations {
		if strings.EqualFold(k, key) && k != key {
			delete(m.allocations, k)
		}
	}
	m.allocations[key] = alloc
	m.persistLocked()
	summary.Workspaces = nextWS
	summary.TotalVolumes = nextVols
	summary.CPU = nextCPU
	summary.MemoryGiB = nextMem
	summary.StorageGiB = nextStor
	return summary, nil
}

// SuspendCompute marks a stopped workspace's compute (CPU & RAM) released while keeping
// its dedicated storage volume (StorageGiB) counted against MaxStorageGiB until Delete().
func (m *Manager) SuspendCompute(ownerUPN, workspace string) {
	m.syncFromPersister(true)
	target := strings.ToLower(strings.TrimSpace(ownerUPN)) + "/" + strings.TrimSpace(workspace)
	m.mu.Lock()
	for k, existing := range m.allocations {
		if strings.EqualFold(k, target) {
			existing.Stopped = true
			m.allocations[k] = existing
			m.persistLocked()
			break
		}
	}
	m.mu.Unlock()
}

// Release removes a deleted workspace allocation completely (freeing both compute and dedicated PVC storage).
func (m *Manager) Release(ownerUPN, workspace string) {
	m.syncFromPersister(true)
	target := strings.ToLower(strings.TrimSpace(ownerUPN)) + "/" + strings.TrimSpace(workspace)
	m.mu.Lock()
	for k := range m.allocations {
		if strings.EqualFold(k, target) {
			delete(m.allocations, k)
			m.persistLocked()
		}
	}
	m.mu.Unlock()
}

// HTTPHandler serves:
//   - GET/POST/DELETE /v1/quotas
//   - GET/POST/DELETE /v1/quotas/users
//   - GET /v1/quotas/usage
//   - POST /v1/quotas/check
func (m *Manager) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/quotas", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(m.ListQuotas())
		case http.MethodPost, http.MethodPut:
			r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
			var q GroupQuota
			if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if err := m.SetGroupQuota(q); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(q)
		case http.MethodDelete:
			grp := strings.TrimSpace(r.URL.Query().Get("group"))
			if grp == "" {
				grp = strings.TrimSpace(r.URL.Query().Get("entra_group"))
			}
			if grp == "" {
				http.Error(w, "group query param required", http.StatusBadRequest)
				return
			}
			m.DeleteGroupQuota(grp)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "deleted", "group": grp})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/v1/quotas/users", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(m.ListUserQuotas())
		case http.MethodPost, http.MethodPut:
			r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
			var uq UserQuota
			if err := json.NewDecoder(r.Body).Decode(&uq); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if err := m.SetUserQuota(uq); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(uq)
		case http.MethodDelete:
			upn := strings.TrimSpace(r.URL.Query().Get("user_upn"))
			if upn == "" {
				http.Error(w, "user_upn query param required", http.StatusBadRequest)
				return
			}
			m.DeleteUserQuota(upn)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "deleted", "user_upn": upn})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/v1/quotas/usage", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		user := strings.TrimSpace(r.URL.Query().Get("user"))
		if user == "" {
			user = strings.TrimSpace(r.Header.Get("X-Forwarded-Email"))
		}
		rawGroups := strings.TrimSpace(r.URL.Query().Get("groups"))
		if rawGroups == "" {
			rawGroups = r.Header.Get("X-Forwarded-Groups")
		}
		var groups []string
		for _, g := range strings.Split(rawGroups, ",") {
			if t := strings.TrimSpace(g); t != "" {
				groups = append(groups, t)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(m.Usage(user, groups))
	})

	mux.HandleFunc("/v1/quotas/check", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
		var req struct {
			Allocation
			Groups []string `json:"groups"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		sum, err := m.CheckAndAllocate(req.Allocation, req.Groups)
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"allowed": false, "error": err.Error(), "usage": sum})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"allowed": true, "usage": sum})
	})
	return mux
}
