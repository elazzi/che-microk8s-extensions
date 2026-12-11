// SPDX-License-Identifier: EPL-2.0

// Package quotas enforces clean-room per-Entra-group and per-user resource budgets
// (max running workspaces, vCPU, RAM GiB, and Dell PowerStore PVC GiB).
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
)

// GroupQuota defines the maximum resource budget granted to members of an Azure Entra ID group.
type GroupQuota struct {
	EntraGroup     string `yaml:"entra_group" json:"entra_group"`
	MaxWorkspaces  int    `yaml:"max_workspaces" json:"max_workspaces"`
	MaxCPU         int    `yaml:"max_cpu" json:"max_cpu"`
	MaxMemoryGiB   int    `yaml:"max_memory_gib" json:"max_memory_gib"`
	MaxStorageGiB  int    `yaml:"max_storage_gib" json:"max_storage_gib"`
}

// Allocation tracks resources consumed by a single workspace owned by an Entra ID user.
type Allocation struct {
	Workspace  string `json:"workspace"`
	OwnerUPN   string `json:"owner_upn"`
	CPU        int    `json:"cpu"`
	MemoryGiB  int    `json:"memory_gib"`
	StorageGiB int    `json:"storage_gib"`
}

// UsageSummary reports a user's current usage against their effective (highest-privilege) Entra group quota.
type UsageSummary struct {
	OwnerUPN       string     `json:"owner_upn"`
	MatchedGroup   string     `json:"matched_group"`
	Workspaces     int        `json:"workspaces"`
	CPU            int        `json:"cpu"`
	MemoryGiB      int        `json:"memory_gib"`
	StorageGiB     int        `json:"storage_gib"`
	EffectiveQuota GroupQuota `json:"effective_quota"`
}

// Manager stores Entra group quotas and active workspace allocations with optional JSON persistence.
type Manager struct {
	mu          sync.RWMutex
	quotas      map[string]GroupQuota          // entraGroup -> GroupQuota
	allocations map[string]Allocation          // owner/workspace -> Allocation
	defaultQ    GroupQuota
	stateFile   string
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
		allocations: make(map[string]Allocation),
		defaultQ:    defaultQuota,
	}
}

// SetStateFile loads persisted quotas/allocations and persists future mutations atomically.
func (m *Manager) SetStateFile(path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stateFile = strings.TrimSpace(path)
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
		Allocations map[string]Allocation `json:"allocations"`
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		return fmt.Errorf("decode quotas state %q: %w", m.stateFile, err)
	}
	if snap.Quotas != nil {
		m.quotas = snap.Quotas
	}
	if snap.Allocations != nil {
		m.allocations = snap.Allocations
	}
	return nil
}

func (m *Manager) persistLocked() {
	if m.stateFile == "" {
		return
	}
	if dir := filepath.Dir(m.stateFile); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o750)
	}
	raw, err := json.MarshalIndent(map[string]any{
		"quotas":      m.quotas,
		"allocations": m.allocations,
	}, "", "  ")
	if err != nil {
		return
	}
	tmp := m.stateFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o640) == nil {
		_ = os.Rename(tmp, m.stateFile)
	}
}

// SetGroupQuota creates or updates the quota budget for an Entra ID group.
func (m *Manager) SetGroupQuota(q GroupQuota) error {
	q.EntraGroup = strings.TrimSpace(q.EntraGroup)
	if q.EntraGroup == "" {
		return fmt.Errorf("entra_group is required")
	}
	m.mu.Lock()
	m.quotas[q.EntraGroup] = q
	m.persistLocked()
	m.mu.Unlock()
	return nil
}

// ListQuotas returns all configured Entra ID group quotas sorted by group name.
func (m *Manager) ListQuotas() []GroupQuota {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]GroupQuota, 0, len(m.quotas))
	for _, q := range m.quotas {
		out = append(out, q)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EntraGroup < out[j].EntraGroup })
	return out
}

// EffectiveQuota resolves the highest allowance across all Entra groups the caller belongs to.
func (m *Manager) EffectiveQuota(groups []string) GroupQuota {
	m.mu.RLock()
	defer m.mu.RUnlock()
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

// CheckAndAllocate atomically validates a proposed workspace allocation against the user's
// effective Entra group quota and records it if permitted.
func (m *Manager) CheckAndAllocate(alloc Allocation, groups []string) (UsageSummary, error) {
	alloc.OwnerUPN = strings.TrimSpace(alloc.OwnerUPN)
	alloc.Workspace = strings.TrimSpace(alloc.Workspace)
	if alloc.OwnerUPN == "" || alloc.Workspace == "" {
		return UsageSummary{}, fmt.Errorf("owner_upn and workspace are required")
	}

	eff := m.EffectiveQuota(groups)
	key := alloc.OwnerUPN + "/" + alloc.Workspace

	m.mu.Lock()
	defer m.mu.Unlock()

	var usedWS, usedCPU, usedMem, usedStor int
	for k, existing := range m.allocations {
		if existing.OwnerUPN != alloc.OwnerUPN || k == key {
			continue
		}
		usedWS++
		usedCPU += existing.CPU
		usedMem += existing.MemoryGiB
		usedStor += existing.StorageGiB
	}

	nextWS := usedWS + 1
	nextCPU := usedCPU + alloc.CPU
	nextMem := usedMem + alloc.MemoryGiB
	nextStor := usedStor + alloc.StorageGiB

	summary := UsageSummary{
		OwnerUPN:       alloc.OwnerUPN,
		MatchedGroup:   eff.EntraGroup,
		Workspaces:     usedWS,
		CPU:            usedCPU,
		MemoryGiB:      usedMem,
		StorageGiB:     usedStor,
		EffectiveQuota: eff,
	}

	if nextWS > eff.MaxWorkspaces {
		return summary, fmt.Errorf("quota exceeded: max_workspaces %d reached for %s (group %s)", eff.MaxWorkspaces, alloc.OwnerUPN, eff.EntraGroup)
	}
	if nextCPU > eff.MaxCPU {
		return summary, fmt.Errorf("quota exceeded: requested CPU %d exceeds limit %d for %s", nextCPU, eff.MaxCPU, alloc.OwnerUPN)
	}
	if nextMem > eff.MaxMemoryGiB {
		return summary, fmt.Errorf("quota exceeded: requested memory %dGi exceeds limit %dGi for %s", nextMem, eff.MaxMemoryGiB, alloc.OwnerUPN)
	}
	if nextStor > eff.MaxStorageGiB {
		return summary, fmt.Errorf("quota exceeded: requested PowerStore storage %dGi exceeds limit %dGi for %s", nextStor, eff.MaxStorageGiB, alloc.OwnerUPN)
	}

	m.allocations[key] = alloc
	m.persistLocked()
	summary.Workspaces = nextWS
	summary.CPU = nextCPU
	summary.MemoryGiB = nextMem
	summary.StorageGiB = nextStor
	return summary, nil
}

// Release removes a stopped/deleted workspace allocation.
func (m *Manager) Release(ownerUPN, workspace string) {
	key := strings.TrimSpace(ownerUPN) + "/" + strings.TrimSpace(workspace)
	m.mu.Lock()
	if _, ok := m.allocations[key]; ok {
		delete(m.allocations, key)
		m.persistLocked()
	}
	m.mu.Unlock()
}

// HTTPHandler serves GET/POST /v1/quotas and POST /v1/quotas/check.
func (m *Manager) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/quotas", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(m.ListQuotas())
		case http.MethodPost:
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
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/v1/quotas/check", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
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
