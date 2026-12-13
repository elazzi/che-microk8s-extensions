// SPDX-License-Identifier: EPL-2.0

// Package groups provides unified Enterprise Group & Team Management backed by
// PostgreSQL HA (che_kv_state revision-synced) or atomic file persistence, with
// Member/Team-Leader delegation RBAC, External IdP (Entra OID / SAML / SCIM)
// claim mapping, Copilot Enterprise entitlement, quota/template policy hooks,
// and live user-to-group session synchronization.
package groups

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

// MemberRole defines a user's role inside a group/team.
type MemberRole string

const (
	RoleMember MemberRole = "member"
	RoleLeader MemberRole = "leader"
)

// Member represents a user membership inside a group.
type Member struct {
	Email   string     `json:"email"`
	Role    MemberRole `json:"role"` // member | leader
	Source  string     `json:"source,omitempty"`
	AddedAt time.Time  `json:"added_at"`
}

// QuotaPolicySpec carries optional group compute/storage quota limits submitted
// inline from the unified Create/Edit Group dialog.
type QuotaPolicySpec struct {
	MaxWorkspaces int `json:"max_workspaces"`
	MaxCPU        int `json:"max_cpu"`
	MaxMemoryGiB  int `json:"max_memory_gib"`
	MaxStorageGiB int `json:"max_storage_gib"`
}

// Group represents a platform team/group mapped to Entra ID, SAML, SCIM, or local users.
type Group struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	Description      string            `json:"description,omitempty"`
	Source           string            `json:"source"` // local | saml | oidc | scim
	ExternalID       string            `json:"external_id,omitempty"`
	DefaultRole      string            `json:"default_role,omitempty"`
	CopilotEnabled   bool              `json:"copilot_enabled"`
	AllowedTemplates []string          `json:"allowed_templates,omitempty"`
	Members          map[string]Member `json:"members"` // lowercase email -> Member
	CreatedAt        time.Time         `json:"created_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
}

// GroupSummary is the JSON representation returned by the HTTP API.
type GroupSummary struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	Description      string           `json:"description,omitempty"`
	Source           string           `json:"source"`
	ExternalID       string           `json:"external_id,omitempty"`
	DefaultRole      string           `json:"default_role,omitempty"`
	CopilotEnabled   bool             `json:"copilot_enabled"`
	AllowedTemplates []string         `json:"allowed_templates,omitempty"`
	Quota            *QuotaPolicySpec `json:"quota,omitempty"`
	CallerRole       string           `json:"caller_role,omitempty"`
	SystemProtected  bool             `json:"system_protected"`
	MemberCount      int              `json:"member_count"`
	LeaderCount      int              `json:"leader_count"`
	Members          []Member         `json:"members"`
	CreatedAt        time.Time        `json:"created_at"`
	UpdatedAt        time.Time        `json:"updated_at"`
}

// UpsertGroupInput defines the structured payload for creating or updating a group.
type UpsertGroupInput struct {
	Name             string           `json:"name"`
	Description      string           `json:"description"`
	Source           string           `json:"source"`
	ExternalID       string           `json:"external_id"`
	DefaultRole      string           `json:"default_role"`
	CopilotEnabled   *bool            `json:"copilot_enabled,omitempty"`
	AllowedTemplates []string         `json:"allowed_templates,omitempty"`
	HasTemplates     bool             `json:"has_templates,omitempty"`
	Quota            *QuotaPolicySpec `json:"quota,omitempty"`
	DeleteQuota      bool             `json:"delete_quota,omitempty"`
	Members          []Member         `json:"members,omitempty"`
	ReplaceMembers   bool             `json:"replace_members,omitempty"`
}

// UserGroupAssignment binds a user to a group with an explicit member/leader role.
type UserGroupAssignment struct {
	GroupID string     `json:"group_id"`
	Role    MemberRole `json:"role"`
}

// EffectiveUserGroups summarizes a user's live resolved group memberships and roles.
type EffectiveUserGroups struct {
	Email          string   `json:"email"`
	Groups         []string `json:"groups"`
	LeaderGroups   []string `json:"leader_groups"`
	EffectiveRole  string   `json:"effective_role"`
	CopilotEnabled bool     `json:"copilot_enabled"`
	IsPlatformAdm  bool     `json:"is_platform_admin"`
}

// EffectiveAccess aliases EffectiveUserGroups for control-plane RBAC consumers.
type EffectiveAccess = EffectiveUserGroups

// SyncResult reports the outcome of idempotent IdP group-to-team sync on login.
type SyncResult struct {
	Email        string   `json:"email"`
	Source       string   `json:"source"`
	CreatedTeams []string `json:"created_teams,omitempty"`
	JoinedTeams  []string `json:"joined_teams,omitempty"`
	TotalGroups  int      `json:"total_groups"`
}

// KeyValuePersister abstracts pluggable persistence (FileStore or PostgresStore).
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

// Store manages Enterprise Groups & Teams in memory backed by PostgreSQL HA or atomic file persistence.
type Store struct {
	mu            sync.RWMutex
	groups        map[string]*Group // normalized lowercase ID -> Group
	stateFile     string
	persister     KeyValuePersister
	lastRev       uint64
	lastSync      time.Time
	onChange      func()
	policyHook    func(g GroupSummary, quota *QuotaPolicySpec, updateTemplates bool)
	quotaResolver func(groupName string) *QuotaPolicySpec
}

// NewStore creates a Group Store seeded with default MicroK8s enterprise groups.
func NewStore() *Store {
	s := &Store{
		groups: make(map[string]*Group),
	}
	now := time.Now().UTC()
	for _, seed := range []struct {
		name, desc, role string
		copilot          bool
	}{
		{"che-admins", "Platform Administrators with full cluster, quota & identity control", "platform-admin", true},
		{"local-devs", "Standard cloud workspace developers", "developer", false},
		{"local-copilot", "Users entitled to GitHub Copilot Enterprise AI egress", "developer", true},
	} {
		id := normalizeID(seed.name)
		s.groups[id] = &Group{
			ID:             id,
			Name:           seed.name,
			Description:    seed.desc,
			Source:         "local",
			DefaultRole:    seed.role,
			CopilotEnabled: seed.copilot,
			Members:        make(map[string]Member),
			CreatedAt:      now,
			UpdatedAt:      now,
		}
	}
	return s
}

func normalizeID(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.ReplaceAll(n, " ", "-")
	return n
}

func isSystemProtectedGroup(id string) bool {
	return normalizeID(id) == "che-admins"
}

// SetOnChange registers an optional callback triggered whenever group definitions or memberships change.
func (s *Store) SetOnChange(fn func()) {
	s.mu.Lock()
	s.onChange = fn
	s.mu.Unlock()
}

// SetPolicyHooks wires group quota and template ACL synchronization callbacks.
func (s *Store) SetPolicyHooks(
	applyFn func(g GroupSummary, quota *QuotaPolicySpec, updateTemplates bool),
	resolveQuotaFn func(groupName string) *QuotaPolicySpec,
) {
	s.mu.Lock()
	s.policyHook = applyFn
	s.quotaResolver = resolveQuotaFn
	s.mu.Unlock()
}

// SetPersister attaches a pluggable datastore (e.g. PostgresStore) and loads existing groups.
func (s *Store) SetPersister(p KeyValuePersister) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.persister = p
	if p == nil {
		return nil
	}
	var loaded map[string]*Group
	if vp, ok := p.(versionedKeyValuePersister); ok {
		rev, found, err := vp.LoadVersionedJSON("groups", &loaded)
		if err != nil {
			return err
		}
		if found && len(loaded) > 0 {
			s.mergeLoadedLocked(loaded)
			s.lastRev = rev
			s.lastSync = time.Now()
			return nil
		}
	} else {
		found, err := p.LoadJSON("groups", &loaded)
		if err != nil {
			return err
		}
		if found && len(loaded) > 0 {
			s.mergeLoadedLocked(loaded)
			return nil
		}
	}
	return nil
}

func (s *Store) mergeLoadedLocked(loaded map[string]*Group) {
	for id, g := range loaded {
		if g == nil {
			continue
		}
		nid := normalizeID(id)
		if g.ID == "" {
			g.ID = nid
		}
		if g.Name == "" {
			g.Name = nid
		}
		if g.Members == nil {
			g.Members = make(map[string]Member)
		}
		s.groups[nid] = g
	}
}

// SetStateFile loads persisted groups from path (if PostgreSQL did not already populate them) and persists future mutations.
func (s *Store) SetStateFile(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stateFile = strings.TrimSpace(path)
	if s.stateFile == "" {
		return nil
	}
	if s.persister != nil && s.lastRev > 0 {
		return nil
	}
	raw, err := os.ReadFile(s.stateFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.persistLocked()
			return nil
		}
		return err
	}
	var loaded map[string]*Group
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return err
	}
	s.mergeLoadedLocked(loaded)
	s.persistLocked()
	return nil
}

func (s *Store) persistLocked() {
	if s.persister != nil {
		if cp, ok := s.persister.(casKeyValuePersister); ok {
			saved := false
			for attempt := 0; attempt < 5; attempt++ {
				newRev, err := cp.CompareAndSwapJSON("groups", s.lastRev, s.groups)
				if err == nil {
					s.lastRev = newRev
					s.lastSync = time.Now()
					saved = true
					break
				}
				var remote map[string]*Group
				rev, found, loadErr := cp.LoadVersionedJSON("groups", &remote)
				if loadErr != nil {
					break
				}
				if found {
					for k, g := range remote {
						if _, exists := s.groups[k]; !exists && g != nil {
							s.groups[k] = g
						}
					}
				}
				s.lastRev = rev
			}
			if !saved {
				_ = s.persister.SaveJSON("groups", s.groups)
				if rev, found, err := cp.PeekRevision("groups"); err == nil && found {
					s.lastRev = rev
					s.lastSync = time.Now()
				}
			}
		} else {
			_ = s.persister.SaveJSON("groups", s.groups)
			if vp, ok := s.persister.(versionedKeyValuePersister); ok {
				if rev, found, err := vp.PeekRevision("groups"); err == nil && found {
					s.lastRev = rev
					s.lastSync = time.Now()
				}
			}
		}
	}
	if s.stateFile == "" {
		return
	}
	if dir := filepath.Dir(s.stateFile); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o750)
	}
	raw, err := json.MarshalIndent(s.groups, "", "  ")
	if err != nil {
		return
	}
	tmp := s.stateFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o640) == nil {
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
		return
	}
	rev, found, err := vp.PeekRevision("groups")
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastSync = time.Now()
	if !found || (rev == s.lastRev && rev == lastRev) {
		return
	}
	var loaded map[string]*Group
	loadedRev, okLoad, lerr := vp.LoadVersionedJSON("groups", &loaded)
	if lerr != nil || !okLoad || loaded == nil {
		return
	}
	s.groups = make(map[string]*Group, len(loaded))
	s.mergeLoadedLocked(loaded)
	s.lastRev = loadedRev
}

func (s *Store) notifyChanged() {
	s.mu.RLock()
	fn := s.onChange
	s.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

func (s *Store) toSummaryLocked(g *Group, callerKey string) GroupSummary {
	members := make([]Member, 0, len(g.Members))
	leaders := 0
	callerRole := ""
	for k, m := range g.Members {
		if m.Role == RoleLeader {
			leaders++
		}
		if callerKey != "" && k == callerKey {
			callerRole = string(m.Role)
		}
		members = append(members, m)
	}
	sort.Slice(members, func(i, j int) bool {
		if members[i].Role != members[j].Role {
			return members[i].Role == RoleLeader
		}
		return strings.ToLower(members[i].Email) < strings.ToLower(members[j].Email)
	})
	var q *QuotaPolicySpec
	if s.quotaResolver != nil {
		q = s.quotaResolver(g.Name)
		if q == nil && g.ID != g.Name {
			q = s.quotaResolver(g.ID)
		}
	}
	tpls := make([]string, len(g.AllowedTemplates))
	copy(tpls, g.AllowedTemplates)
	return GroupSummary{
		ID:               g.ID,
		Name:             g.Name,
		Description:      g.Description,
		Source:           g.Source,
		ExternalID:       g.ExternalID,
		DefaultRole:      g.DefaultRole,
		CopilotEnabled:   g.CopilotEnabled,
		AllowedTemplates: tpls,
		Quota:            q,
		CallerRole:       callerRole,
		SystemProtected:  isSystemProtectedGroup(g.ID),
		MemberCount:      len(members),
		LeaderCount:      leaders,
		Members:          members,
		CreatedAt:        g.CreatedAt,
		UpdatedAt:        g.UpdatedAt,
	}
}

// List returns all groups sorted alphabetically by name.
func (s *Store) List() []GroupSummary {
	return s.ListForCaller("", true)
}

// ListForCaller returns all groups when isAdmin is true, or only the groups where callerEmail is a member.
func (s *Store) ListForCaller(callerEmail string, isAdmin bool) []GroupSummary {
	s.syncFromPersister(false)
	callerKey := strings.ToLower(strings.TrimSpace(callerEmail))
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]GroupSummary, 0, len(s.groups))
	for _, g := range s.groups {
		if !isAdmin {
			if callerKey == "" {
				continue
			}
			if _, isMember := g.Members[callerKey]; !isMember {
				continue
			}
		}
		out = append(out, s.toSummaryLocked(g, callerKey))
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

// Get returns a single group summary by ID or name.
func (s *Store) Get(idOrName string) (GroupSummary, bool) {
	s.syncFromPersister(false)
	id := normalizeID(idOrName)
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.groups[id]
	if !ok || g == nil {
		return GroupSummary{}, false
	}
	return s.toSummaryLocked(g, ""), true
}

// IsLeader returns true if email is an active Team Leader of groupID.
func (s *Store) IsLeader(groupID, email string) bool {
	s.syncFromPersister(false)
	id := normalizeID(groupID)
	key := strings.ToLower(strings.TrimSpace(email))
	if id == "" || key == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.groups[id]
	if !ok || g == nil {
		return false
	}
	m, exists := g.Members[key]
	return exists && m.Role == RoleLeader
}

// IsLeaderOfUser returns true if leaderEmail is a Team Leader of at least one group containing memberEmail.
func (s *Store) IsLeaderOfUser(leaderEmail, memberEmail string) bool {
	s.syncFromPersister(false)
	lKey := strings.ToLower(strings.TrimSpace(leaderEmail))
	mKey := strings.ToLower(strings.TrimSpace(memberEmail))
	if lKey == "" || mKey == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, g := range s.groups {
		lm, lok := g.Members[lKey]
		if !lok || lm.Role != RoleLeader {
			continue
		}
		if _, mok := g.Members[mKey]; mok {
			return true
		}
	}
	return false
}

func roleRank(role string) int {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "platform-admin", "admin":
		return 5
	case "team-leader":
		return 4
	case "template-admin":
		return 3
	case "auditor":
		return 2
	default:
		return 1
	}
}

func canonicalRoleForRank(rank int) string {
	switch rank {
	case 5:
		return "platform-admin"
	case 4:
		return "team-leader"
	case 3:
		return "template-admin"
	case 2:
		return "auditor"
	default:
		return "developer"
	}
}

// EffectiveForUser computes a user's live group memberships, led groups, effective role, and platform-admin/Copilot entitlements.
func (s *Store) EffectiveForUser(email string) EffectiveUserGroups {
	s.syncFromPersister(false)
	clean := strings.TrimSpace(email)
	key := strings.ToLower(clean)
	res := EffectiveUserGroups{
		Email:         clean,
		Groups:        []string{},
		LeaderGroups:  []string{},
		EffectiveRole: "developer",
	}
	if key == "" {
		return res
	}
	bestRank := 1
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, g := range s.groups {
		m, ok := g.Members[key]
		if !ok {
			continue
		}
		res.Groups = append(res.Groups, g.ID)
		if m.Role == RoleLeader {
			res.LeaderGroups = append(res.LeaderGroups, g.ID)
			if roleRank("team-leader") > bestRank {
				bestRank = roleRank("team-leader")
			}
		}
		if g.CopilotEnabled || g.ID == "local-copilot" || strings.EqualFold(strings.TrimSpace(g.Name), "local-copilot") {
			res.CopilotEnabled = true
		}
		if g.ID == "che-admins" || strings.EqualFold(g.DefaultRole, "platform-admin") || strings.EqualFold(g.DefaultRole, "admin") {
			res.IsPlatformAdm = true
			bestRank = 5
		} else if r := roleRank(g.DefaultRole); r > bestRank {
			bestRank = r
		}
	}
	res.EffectiveRole = canonicalRoleForRank(bestRank)
	sort.Strings(res.Groups)
	sort.Strings(res.LeaderGroups)
	return res
}

// Create creates or updates a group definition (backward-compatible helper).
func (s *Store) Create(name, description, source, defaultRole string) (GroupSummary, error) {
	return s.UpsertGroup("", UpsertGroupInput{
		Name:        name,
		Description: description,
		Source:      source,
		DefaultRole: defaultRole,
	})
}

// UpsertGroup creates or updates a rich group definition including IdP mapping, Copilot flag,
// initial/updated members, and linked quota/template policies.
func (s *Store) UpsertGroup(targetID string, in UpsertGroupInput) (GroupSummary, error) {
	s.syncFromPersister(true)
	name := strings.TrimSpace(in.Name)
	id := normalizeID(targetID)
	if id == "" {
		if name == "" {
			return GroupSummary{}, errors.New("group name is required")
		}
		id = normalizeID(name)
	}
	if name == "" {
		name = id
	}
	source := strings.ToLower(strings.TrimSpace(in.Source))
	if source == "" {
		source = "local"
	}
	defaultRole := strings.TrimSpace(in.DefaultRole)
	if defaultRole == "" {
		defaultRole = "developer"
	}
	if id == "che-admins" {
		defaultRole = "platform-admin"
	}
	now := time.Now().UTC()

	s.mu.Lock()
	g, exists := s.groups[id]
	if !exists {
		copilot := id == "che-admins" || id == "local-copilot"
		if in.CopilotEnabled != nil {
			copilot = *in.CopilotEnabled
		}
		g = &Group{
			ID:             id,
			Name:           name,
			Description:    strings.TrimSpace(in.Description),
			Source:         source,
			ExternalID:     strings.TrimSpace(in.ExternalID),
			DefaultRole:    defaultRole,
			CopilotEnabled: copilot,
			Members:        make(map[string]Member),
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		s.groups[id] = g
	} else {
		if strings.TrimSpace(in.Name) != "" && !isSystemProtectedGroup(id) {
			g.Name = name
		}
		if in.Description != "" || targetID != "" {
			g.Description = strings.TrimSpace(in.Description)
		}
		if strings.TrimSpace(in.Source) != "" {
			g.Source = source
		}
		if in.ExternalID != "" || targetID != "" {
			g.ExternalID = strings.TrimSpace(in.ExternalID)
		}
		if strings.TrimSpace(in.DefaultRole) != "" && !isSystemProtectedGroup(id) {
			g.DefaultRole = defaultRole
		}
		if in.CopilotEnabled != nil {
			g.CopilotEnabled = *in.CopilotEnabled
		}
		g.UpdatedAt = now
	}

	if in.HasTemplates || len(in.AllowedTemplates) > 0 {
		seen := make(map[string]bool)
		cleanTpls := make([]string, 0, len(in.AllowedTemplates))
		for _, t := range in.AllowedTemplates {
			tt := strings.TrimSpace(t)
			if tt != "" && !seen[tt] {
				seen[tt] = true
				cleanTpls = append(cleanTpls, tt)
			}
		}
		sort.Strings(cleanTpls)
		g.AllowedTemplates = cleanTpls
	}

	if in.ReplaceMembers {
		g.Members = make(map[string]Member)
	}
	for _, m := range in.Members {
		em := strings.TrimSpace(m.Email)
		if em == "" {
			continue
		}
		role := m.Role
		if role != RoleLeader {
			role = RoleMember
		}
		msrc := m.Source
		if msrc == "" {
			msrc = g.Source
		}
		added := m.AddedAt
		if added.IsZero() {
			if prev, ok := g.Members[strings.ToLower(em)]; ok && !prev.AddedAt.IsZero() {
				added = prev.AddedAt
			} else {
				added = now
			}
		}
		g.Members[strings.ToLower(em)] = Member{
			Email:   em,
			Role:    role,
			Source:  msrc,
			AddedAt: added,
		}
	}

	s.persistLocked()
	summary := s.toSummaryLocked(g, "")
	hook := s.policyHook
	s.mu.Unlock()

	if hook != nil && (in.Quota != nil || in.DeleteQuota || targetID != "" || in.HasTemplates || len(in.AllowedTemplates) > 0) {
		quotaArg := in.Quota
		if in.DeleteQuota {
			quotaArg = nil
		}
		hook(summary, quotaArg, in.HasTemplates || len(in.AllowedTemplates) > 0)
		if qSummary, ok := s.Get(id); ok {
			summary = qSummary
		}
	}
	s.notifyChanged()
	return summary, nil
}

// Delete removes a group by ID or name (protecting che-admins from accidental deletion).
func (s *Store) Delete(idOrName string) error {
	s.syncFromPersister(true)
	id := normalizeID(idOrName)
	if isSystemProtectedGroup(id) {
		return errors.New("system group \"che-admins\" cannot be deleted")
	}
	s.mu.Lock()
	if _, ok := s.groups[id]; !ok {
		s.mu.Unlock()
		return fmt.Errorf("group %q not found", idOrName)
	}
	delete(s.groups, id)
	s.persistLocked()
	s.mu.Unlock()
	s.notifyChanged()
	return nil
}

// UpsertMember adds or updates a user's membership (member or leader) in a group.
func (s *Store) UpsertMember(groupID, email string, role MemberRole) (GroupSummary, error) {
	s.syncFromPersister(true)
	id := normalizeID(groupID)
	email = strings.TrimSpace(email)
	if email == "" {
		return GroupSummary{}, errors.New("member email is required")
	}
	if role != RoleLeader {
		role = RoleMember
	}
	now := time.Now().UTC()

	s.mu.Lock()
	g, ok := s.groups[id]
	if !ok {
		s.mu.Unlock()
		return GroupSummary{}, fmt.Errorf("group %q not found", groupID)
	}
	added := now
	if prev, exists := g.Members[strings.ToLower(email)]; exists && !prev.AddedAt.IsZero() {
		added = prev.AddedAt
	}
	g.Members[strings.ToLower(email)] = Member{Email: email, Role: role, Source: "manual", AddedAt: added}
	g.UpdatedAt = now
	s.persistLocked()
	summary := s.toSummaryLocked(g, "")
	s.mu.Unlock()
	s.notifyChanged()
	return summary, nil
}

// RemoveMember removes a user from a group.
func (s *Store) RemoveMember(groupID, email string) (GroupSummary, error) {
	s.syncFromPersister(true)
	id := normalizeID(groupID)
	key := strings.ToLower(strings.TrimSpace(email))
	s.mu.Lock()
	g, ok := s.groups[id]
	if !ok {
		s.mu.Unlock()
		return GroupSummary{}, fmt.Errorf("group %q not found", groupID)
	}
	delete(g.Members, key)
	g.UpdatedAt = time.Now().UTC()
	s.persistLocked()
	summary := s.toSummaryLocked(g, "")
	s.mu.Unlock()
	s.notifyChanged()
	return summary, nil
}

// SetUserMemberships atomically synchronizes a user's group memberships and per-group roles
// across the entire group catalog (auto-creating missing local groups if specified).
func (s *Store) SetUserMemberships(email string, assignments []UserGroupAssignment) EffectiveUserGroups {
	s.syncFromPersister(true)
	cleanEmail := strings.TrimSpace(email)
	key := strings.ToLower(cleanEmail)
	if key == "" {
		return EffectiveUserGroups{}
	}
	now := time.Now().UTC()
	wanted := make(map[string]MemberRole, len(assignments))
	rawNames := make(map[string]string, len(assignments))
	for _, a := range assignments {
		gid := normalizeID(a.GroupID)
		if gid == "" {
			continue
		}
		role := a.Role
		if role != RoleLeader {
			role = RoleMember
		}
		wanted[gid] = role
		rawNames[gid] = strings.TrimSpace(a.GroupID)
	}

	s.mu.Lock()
	// Ensure any newly referenced group exists
	for gid, role := range wanted {
		g, exists := s.groups[gid]
		if !exists {
			g = &Group{
				ID:          gid,
				Name:        rawNames[gid],
				Description: "Local enterprise group",
				Source:      "local",
				DefaultRole: "developer",
				Members:     make(map[string]Member),
				CreatedAt:   now,
				UpdatedAt:   now,
			}
			s.groups[gid] = g
		}
		added := now
		if prev, ok := g.Members[key]; ok && !prev.AddedAt.IsZero() {
			added = prev.AddedAt
		}
		g.Members[key] = Member{
			Email:   cleanEmail,
			Role:    role,
			Source:  "admin",
			AddedAt: added,
		}
		g.UpdatedAt = now
	}
	// Remove user from groups not in wanted
	for gid, g := range s.groups {
		if _, keep := wanted[gid]; !keep {
			if _, present := g.Members[key]; present {
				delete(g.Members, key)
				g.UpdatedAt = now
			}
		}
	}
	s.persistLocked()
	s.mu.Unlock()
	s.notifyChanged()
	return s.EffectiveForUser(cleanEmail)
}

// SyncUserGroups idempotently auto-creates missing teams from IdP group claims
// (SAML / OIDC / SCIM), matching ExternalID or group ID/Name, and joins the user to each group.
func (s *Store) SyncUserGroups(email, source string, groupNames []string) SyncResult {
	s.syncFromPersister(true)
	email = strings.TrimSpace(email)
	key := strings.ToLower(email)
	if source == "" {
		source = "saml"
	}
	now := time.Now().UTC()
	res := SyncResult{Email: email, Source: source}
	if email == "" {
		return res
	}

	s.mu.Lock()
	changed := false
	for _, rawName := range groupNames {
		claim := strings.TrimSpace(rawName)
		if claim == "" {
			continue
		}
		// Match by ExternalID first (e.g. Entra ID Group Object UUID or SAML Group DN), then by normalized ID
		var matched *Group
		for _, cand := range s.groups {
			if cand.ExternalID != "" && strings.EqualFold(cand.ExternalID, claim) {
				matched = cand
				break
			}
		}
		if matched == nil {
			matched = s.groups[normalizeID(claim)]
		}
		if matched == nil {
			id := normalizeID(claim)
			matched = &Group{
				ID:          id,
				Name:        claim,
				Description: fmt.Sprintf("Auto-provisioned from %s group claim", strings.ToUpper(source)),
				Source:      source,
				ExternalID:  claim,
				DefaultRole: "developer",
				Members:     make(map[string]Member),
				CreatedAt:   now,
				UpdatedAt:   now,
			}
			s.groups[id] = matched
			res.CreatedTeams = append(res.CreatedTeams, claim)
			changed = true
		}
		if _, already := matched.Members[key]; !already {
			matched.Members[key] = Member{Email: email, Role: RoleMember, Source: source, AddedAt: now}
			matched.UpdatedAt = now
			res.JoinedTeams = append(res.JoinedTeams, matched.Name)
			changed = true
		}
		res.TotalGroups++
	}
	if changed {
		s.persistLocked()
	}
	s.mu.Unlock()
	if changed {
		s.notifyChanged()
	}
	return res
}

func callerIdentityFromRequest(r *http.Request) (email string, isAdmin bool) {
	email = strings.TrimSpace(r.Header.Get("X-Forwarded-Email"))
	if email == "" {
		email = strings.TrimSpace(r.Header.Get("X-Forwarded-User"))
	}
	role := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Che-Role")))
	// Direct internal control-plane callers that do not set user X-Che-Role (e.g. unit tests / SCIM sync)
	// retain admin capability; browser calls proxied by che-console always set X-Che-Role ("admin" or "user").
	isAdmin = role == "" || role == "admin"
	return email, isAdmin
}

// HTTPHandler serves:
//   - GET/POST /v1/groups
//   - GET /v1/groups/effective?email=<upn>
//   - POST /v1/groups/user-memberships
//   - POST /v1/groups/sync
//   - GET/PUT/DELETE /v1/groups/<id>
//   - POST/PUT/DELETE /v1/groups/<id>/members (Platform Admin OR Team Leader of <id>)
func (s *Store) HTTPHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/v1/groups/effective", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		callerEmail, isAdmin := callerIdentityFromRequest(r)
		targetEmail := strings.TrimSpace(r.URL.Query().Get("email"))
		if targetEmail == "" {
			targetEmail = callerEmail
		}
		if !isAdmin && !strings.EqualFold(callerEmail, targetEmail) {
			http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.EffectiveForUser(targetEmail))
	})

	mux.HandleFunc("/v1/groups/user-memberships", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		_, isAdmin := callerIdentityFromRequest(r)
		if !isAdmin {
			http.Error(w, `{"error":"forbidden: platform admin required"}`, http.StatusForbidden)
			return
		}
		var req struct {
			Email       string                `json:"email"`
			Memberships []UserGroupAssignment `json:"memberships"`
			Groups      []string              `json:"groups"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Email) == "" {
			http.Error(w, `{"error":"valid email required"}`, http.StatusBadRequest)
			return
		}
		assignments := req.Memberships
		if len(assignments) == 0 && len(req.Groups) > 0 {
			// Preserve existing leader role if user already led one of the listed groups
			eff := s.EffectiveForUser(req.Email)
			led := make(map[string]bool, len(eff.LeaderGroups))
			for _, lg := range eff.LeaderGroups {
				led[normalizeID(lg)] = true
			}
			for _, g := range req.Groups {
				role := RoleMember
				if led[normalizeID(g)] {
					role = RoleLeader
				}
				assignments = append(assignments, UserGroupAssignment{GroupID: g, Role: role})
			}
		}
		res := s.SetUserMemberships(req.Email, assignments)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	})

	mux.HandleFunc("/v1/groups/sync", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		_, isAdmin := callerIdentityFromRequest(r)
		if !isAdmin {
			http.Error(w, `{"error":"forbidden: platform admin required"}`, http.StatusForbidden)
			return
		}
		var req struct {
			Email  string   `json:"email"`
			Source string   `json:"source"`
			Groups []string `json:"groups"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Email) == "" {
			http.Error(w, "valid email required", http.StatusBadRequest)
			return
		}
		res := s.SyncUserGroups(req.Email, req.Source, req.Groups)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	})

	mux.HandleFunc("/v1/groups", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		callerEmail, isAdmin := callerIdentityFromRequest(r)
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(s.ListForCaller(callerEmail, isAdmin))
		case http.MethodPost:
			if !isAdmin {
				http.Error(w, `{"error":"forbidden: only Platform Admins can create groups"}`, http.StatusForbidden)
				return
			}
			var in UpsertGroupInput
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				http.Error(w, "invalid JSON", http.StatusBadRequest)
				return
			}
			g, err := s.UpsertGroup("", in)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(g)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/v1/groups/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		callerEmail, isAdmin := callerIdentityFromRequest(r)
		rest := strings.TrimPrefix(r.URL.Path, "/v1/groups/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) == 0 || parts[0] == "" {
			http.Error(w, "group id required", http.StatusBadRequest)
			return
		}
		groupID := normalizeID(parts[0])
		if len(parts) == 2 && parts[1] == "members" {
			// Platform Admins can manage any group's members; Team Leaders can manage members
			// of groups they lead, EXCEPT system-protected che-admins (zero privilege escalation).
			canManageMembers := isAdmin || (!isSystemProtectedGroup(groupID) && s.IsLeader(groupID, callerEmail))
			if !canManageMembers {
				http.Error(w, `{"error":"forbidden: Platform Admin or Team Leader of this group required"}`, http.StatusForbidden)
				return
			}
			switch r.Method {
			case http.MethodPost, http.MethodPut:
				var req struct {
					Email   string     `json:"email"`
					Emails  []string   `json:"emails"`
					Role    MemberRole `json:"role"`
					Members []Member   `json:"members"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, "invalid JSON", http.StatusBadRequest)
					return
				}
				var last GroupSummary
				var err error
				if len(req.Members) > 0 {
					for _, m := range req.Members {
						if strings.TrimSpace(m.Email) == "" {
							continue
						}
						last, err = s.UpsertMember(groupID, m.Email, m.Role)
						if err != nil {
							http.Error(w, err.Error(), http.StatusBadRequest)
							return
						}
					}
				} else if len(req.Emails) > 0 {
					for _, em := range req.Emails {
						if strings.TrimSpace(em) == "" {
							continue
						}
						last, err = s.UpsertMember(groupID, em, req.Role)
						if err != nil {
							http.Error(w, err.Error(), http.StatusBadRequest)
							return
						}
					}
				} else {
					last, err = s.UpsertMember(groupID, req.Email, req.Role)
					if err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
				}
				_ = json.NewEncoder(w).Encode(last)
			case http.MethodDelete:
				email := r.URL.Query().Get("email")
				g, err := s.RemoveMember(groupID, email)
				if err != nil {
					http.Error(w, err.Error(), http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(g)
			default:
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			}
			return
		}

		switch r.Method {
		case http.MethodGet:
			g, ok := s.Get(groupID)
			if !ok {
				http.Error(w, "group not found", http.StatusNotFound)
				return
			}
			if !isAdmin {
				eff := s.EffectiveForUser(callerEmail)
				allowed := false
				for _, ug := range eff.Groups {
					if normalizeID(ug) == groupID {
						allowed = true
						break
					}
				}
				if !allowed {
					http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
					return
				}
			}
			_ = json.NewEncoder(w).Encode(g)
		case http.MethodPut:
			if !isAdmin {
				http.Error(w, `{"error":"forbidden: only Platform Admins can edit group policies, quotas, and IdP mappings"}`, http.StatusForbidden)
				return
			}
			var in UpsertGroupInput
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				http.Error(w, "invalid JSON", http.StatusBadRequest)
				return
			}
			g, err := s.UpsertGroup(groupID, in)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(g)
		case http.MethodDelete:
			if !isAdmin {
				http.Error(w, `{"error":"forbidden: only Platform Admins can delete groups"}`, http.StatusForbidden)
				return
			}
			if err := s.Delete(groupID); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "deleted", "id": groupID})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	return mux
}
