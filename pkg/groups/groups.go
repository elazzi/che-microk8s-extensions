// SPDX-License-Identifier: EPL-2.0

// Package groups provides Enterprise Group & Team Management with persistent storage,
// Member/Leader role assignments, and idempotent IdP group-to-team auto-sync for
// SAML 2.0, OIDC, and SCIM 2.0 logins (inspired by elazzi/cube0ps team management).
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
	AddedAt time.Time  `json:"added_at"`
}

// Group represents a platform team/group mapped to Entra ID, SAML, SCIM, or local users.
type Group struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Source      string            `json:"source"` // local | saml | oidc | scim
	DefaultRole string            `json:"default_role,omitempty"`
	Members     map[string]Member `json:"members"` // lowercase email -> Member
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

// GroupSummary is the JSON representation returned by the HTTP API.
type GroupSummary struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Source      string    `json:"source"`
	DefaultRole string    `json:"default_role,omitempty"`
	MemberCount int       `json:"member_count"`
	Members     []Member  `json:"members"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// SyncResult reports the outcome of idempotent IdP group-to-team sync on login.
type SyncResult struct {
	Email        string   `json:"email"`
	Source       string   `json:"source"`
	CreatedTeams []string `json:"created_teams,omitempty"`
	JoinedTeams  []string `json:"joined_teams,omitempty"`
	TotalGroups  int      `json:"total_groups"`
}

// Store manages Enterprise Groups & Teams in memory with atomic JSON persistence.
type Store struct {
	mu        sync.RWMutex
	groups    map[string]*Group // normalized lowercase ID -> Group
	stateFile string
}

// NewStore creates a Group Store seeded with default MicroK8s enterprise groups.
func NewStore() *Store {
	s := &Store{
		groups: make(map[string]*Group),
	}
	now := time.Now().UTC()
	for _, seed := range []struct {
		name, desc, role string
	}{
		{"che-admins", "Platform Administrators with full cluster & identity control", "platform-admin"},
		{"local-devs", "Standard cloud workspace developers", "developer"},
		{"local-copilot", "Users entitled to GitHub Copilot Enterprise AI egress", "developer"},
	} {
		id := normalizeID(seed.name)
		s.groups[id] = &Group{
			ID:          id,
			Name:        seed.name,
			Description: seed.desc,
			Source:      "local",
			DefaultRole: seed.role,
			Members:     make(map[string]Member),
			CreatedAt:   now,
			UpdatedAt:   now,
		}
	}
	return s
}

func normalizeID(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.ReplaceAll(n, " ", "-")
	return n
}

// SetStateFile loads persisted groups from path and persists all future mutations.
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
	var loaded map[string]*Group
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return err
	}
	for id, g := range loaded {
		if g.Members == nil {
			g.Members = make(map[string]Member)
		}
		s.groups[id] = g
	}
	return nil
}

func (s *Store) persistLocked() {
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

func toSummary(g *Group) GroupSummary {
	members := make([]Member, 0, len(g.Members))
	for _, m := range g.Members {
		members = append(members, m)
	}
	sort.Slice(members, func(i, j int) bool { return members[i].Email < members[j].Email })
	return GroupSummary{
		ID:          g.ID,
		Name:        g.Name,
		Description: g.Description,
		Source:      g.Source,
		DefaultRole: g.DefaultRole,
		MemberCount: len(members),
		Members:     members,
		CreatedAt:   g.CreatedAt,
		UpdatedAt:   g.UpdatedAt,
	}
}

// List returns all groups sorted alphabetically by name.
func (s *Store) List() []GroupSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]GroupSummary, 0, len(s.groups))
	for _, g := range s.groups {
		out = append(out, toSummary(g))
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

// Create creates or updates a group definition.
func (s *Store) Create(name, description, source, defaultRole string) (GroupSummary, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return GroupSummary{}, errors.New("group name is required")
	}
	id := normalizeID(name)
	if source == "" {
		source = "local"
	}
	now := time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.groups[id]; ok {
		if description != "" {
			existing.Description = description
		}
		if defaultRole != "" {
			existing.DefaultRole = defaultRole
		}
		existing.UpdatedAt = now
		s.persistLocked()
		return toSummary(existing), nil
	}
	g := &Group{
		ID:          id,
		Name:        name,
		Description: description,
		Source:      source,
		DefaultRole: defaultRole,
		Members:     make(map[string]Member),
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	s.groups[id] = g
	s.persistLocked()
	return toSummary(g), nil
}

// Delete removes a group by ID or name.
func (s *Store) Delete(idOrName string) error {
	id := normalizeID(idOrName)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.groups[id]; !ok {
		return fmt.Errorf("group %q not found", idOrName)
	}
	delete(s.groups, id)
	s.persistLocked()
	return nil
}

// UpsertMember adds or updates a user's membership (member or leader) in a group.
func (s *Store) UpsertMember(groupID, email string, role MemberRole) (GroupSummary, error) {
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
	defer s.mu.Unlock()
	g, ok := s.groups[id]
	if !ok {
		return GroupSummary{}, fmt.Errorf("group %q not found", groupID)
	}
	g.Members[strings.ToLower(email)] = Member{Email: email, Role: role, AddedAt: now}
	g.UpdatedAt = now
	s.persistLocked()
	return toSummary(g), nil
}

// RemoveMember removes a user from a group.
func (s *Store) RemoveMember(groupID, email string) (GroupSummary, error) {
	id := normalizeID(groupID)
	key := strings.ToLower(strings.TrimSpace(email))
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.groups[id]
	if !ok {
		return GroupSummary{}, fmt.Errorf("group %q not found", groupID)
	}
	delete(g.Members, key)
	g.UpdatedAt = time.Now().UTC()
	s.persistLocked()
	return toSummary(g), nil
}

// SyncUserGroups idempotently auto-creates missing teams from IdP group claims
// (SAML / OIDC / SCIM) and joins the user to each group — mirroring cube0ps processGroupMemberships.
func (s *Store) SyncUserGroups(email, source string, groupNames []string) SyncResult {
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
	defer s.mu.Unlock()
	for _, rawName := range groupNames {
		name := strings.TrimSpace(rawName)
		if name == "" {
			continue
		}
		id := normalizeID(name)
		g, exists := s.groups[id]
		if !exists {
			g = &Group{
				ID:          id,
				Name:        name,
				Description: fmt.Sprintf("Auto-provisioned from %s group claim", strings.ToUpper(source)),
				Source:      source,
				DefaultRole: "developer",
				Members:     make(map[string]Member),
				CreatedAt:   now,
				UpdatedAt:   now,
			}
			s.groups[id] = g
			res.CreatedTeams = append(res.CreatedTeams, name)
		}
		if _, already := g.Members[key]; !already {
			g.Members[key] = Member{Email: email, Role: RoleMember, AddedAt: now}
			g.UpdatedAt = now
			res.JoinedTeams = append(res.JoinedTeams, name)
		}
		res.TotalGroups++
	}
	s.persistLocked()
	return res
}

// HTTPHandler serves:
//   - GET/POST /v1/groups
//   - POST /v1/groups/sync
//   - DELETE /v1/groups/<id>
//   - POST/DELETE /v1/groups/<id>/members
func (s *Store) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/groups/sync", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(s.List())
		case http.MethodPost:
			var req struct {
				Name        string `json:"name"`
				Description string `json:"description"`
				Source      string `json:"source"`
				DefaultRole string `json:"default_role"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "invalid JSON", http.StatusBadRequest)
				return
			}
			g, err := s.Create(req.Name, req.Description, req.Source, req.DefaultRole)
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
		rest := strings.TrimPrefix(r.URL.Path, "/v1/groups/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) == 0 || parts[0] == "" {
			http.Error(w, "group id required", http.StatusBadRequest)
			return
		}
		groupID := parts[0]
		if len(parts) == 2 && parts[1] == "members" {
			switch r.Method {
			case http.MethodPost:
				var req struct {
					Email string     `json:"email"`
					Role  MemberRole `json:"role"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, "invalid JSON", http.StatusBadRequest)
					return
				}
				g, err := s.UpsertMember(groupID, req.Email, req.Role)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(g)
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
		if r.Method == http.MethodDelete {
			if err := s.Delete(groupID); err != nil {
				http.Error(w, err.Error(), http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "deleted", "id": groupID})
			return
		}
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	})
	return mux
}
