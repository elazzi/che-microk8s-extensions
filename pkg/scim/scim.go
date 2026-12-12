// SPDX-License-Identifier: EPL-2.0

// Package scim implements a clean-room RFC 7643 / 7644 SCIM 2.0 receiver for Azure
// Entra ID automatic user provisioning/deprovisioning and security group synchronization.
package scim

import (
	"crypto/subtle"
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

const (
	SchemaUser    = "urn:ietf:params:scim:schemas:core:2.0:User"
	SchemaGroup   = "urn:ietf:params:scim:schemas:core:2.0:Group"
	SchemaList    = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	SchemaPatchOp = "urn:ietf:params:scim:api:messages:2.0:PatchOp"

	maxSCIMBodyBytes = 256 << 10 // 256 KiB
)

// User represents a SCIM 2.0 provisioned Entra ID user.
type User struct {
	Schemas     []string `json:"schemas"`
	ID          string   `json:"id"`
	ExternalID  string   `json:"externalId,omitempty"`
	UserName    string   `json:"userName"`
	DisplayName string   `json:"displayName,omitempty"`
	Active      bool     `json:"active"`
}

// GroupMember references a SCIM User inside a SCIM Group.
type GroupMember struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
}

// Group represents a SCIM 2.0 synchronized Entra ID security group.
type Group struct {
	Schemas     []string      `json:"schemas"`
	ID          string        `json:"id"`
	ExternalID  string        `json:"externalId,omitempty"`
	DisplayName string        `json:"displayName"`
	Members     []GroupMember `json:"members,omitempty"`
}

// DeprovisionHook is called when Entra ID SCIM sets a user's active=false or deletes the user.
type DeprovisionHook func(userName string)

// Store manages SCIM 2.0 users and groups with fail-closed bearer auth and atomic JSON persistence.
type Store struct {
	mu                      sync.RWMutex
	users                   map[string]*User
	groups                  map[string]*Group
	deleted                 map[string]bool
	bearerToken             string
	allowUnauthenticatedDev bool
	stateFile               string
	onDeprov                DeprovisionHook
	seq                     uint64
}

// NewStore creates a SCIM 2.0 Store. By default /scim/v2/* fails closed (401) if bearerToken
// is empty unless SetAllowUnauthenticatedDev(true) is explicitly enabled for local dev/tests.
func NewStore(bearerToken string, onDeprov DeprovisionHook) *Store {
	return &Store{
		users:       make(map[string]*User),
		groups:      make(map[string]*Group),
		deleted:     make(map[string]bool),
		bearerToken: strings.TrimSpace(bearerToken),
		onDeprov:    onDeprov,
	}
}

// SetAllowUnauthenticatedDev explicitly opts into unauthenticated SCIM access when bearerToken
// is empty (strictly for isolated local development / test harnesses).
func (s *Store) SetAllowUnauthenticatedDev(allow bool) {
	s.mu.Lock()
	s.allowUnauthenticatedDev = allow
	s.mu.Unlock()
}

// SetStateFile loads persisted SCIM users/groups/deleted-users and writes future updates atomically.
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
		Users   map[string]*User  `json:"users"`
		Groups  map[string]*Group `json:"groups"`
		Deleted map[string]bool   `json:"deleted"`
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		return err
	}
	if snap.Users != nil {
		s.users = snap.Users
	}
	if snap.Groups != nil {
		s.groups = snap.Groups
	}
	if snap.Deleted != nil {
		s.deleted = snap.Deleted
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
	raw, err := json.MarshalIndent(map[string]any{
		"users":   s.users,
		"groups":  s.groups,
		"deleted": s.deleted,
	}, "", "  ")
	if err != nil {
		return
	}
	tmp := s.stateFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, s.stateFile)
	}
}

// ListUsers returns all provisioned SCIM users sorted by userName.
func (s *Store) ListUsers() []User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]User, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UserName < out[j].UserName })
	return out
}

// ListGroups returns all synced SCIM groups sorted by displayName.
func (s *Store) ListGroups() []Group {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Group, 0, len(s.groups))
	for _, g := range s.groups {
		cp := *g
		cp.Members = append([]GroupMember(nil), g.Members...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DisplayName < out[j].DisplayName })
	return out
}

// HTTPHandler serves RFC 7644 /scim/v2/Users and /scim/v2/Groups endpoints.
func (s *Store) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/scim/v2/Users", s.withAuth(s.handleUsers))
	mux.HandleFunc("/scim/v2/Users/", s.withAuth(s.handleUserByID))
	mux.HandleFunc("/scim/v2/Groups", s.withAuth(s.handleGroups))
	mux.HandleFunc("/scim/v2/Groups/", s.withAuth(s.handleGroupByID))
	return mux
}

func (s *Store) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		tok := s.bearerToken
		allowDev := s.allowUnauthenticatedDev
		s.mu.RUnlock()

		if tok == "" {
			if !allowDev {
				writeSCIMJSON(w, http.StatusUnauthorized, map[string]any{"detail": "SCIM bearer token is not configured (fail-closed)"})
				return
			}
			next(w, r)
			return
		}
		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		if len(authz) < 7 || !strings.EqualFold(authz[:7], "Bearer ") {
			writeSCIMJSON(w, http.StatusUnauthorized, map[string]any{"detail": "missing SCIM bearer token"})
			return
		}
		got := strings.TrimSpace(authz[7:])
		if subtle.ConstantTimeCompare([]byte(got), []byte(tok)) != 1 {
			writeSCIMJSON(w, http.StatusUnauthorized, map[string]any{"detail": "invalid SCIM bearer token"})
			return
		}
		next(w, r)
	}
}

func (s *Store) handleUsers(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		users := s.ListUsers()
		writeSCIMJSON(w, http.StatusOK, map[string]any{
			"schemas":      []string{SchemaList},
			"totalResults": len(users),
			"Resources":    users,
		})
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, maxSCIMBodyBytes)
		var u User
		if err := json.NewDecoder(r.Body).Decode(&u); err != nil || strings.TrimSpace(u.UserName) == "" {
			writeSCIMJSON(w, http.StatusBadRequest, map[string]any{"detail": "valid SCIM User with userName required"})
			return
		}
		s.mu.Lock()
		if u.ID == "" {
			s.seq++
			u.ID = fmt.Sprintf("usr-%d", s.seq)
		}
		if len(u.Schemas) == 0 {
			u.Schemas = []string{SchemaUser}
		}
		if u.Active && s.deleted != nil {
			delete(s.deleted, strings.ToLower(strings.TrimSpace(u.UserName)))
		}
		cp := u
		s.users[u.ID] = &cp
		s.persistLocked()
		s.mu.Unlock()
		writeSCIMJSON(w, http.StatusCreated, cp)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Store) handleUserByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/scim/v2/Users/")
	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		u, ok := s.users[id]
		s.mu.RUnlock()
		if !ok {
			writeSCIMJSON(w, http.StatusNotFound, map[string]any{"detail": "user not found"})
			return
		}
		writeSCIMJSON(w, http.StatusOK, u)
	case http.MethodPatch:
		r.Body = http.MaxBytesReader(w, r.Body, maxSCIMBodyBytes)
		var patch struct {
			Operations []struct {
				Op    string `json:"op"`
				Path  string `json:"path"`
				Value any    `json:"value"`
			} `json:"Operations"`
		}
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			writeSCIMJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error()})
			return
		}
		var deprovUser string
		s.mu.Lock()
		u, ok := s.users[id]
		if !ok {
			s.mu.Unlock()
			writeSCIMJSON(w, http.StatusNotFound, map[string]any{"detail": "user not found"})
			return
		}
		wasActive := u.Active
		for _, op := range patch.Operations {
			if strings.EqualFold(op.Path, "active") {
				if b, isBool := op.Value.(bool); isBool {
					u.Active = b
				}
			}
			if m, isMap := op.Value.(map[string]any); isMap {
				if b, isBool := m["active"].(bool); isBool {
					u.Active = b
				}
			}
		}
		if wasActive && !u.Active {
			deprovUser = u.UserName
		}
		cp := *u
		s.persistLocked()
		s.mu.Unlock()
		if deprovUser != "" && s.onDeprov != nil {
			s.onDeprov(deprovUser)
		}
		writeSCIMJSON(w, http.StatusOK, cp)
	case http.MethodDelete:
		var deprovUser string
		s.mu.Lock()
		if u, ok := s.users[id]; ok {
			deprovUser = u.UserName
			if s.deleted == nil {
				s.deleted = make(map[string]bool)
			}
			s.deleted[strings.ToLower(strings.TrimSpace(u.UserName))] = true
			delete(s.users, id)
			s.persistLocked()
		}
		s.mu.Unlock()
		if deprovUser != "" && s.onDeprov != nil {
			s.onDeprov(deprovUser)
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Store) handleGroups(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		groups := s.ListGroups()
		writeSCIMJSON(w, http.StatusOK, map[string]any{
			"schemas":      []string{SchemaList},
			"totalResults": len(groups),
			"Resources":    groups,
		})
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, maxSCIMBodyBytes)
		var g Group
		if err := json.NewDecoder(r.Body).Decode(&g); err != nil || strings.TrimSpace(g.DisplayName) == "" {
			writeSCIMJSON(w, http.StatusBadRequest, map[string]any{"detail": "valid SCIM Group with displayName required"})
			return
		}
		s.mu.Lock()
		if g.ID == "" {
			s.seq++
			g.ID = fmt.Sprintf("grp-%d", s.seq)
		}
		if len(g.Schemas) == 0 {
			g.Schemas = []string{SchemaGroup}
		}
		cp := g
		s.groups[g.ID] = &cp
		s.persistLocked()
		s.mu.Unlock()
		writeSCIMJSON(w, http.StatusCreated, cp)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Store) handleGroupByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/scim/v2/Groups/")
	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		g, ok := s.groups[id]
		s.mu.RUnlock()
		if !ok {
			writeSCIMJSON(w, http.StatusNotFound, map[string]any{"detail": "group not found"})
			return
		}
		writeSCIMJSON(w, http.StatusOK, g)
	case http.MethodDelete:
		s.mu.Lock()
		delete(s.groups, id)
		s.persistLocked()
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func writeSCIMJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// DeactivatedUsers returns all lowercase usernames currently marked active=false or deleted via SCIM.
func (s *Store) DeactivatedUsers() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := make(map[string]struct{})
	for _, u := range s.users {
		if u != nil && !u.Active {
			if k := strings.ToLower(strings.TrimSpace(u.UserName)); k != "" {
				seen[k] = struct{}{}
			}
		}
	}
	for k := range s.deleted {
		reprov := false
		for _, u := range s.users {
			if u != nil && u.Active && strings.EqualFold(strings.TrimSpace(u.UserName), k) {
				reprov = true
				break
			}
		}
		if !reprov {
			seen[k] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// RevokedHTTPHandler serves GET /v1/scim/revoked for internal control-plane session revocation checks.
func (s *Store) RevokedHTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"revoked": s.DeactivatedUsers()})
	})
}
