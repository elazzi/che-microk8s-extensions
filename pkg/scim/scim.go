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
	"time"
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

// GroupChangeHook is invoked whenever a SCIM Group is created, replaced, patched, or deleted.
type GroupChangeHook func(name, displayName string, members []string)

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

type scimSnapshot struct {
	Users   map[string]*User  `json:"users"`
	Groups  map[string]*Group `json:"groups"`
	Deleted map[string]bool   `json:"deleted"`
	Seq     uint64            `json:"seq,omitempty"`
}

// Store manages SCIM 2.0 users and groups with fail-closed bearer auth and atomic JSON/HA persistence.
type Store struct {
	mu                      sync.RWMutex
	users                   map[string]*User
	groups                  map[string]*Group
	deleted                 map[string]bool
	bearerToken             string
	allowUnauthenticatedDev bool
	enabledCheck            func() bool
	onGroupChange           GroupChangeHook
	stateFile               string
	persister               KeyValuePersister
	lastRev                 uint64
	lastSync                time.Time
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

// SetEnabledCheck registers an optional runtime predicate (e.g. DeploymentSettings.SCIMEnabled);
// when fn != nil && !fn(), /scim/v2/* returns HTTP 503 Service Unavailable.
func (s *Store) SetEnabledCheck(fn func() bool) {
	s.mu.Lock()
	s.enabledCheck = fn
	s.mu.Unlock()
}

// SetOnGroupChange registers an optional callback invoked on SCIM Group create/put/patch/delete.
func (s *Store) SetOnGroupChange(fn func(name, displayName string, members []string)) {
	s.mu.Lock()
	s.onGroupChange = fn
	s.mu.Unlock()
}

func (s *Store) applySnapshotLocked(snap scimSnapshot) {
	if snap.Users != nil {
		s.users = snap.Users
	} else {
		s.users = make(map[string]*User)
	}
	if snap.Groups != nil {
		s.groups = snap.Groups
	} else {
		s.groups = make(map[string]*Group)
	}
	if snap.Deleted != nil {
		s.deleted = snap.Deleted
	} else {
		s.deleted = make(map[string]bool)
	}
	if snap.Seq > s.seq {
		s.seq = snap.Seq
	}
	minSeq := uint64(len(s.users) + len(s.groups))
	if minSeq > s.seq {
		s.seq = minSeq
	}
}

// SetPersister attaches an HA Store (e.g. PostgresStore) using key "scim".
func (s *Store) SetPersister(p KeyValuePersister) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.persister = p
	s.lastRev = 0
	s.lastSync = time.Time{}
	if p == nil {
		return nil
	}
	var snap scimSnapshot
	if vp, isVP := p.(versionedKeyValuePersister); isVP {
		rev, ok, err := vp.LoadVersionedJSON("scim", &snap)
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
		ok, err := p.LoadJSON("scim", &snap)
		if err != nil {
			return err
		}
		if ok {
			s.applySnapshotLocked(snap)
			s.lastSync = time.Now()
			return nil
		}
	}
	if len(s.users) > 0 || len(s.groups) > 0 || len(s.deleted) > 0 {
		_ = p.SaveJSON("scim", scimSnapshot{Users: s.users, Groups: s.groups, Deleted: s.deleted, Seq: s.seq})
		if vp, isVP := p.(versionedKeyValuePersister); isVP {
			if rev, found, err := vp.PeekRevision("scim"); err == nil && found {
				s.lastRev = rev
				s.lastSync = time.Now()
			}
		}
	}
	return nil
}

// SetStateFile loads persisted SCIM users/groups/deleted-users and writes future updates atomically.
// When an HA Persister is attached and already holds "scim", PostgreSQL remains authoritative.
func (s *Store) SetStateFile(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stateFile = strings.TrimSpace(path)
	if s.persister != nil {
		if vp, isVP := s.persister.(versionedKeyValuePersister); isVP {
			if _, found, err := vp.PeekRevision("scim"); err == nil && found {
				return nil
			}
		} else {
			var existing scimSnapshot
			if ok, err := s.persister.LoadJSON("scim", &existing); err == nil && ok {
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
	var snap scimSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return err
	}
	s.applySnapshotLocked(snap)
	if s.persister != nil {
		_ = s.persister.SaveJSON("scim", scimSnapshot{Users: s.users, Groups: s.groups, Deleted: s.deleted, Seq: s.seq})
		if vp, isVP := s.persister.(versionedKeyValuePersister); isVP {
			if rev, found, err := vp.PeekRevision("scim"); err == nil && found {
				s.lastRev = rev
				s.lastSync = time.Now()
			}
		}
	}
	return nil
}

func (s *Store) persistLocked() {
	snapshot := scimSnapshot{
		Users:   s.users,
		Groups:  s.groups,
		Deleted: s.deleted,
		Seq:     s.seq,
	}
	if s.persister != nil {
		if cp, ok := s.persister.(casKeyValuePersister); ok {
			saved := false
			for attempt := 0; attempt < 5; attempt++ {
				newRev, err := cp.CompareAndSwapJSON("scim", s.lastRev, snapshot)
				if err == nil {
					s.lastRev = newRev
					s.lastSync = time.Now()
					saved = true
					break
				}
				var remote scimSnapshot
				rev, found, loadErr := cp.LoadVersionedJSON("scim", &remote)
				if loadErr != nil {
					break
				}
				if found {
					for k, u := range remote.Users {
						if _, exists := s.users[k]; !exists && !s.deleted[k] {
							s.users[k] = u
						}
					}
					for k, g := range remote.Groups {
						if _, exists := s.groups[k]; !exists {
							s.groups[k] = g
						}
					}
					for k, del := range remote.Deleted {
						if del {
							s.deleted[k] = true
						}
					}
					if remote.Seq > s.seq {
						s.seq = remote.Seq
					}
				}
				s.lastRev = rev
				snapshot = scimSnapshot{Users: s.users, Groups: s.groups, Deleted: s.deleted, Seq: s.seq}
			}
			if !saved {
				_ = s.persister.SaveJSON("scim", snapshot)
				if rev, found, err := cp.PeekRevision("scim"); err == nil && found {
					s.lastRev = rev
					s.lastSync = time.Now()
				}
			}
		} else {
			_ = s.persister.SaveJSON("scim", snapshot)
			if vp, ok := s.persister.(versionedKeyValuePersister); ok {
				if rev, found, err := vp.PeekRevision("scim"); err == nil && found {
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
		var snap scimSnapshot
		if okLoad, err := p.LoadJSON("scim", &snap); err == nil && okLoad {
			s.applySnapshotLocked(snap)
		}
		return
	}
	rev, found, err := vp.PeekRevision("scim")
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastSync = time.Now()
	if !found || (rev == s.lastRev && rev == lastRev) {
		return
	}
	var snap scimSnapshot
	loadedRev, okLoad, lerr := vp.LoadVersionedJSON("scim", &snap)
	if lerr != nil || !okLoad {
		return
	}
	s.applySnapshotLocked(snap)
	s.lastRev = loadedRev
}

func (s *Store) resolveGroupMemberUPNsLocked(g *Group) []string {
	if g == nil || len(g.Members) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(g.Members))
	seen := make(map[string]struct{}, len(g.Members))
	for _, m := range g.Members {
		val := strings.TrimSpace(m.Value)
		disp := strings.TrimSpace(m.Display)
		var candidate string
		if u, ok := s.users[val]; ok && u != nil && strings.TrimSpace(u.UserName) != "" {
			candidate = strings.TrimSpace(u.UserName)
		} else if strings.Contains(val, "@") {
			candidate = val
		} else if strings.Contains(disp, "@") {
			candidate = disp
		} else if val != "" {
			candidate = val
		} else {
			candidate = disp
		}
		if candidate == "" {
			continue
		}
		k := strings.ToLower(candidate)
		if _, dup := seen[k]; !dup {
			seen[k] = struct{}{}
			out = append(out, candidate)
		}
	}
	return out
}

// ListUsers returns all provisioned SCIM users sorted by userName.
func (s *Store) ListUsers() []User {
	s.syncFromPersister(false)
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
	s.syncFromPersister(false)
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
		enabledFn := s.enabledCheck
		s.mu.RUnlock()

		if enabledFn != nil && !enabledFn() {
			writeSCIMJSON(w, http.StatusServiceUnavailable, map[string]any{"detail": "SCIM 2.0 provisioning is disabled"})
			return
		}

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
		s.syncFromPersister(true)
		r.Body = http.MaxBytesReader(w, r.Body, maxSCIMBodyBytes)
		var u User
		if err := json.NewDecoder(r.Body).Decode(&u); err != nil || strings.TrimSpace(u.UserName) == "" {
			writeSCIMJSON(w, http.StatusBadRequest, map[string]any{"detail": "valid SCIM User with userName required"})
			return
		}
		s.mu.Lock()
		if u.ID == "" {
			for {
				s.seq++
				candidate := fmt.Sprintf("usr-%d", s.seq)
				if _, exists := s.users[candidate]; !exists {
					u.ID = candidate
					break
				}
			}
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
		s.syncFromPersister(false)
		s.mu.RLock()
		u, ok := s.users[id]
		var cp User
		if ok && u != nil {
			cp = *u
		}
		s.mu.RUnlock()
		if !ok || u == nil {
			writeSCIMJSON(w, http.StatusNotFound, map[string]any{"detail": "user not found"})
			return
		}
		writeSCIMJSON(w, http.StatusOK, cp)
	case http.MethodPut:
		s.syncFromPersister(true)
		r.Body = http.MaxBytesReader(w, r.Body, maxSCIMBodyBytes)
		var incoming User
		if err := json.NewDecoder(r.Body).Decode(&incoming); err != nil || strings.TrimSpace(incoming.UserName) == "" {
			writeSCIMJSON(w, http.StatusBadRequest, map[string]any{"detail": "valid SCIM User with userName required"})
			return
		}
		var deprovUser string
		s.mu.Lock()
		existing, ok := s.users[id]
		if !ok || existing == nil {
			s.mu.Unlock()
			writeSCIMJSON(w, http.StatusNotFound, map[string]any{"detail": "user not found"})
			return
		}
		wasActive := existing.Active
		incoming.ID = id
		if len(incoming.Schemas) == 0 {
			incoming.Schemas = []string{SchemaUser}
		}
		if incoming.Active && s.deleted != nil {
			delete(s.deleted, strings.ToLower(strings.TrimSpace(incoming.UserName)))
		} else if wasActive && !incoming.Active {
			deprovUser = incoming.UserName
		}
		cp := incoming
		s.users[id] = &cp
		s.persistLocked()
		onDeprov := s.onDeprov
		s.mu.Unlock()
		if deprovUser != "" && onDeprov != nil {
			onDeprov(deprovUser)
		}
		writeSCIMJSON(w, http.StatusOK, cp)
	case http.MethodPatch:
		s.syncFromPersister(true)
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
			if strings.EqualFold(op.Path, "displayName") {
				if str, isStr := op.Value.(string); isStr {
					u.DisplayName = str
				}
			}
			if m, isMap := op.Value.(map[string]any); isMap {
				if b, isBool := m["active"].(bool); isBool {
					u.Active = b
				}
				if str, isStr := m["displayName"].(string); isStr {
					u.DisplayName = str
				}
			}
		}
		if u.Active && s.deleted != nil {
			delete(s.deleted, strings.ToLower(strings.TrimSpace(u.UserName)))
		} else if wasActive && !u.Active {
			deprovUser = u.UserName
		}
		cp := *u
		s.persistLocked()
		onDeprov := s.onDeprov
		s.mu.Unlock()
		if deprovUser != "" && onDeprov != nil {
			onDeprov(deprovUser)
		}
		writeSCIMJSON(w, http.StatusOK, cp)
	case http.MethodDelete:
		s.syncFromPersister(true)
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
		onDeprov := s.onDeprov
		s.mu.Unlock()
		if deprovUser != "" && onDeprov != nil {
			onDeprov(deprovUser)
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func decodePatchMembers(raw any) []GroupMember {
	data, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var list []GroupMember
	if json.Unmarshal(data, &list) == nil {
		return list
	}
	var single GroupMember
	if json.Unmarshal(data, &single) == nil && (single.Value != "" || single.Display != "") {
		return []GroupMember{single}
	}
	return nil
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
		s.syncFromPersister(true)
		r.Body = http.MaxBytesReader(w, r.Body, maxSCIMBodyBytes)
		var g Group
		if err := json.NewDecoder(r.Body).Decode(&g); err != nil || strings.TrimSpace(g.DisplayName) == "" {
			writeSCIMJSON(w, http.StatusBadRequest, map[string]any{"detail": "valid SCIM Group with displayName required"})
			return
		}
		g.DisplayName = strings.TrimSpace(g.DisplayName)
		s.mu.Lock()
		if g.ID == "" {
			for {
				s.seq++
				candidate := fmt.Sprintf("grp-%d", s.seq)
				if _, exists := s.groups[candidate]; !exists {
					g.ID = candidate
					break
				}
			}
		}
		if len(g.Schemas) == 0 {
			g.Schemas = []string{SchemaGroup}
		}
		cp := g
		cp.Members = append([]GroupMember(nil), g.Members...)
		s.groups[g.ID] = &cp
		members := s.resolveGroupMemberUPNsLocked(&cp)
		onGrp := s.onGroupChange
		s.persistLocked()
		s.mu.Unlock()
		if onGrp != nil {
			onGrp(cp.DisplayName, cp.DisplayName, members)
		}
		writeSCIMJSON(w, http.StatusCreated, cp)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Store) handleGroupByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/scim/v2/Groups/")
	switch r.Method {
	case http.MethodGet:
		s.syncFromPersister(false)
		s.mu.RLock()
		g, ok := s.groups[id]
		var cp Group
		if ok && g != nil {
			cp = *g
			cp.Members = append([]GroupMember(nil), g.Members...)
		}
		s.mu.RUnlock()
		if !ok || g == nil {
			writeSCIMJSON(w, http.StatusNotFound, map[string]any{"detail": "group not found"})
			return
		}
		writeSCIMJSON(w, http.StatusOK, cp)
	case http.MethodPut:
		s.syncFromPersister(true)
		r.Body = http.MaxBytesReader(w, r.Body, maxSCIMBodyBytes)
		var incoming Group
		if err := json.NewDecoder(r.Body).Decode(&incoming); err != nil || strings.TrimSpace(incoming.DisplayName) == "" {
			writeSCIMJSON(w, http.StatusBadRequest, map[string]any{"detail": "valid SCIM Group with displayName required"})
			return
		}
		incoming.DisplayName = strings.TrimSpace(incoming.DisplayName)
		incoming.ID = id
		if len(incoming.Schemas) == 0 {
			incoming.Schemas = []string{SchemaGroup}
		}
		s.mu.Lock()
		if _, ok := s.groups[id]; !ok {
			s.mu.Unlock()
			writeSCIMJSON(w, http.StatusNotFound, map[string]any{"detail": "group not found"})
			return
		}
		cp := incoming
		cp.Members = append([]GroupMember(nil), incoming.Members...)
		s.groups[id] = &cp
		members := s.resolveGroupMemberUPNsLocked(&cp)
		onGrp := s.onGroupChange
		s.persistLocked()
		s.mu.Unlock()
		if onGrp != nil {
			onGrp(cp.DisplayName, cp.DisplayName, members)
		}
		writeSCIMJSON(w, http.StatusOK, cp)
	case http.MethodPatch:
		s.syncFromPersister(true)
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
		s.mu.Lock()
		g, ok := s.groups[id]
		if !ok || g == nil {
			s.mu.Unlock()
			writeSCIMJSON(w, http.StatusNotFound, map[string]any{"detail": "group not found"})
			return
		}
		for _, op := range patch.Operations {
			opKind := strings.ToLower(strings.TrimSpace(op.Op))
			if opKind == "" {
				opKind = "replace"
			}
			pathLower := strings.ToLower(strings.TrimSpace(op.Path))
			switch {
			case pathLower == "displayname":
				if str, isStr := op.Value.(string); isStr && strings.TrimSpace(str) != "" {
					g.DisplayName = strings.TrimSpace(str)
				}
			case pathLower == "members":
				switch opKind {
				case "replace":
					g.Members = decodePatchMembers(op.Value)
				case "add":
					existing := make(map[string]struct{}, len(g.Members))
					for _, m := range g.Members {
						existing[m.Value] = struct{}{}
					}
					for _, m := range decodePatchMembers(op.Value) {
						if _, dup := existing[m.Value]; !dup {
							existing[m.Value] = struct{}{}
							g.Members = append(g.Members, m)
						}
					}
				case "remove":
					toRemove := decodePatchMembers(op.Value)
					if len(toRemove) == 0 {
						g.Members = nil
					} else {
						remSet := make(map[string]struct{}, len(toRemove))
						for _, m := range toRemove {
							remSet[m.Value] = struct{}{}
						}
						kept := make([]GroupMember, 0, len(g.Members))
						for _, m := range g.Members {
							if _, hit := remSet[m.Value]; !hit {
								kept = append(kept, m)
							}
						}
						g.Members = kept
					}
				}
			case strings.HasPrefix(pathLower, "members[") && opKind == "remove":
				// Handle RFC 7644 filter path such as: members[value eq "usr-1"]
				if q1 := strings.Index(op.Path, "\""); q1 >= 0 {
					if q2 := strings.Index(op.Path[q1+1:], "\""); q2 >= 0 {
						targetVal := op.Path[q1+1 : q1+1+q2]
						kept := make([]GroupMember, 0, len(g.Members))
						for _, m := range g.Members {
							if m.Value != targetVal {
								kept = append(kept, m)
							}
						}
						g.Members = kept
					}
				}
			case pathLower == "":
				if m, isMap := op.Value.(map[string]any); isMap {
					if dn, isStr := m["displayName"].(string); isStr && strings.TrimSpace(dn) != "" {
						g.DisplayName = strings.TrimSpace(dn)
					}
					if rawMem, hasMem := m["members"]; hasMem {
						g.Members = decodePatchMembers(rawMem)
					}
				}
			}
		}
		cp := *g
		cp.Members = append([]GroupMember(nil), g.Members...)
		members := s.resolveGroupMemberUPNsLocked(&cp)
		onGrp := s.onGroupChange
		s.persistLocked()
		s.mu.Unlock()
		if onGrp != nil {
			onGrp(cp.DisplayName, cp.DisplayName, members)
		}
		writeSCIMJSON(w, http.StatusOK, cp)
	case http.MethodDelete:
		s.syncFromPersister(true)
		var deletedName string
		s.mu.Lock()
		if existing, ok := s.groups[id]; ok && existing != nil {
			deletedName = existing.DisplayName
		}
		delete(s.groups, id)
		onGrp := s.onGroupChange
		s.persistLocked()
		s.mu.Unlock()
		if deletedName != "" && onGrp != nil {
			onGrp(deletedName, "", nil)
		}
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

// DeactivatedUsers returns all lowercase usernames currently marked active=false or deleted via SCIM,
// forcing an HA revision check so session revocation takes effect immediately across all replicas.
func (s *Store) DeactivatedUsers() []string {
	s.syncFromPersister(true)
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
