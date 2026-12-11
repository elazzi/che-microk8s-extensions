// SPDX-License-Identifier: EPL-2.0

// Package portshare provides clean-room workspace app/port sharing with Azure Entra ID
// visibility ACLs (owner, group, authenticated) and an HTTP reverse proxy targeting
// workspaces over their routable MicroK8s IPv4 pod addresses.
package portshare

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
)

// Visibility controls who can access a shared workspace web application/port.
type Visibility string

const (
	// VisibilityOwner restricts access strictly to the workspace owner UPN.
	VisibilityOwner Visibility = "owner"
	// VisibilityGroup restricts access to the owner and members of AllowedEntraGroups.
	VisibilityGroup Visibility = "group"
	// VisibilityAuthenticated allows any authenticated Entra ID user.
	VisibilityAuthenticated Visibility = "authenticated"
)

// ShareGrant binds a short share ID to a workspace pod IPv4 + target port and ACL.
type ShareGrant struct {
	ID                 string     `json:"id"`
	Workspace          string     `json:"workspace"`
	Namespace          string     `json:"namespace"`
	OwnerUPN           string     `json:"owner_upn"`
	TargetIP           string     `json:"target_ip"`
	TargetPort         int        `json:"target_port"`
	Visibility         Visibility `json:"visibility"`
	AllowedEntraGroups []string   `json:"allowed_entra_groups,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	ExpiresAt          time.Time  `json:"expires_at,omitempty"`
}

// Identity captures the authenticated caller from oauth2-proxy / Entra ID OIDC headers.
type Identity struct {
	UPN    string
	Groups []string
}

// Manager stores active ShareGrants and serves both the management API (/v1/shares)
// and the ACL-enforcing reverse proxy (/share/<id>/...).
type Manager struct {
	mu        sync.RWMutex
	grants    map[string]*ShareGrant
	stateFile string
	audit     audit.Recorder
	clock     func() time.Time
}

// SetStateFile loads any persisted share grants from path and writes future changes atomically.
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
	var grants map[string]*ShareGrant
	if err := json.Unmarshal(raw, &grants); err != nil {
		return fmt.Errorf("decode shares state %q: %w", m.stateFile, err)
	}
	if grants != nil {
		m.grants = grants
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
	raw, err := json.MarshalIndent(m.grants, "", "  ")
	if err != nil {
		return
	}
	tmp := m.stateFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o640) == nil {
		_ = os.Rename(tmp, m.stateFile)
	}
}

// NewManager creates a workspace port-sharing Manager.
func NewManager(auditRec audit.Recorder, clock func() time.Time) *Manager {
	if clock == nil {
		clock = time.Now
	}
	return &Manager{
		grants: make(map[string]*ShareGrant),
		audit:  auditRec,
		clock:  clock,
	}
}

// Upsert registers or updates a ShareGrant.
func (m *Manager) Upsert(g ShareGrant) (*ShareGrant, error) {
	g.ID = strings.TrimSpace(g.ID)
	g.Workspace = strings.TrimSpace(g.Workspace)
	g.OwnerUPN = strings.TrimSpace(g.OwnerUPN)
	g.TargetIP = strings.TrimSpace(g.TargetIP)
	if g.ID == "" || g.Workspace == "" || g.OwnerUPN == "" || g.TargetIP == "" {
		return nil, fmt.Errorf("id, workspace, owner_upn, and target_ip are required")
	}
	if g.TargetPort <= 0 || g.TargetPort > 65535 {
		return nil, fmt.Errorf("invalid target_port %d", g.TargetPort)
	}
	switch g.Visibility {
	case "", VisibilityOwner:
		g.Visibility = VisibilityOwner
	case VisibilityGroup:
		if len(g.AllowedEntraGroups) == 0 {
			return nil, fmt.Errorf("allowed_entra_groups is required when visibility is %q", VisibilityGroup)
		}
	case VisibilityAuthenticated:
	default:
		return nil, fmt.Errorf("unsupported visibility %q (allowed: owner, group, authenticated)", g.Visibility)
	}
	if g.CreatedAt.IsZero() {
		g.CreatedAt = m.clock().UTC()
	}

	cp := cloneGrant(g)
	m.mu.Lock()
	m.grants[cp.ID] = &cp
	m.persistLocked()
	m.mu.Unlock()

	if m.audit != nil {
		_ = m.audit.Record(audit.Event{
			Action:    "portshare.upsert",
			Actor:     cp.OwnerUPN,
			Workspace: cp.Workspace,
			Namespace: cp.Namespace,
			Outcome:   "allowed",
			Details: map[string]any{
				"share_id":    cp.ID,
				"target":      fmt.Sprintf("%s:%d", cp.TargetIP, cp.TargetPort),
				"visibility":  cp.Visibility,
				"group_count": len(cp.AllowedEntraGroups),
			},
		})
	}
	out := cloneGrant(cp)
	return &out, nil
}

// Delete removes a ShareGrant by ID.
func (m *Manager) Delete(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.grants[id]; !ok {
		return false
	}
	delete(m.grants, id)
	m.persistLocked()
	return true
}

// List returns all non-expired ShareGrants sorted by ID.
func (m *Manager) List() []ShareGrant {
	now := m.clock().UTC()
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]ShareGrant, 0, len(m.grants))
	for _, g := range m.grants {
		if !g.ExpiresAt.IsZero() && !now.Before(g.ExpiresAt) {
			continue
		}
		out = append(out, cloneGrant(*g))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Authorize checks whether caller may access shareID.
func (m *Manager) Authorize(shareID string, caller Identity) (*ShareGrant, bool, string) {
	now := m.clock().UTC()
	m.mu.RLock()
	g, ok := m.grants[shareID]
	var cp ShareGrant
	if ok {
		cp = cloneGrant(*g)
	}
	m.mu.RUnlock()

	if !ok {
		return nil, false, "share not found"
	}
	if !cp.ExpiresAt.IsZero() && !now.Before(cp.ExpiresAt) {
		return nil, false, "share expired"
	}
	upn := strings.TrimSpace(caller.UPN)
	if upn == "" {
		return nil, false, "unauthenticated caller"
	}
	if strings.EqualFold(upn, cp.OwnerUPN) {
		return &cp, true, "owner"
	}

	switch cp.Visibility {
	case VisibilityOwner:
		return nil, false, "restricted to workspace owner"
	case VisibilityAuthenticated:
		return &cp, true, "authenticated"
	case VisibilityGroup:
		groupSet := make(map[string]struct{}, len(caller.Groups))
		for _, grp := range caller.Groups {
			if t := strings.TrimSpace(grp); t != "" {
				groupSet[t] = struct{}{}
			}
		}
		for _, allowed := range cp.AllowedEntraGroups {
			if _, hit := groupSet[strings.TrimSpace(allowed)]; hit {
				return &cp, true, "entra-group:" + allowed
			}
		}
		return nil, false, "caller not in allowed Entra ID groups"
	default:
		return nil, false, "invalid share visibility"
	}
}

// HTTPHandler serves:
//   - GET/POST/DELETE /v1/shares (manage share grants)
//   - ANY /share/<id>/... (ACL-checked reverse HTTP proxy to workspace pod IPv4:port)
func (m *Manager) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/shares", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(m.List())
		case http.MethodPost:
			var g ShareGrant
			if err := json.NewDecoder(r.Body).Decode(&g); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			saved, err := m.Upsert(g)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(saved)
		case http.MethodDelete:
			id := strings.TrimSpace(r.URL.Query().Get("id"))
			if id == "" || !m.Delete(id) {
				http.Error(w, "share not found", http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "deleted", "id": id})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/share/", func(w http.ResponseWriter, r *http.Request) {
		trimmed := strings.TrimPrefix(r.URL.Path, "/share/")
		shareID, rest, hasSlash := strings.Cut(trimmed, "/")
		if shareID == "" {
			http.Error(w, "missing share id", http.StatusBadRequest)
			return
		}
		caller := identityFromRequest(r)
		grant, allowed, reason := m.Authorize(shareID, caller)
		if !allowed {
			if m.audit != nil {
				_ = m.audit.Record(audit.Event{
					Action:  "portshare.access",
					Actor:   caller.UPN,
					Outcome: "denied",
					Reason:  reason,
					Details: map[string]any{"share_id": shareID},
				})
			}
			status := http.StatusForbidden
			if reason == "unauthenticated caller" {
				status = http.StatusUnauthorized
			} else if reason == "share not found" || reason == "share expired" {
				status = http.StatusNotFound
			}
			http.Error(w, reason, status)
			return
		}

		targetURL := &url.URL{
			Scheme: "http",
			Host:   fmt.Sprintf("%s:%d", grant.TargetIP, grant.TargetPort),
		}
		proxy := httputil.NewSingleHostReverseProxy(targetURL)
		origDirector := proxy.Director
		proxy.Director = func(req *http.Request) {
			origDirector(req)
			if hasSlash {
				req.URL.Path = "/" + rest
			} else {
				req.URL.Path = "/"
			}
			req.Header.Set("X-Che-Share-ID", grant.ID)
			req.Header.Set("X-Che-Caller-UPN", caller.UPN)
		}
		proxy.ServeHTTP(w, r)
	})
	return mux
}

func identityFromRequest(r *http.Request) Identity {
	upn := strings.TrimSpace(r.Header.Get("X-Forwarded-Email"))
	if upn == "" {
		upn = strings.TrimSpace(r.Header.Get("X-Forwarded-User"))
	}
	var groups []string
	if raw := strings.TrimSpace(r.Header.Get("X-Forwarded-Groups")); raw != "" {
		for _, g := range strings.Split(raw, ",") {
			if t := strings.TrimSpace(g); t != "" {
				groups = append(groups, t)
			}
		}
	}
	return Identity{UPN: upn, Groups: groups}
}

func cloneGrant(g ShareGrant) ShareGrant {
	out := g
	if g.AllowedEntraGroups != nil {
		out.AllowedEntraGroups = append([]string(nil), g.AllowedEntraGroups...)
	}
	return out
}
