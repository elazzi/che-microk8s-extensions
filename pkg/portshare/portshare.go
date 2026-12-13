// SPDX-License-Identifier: EPL-2.0

// Package portshare provides clean-room workspace app/port sharing with Azure Entra ID
// visibility ACLs (owner, group, authenticated), workspace-ownership enforcement, and an
// SSRF-safe HTTP reverse proxy targeting workspaces over their routable MicroK8s pod addresses.
package portshare

import (
	"context"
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
	"github.com/elazzi/che-microk8s-extensions/pkg/netguard"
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
	// VisibilityPublic allows unauthenticated callers when explicitly configured.
	VisibilityPublic Visibility = "public"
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

type casKeyValuePersister interface {
	versionedKeyValuePersister
	CompareAndSwapJSON(key string, expectedRev uint64, val any) (uint64, error)
}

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

// Identity captures the authenticated caller from verified proxy headers.
type Identity struct {
	UPN    string
	Groups []string
	Role   string
}

// WorkspaceResolver resolves a workspace name to its authoritative owner UPN and pod IP.
type WorkspaceResolver func(workspace string) (ownerUPN, podIP string, found bool)

// Manager stores active ShareGrants and serves both the management API (/v1/shares)
// and the ACL-enforcing reverse proxy (/share/<id>/...).
type Manager struct {
	mu            sync.RWMutex
	grants        map[string]*ShareGrant
	maxVisibility Visibility
	stateFile     string
	persister     KeyValuePersister
	lastRev       uint64
	lastSync      time.Time
	onChange      func()
	audit         audit.Recorder
	clock         func() time.Time
	resolver      WorkspaceResolver
	safeTransport *http.Transport
}

// SetOnChange registers an optional callback invoked after share grant mutations.
func (m *Manager) SetOnChange(fn func()) {
	m.mu.Lock()
	m.onChange = fn
	m.mu.Unlock()
}

// SetWorkspaceResolver wires authoritative workspace ownership and pod IP lookup so
// non-admin users can only share workspaces they own and cannot supply arbitrary TargetIPs.
func (m *Manager) SetWorkspaceResolver(fn WorkspaceResolver) {
	m.mu.Lock()
	m.resolver = fn
	m.mu.Unlock()
}

// SetPersister attaches an HA Store (e.g. PostgresStore) using key "shares".
func (m *Manager) SetPersister(p KeyValuePersister) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.persister = p
	m.lastRev = 0
	m.lastSync = time.Time{}
	if p == nil {
		return nil
	}
	var grants map[string]*ShareGrant
	if vp, isVP := p.(versionedKeyValuePersister); isVP {
		rev, ok, err := vp.LoadVersionedJSON("shares", &grants)
		if err != nil {
			return err
		}
		if ok {
			if grants != nil {
				m.grants = grants
			} else {
				m.grants = make(map[string]*ShareGrant)
			}
			m.lastRev = rev
			m.lastSync = time.Now()
			return nil
		}
	} else {
		ok, err := p.LoadJSON("shares", &grants)
		if err != nil {
			return err
		}
		if ok {
			if grants != nil {
				m.grants = grants
			} else {
				m.grants = make(map[string]*ShareGrant)
			}
			m.lastSync = time.Now()
			return nil
		}
	}
	if len(m.grants) > 0 {
		_ = p.SaveJSON("shares", m.grants)
		if vp, isVP := p.(versionedKeyValuePersister); isVP {
			if rev, found, err := vp.PeekRevision("shares"); err == nil && found {
				m.lastRev = rev
				m.lastSync = time.Now()
			}
		}
	}
	return nil
}

// SetStateFile loads any persisted share grants from path and writes future changes atomically.
// When an HA Persister is attached and already holds "shares", PostgreSQL remains authoritative.
func (m *Manager) SetStateFile(path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stateFile = strings.TrimSpace(path)
	if m.persister != nil {
		if vp, isVP := m.persister.(versionedKeyValuePersister); isVP {
			if _, found, err := vp.PeekRevision("shares"); err == nil && found {
				return nil
			}
		} else {
			var existing map[string]*ShareGrant
			if ok, err := m.persister.LoadJSON("shares", &existing); err == nil && ok {
				return nil
			}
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
	var grants map[string]*ShareGrant
	if err := json.Unmarshal(raw, &grants); err != nil {
		return fmt.Errorf("decode shares state %q: %w", m.stateFile, err)
	}
	if grants != nil {
		m.grants = grants
	}
	if m.persister != nil {
		_ = m.persister.SaveJSON("shares", m.grants)
		if vp, isVP := m.persister.(versionedKeyValuePersister); isVP {
			if rev, found, err := vp.PeekRevision("shares"); err == nil && found {
				m.lastRev = rev
				m.lastSync = time.Now()
			}
		}
	}
	return nil
}

func (m *Manager) persistLocked() {
	m.persistMutationLocked(nil)
}

func (m *Manager) persistMutationLocked(apply func(grants map[string]*ShareGrant)) {
	if apply != nil {
		apply(m.grants)
	}
	if m.persister != nil {
		if cp, ok := m.persister.(casKeyValuePersister); ok && apply != nil {
			const maxCASAttempts = 5
			saved := false
			for attempt := 0; attempt < maxCASAttempts; attempt++ {
				newRev, err := cp.CompareAndSwapJSON("shares", m.lastRev, m.grants)
				if err == nil {
					m.lastRev = newRev
					m.lastSync = time.Now()
					saved = true
					break
				}
				var fresh map[string]*ShareGrant
				rev, found, loadErr := cp.LoadVersionedJSON("shares", &fresh)
				if loadErr != nil {
					break
				}
				if found && fresh != nil {
					m.grants = fresh
				} else {
					m.grants = make(map[string]*ShareGrant)
				}
				m.lastRev = rev
				apply(m.grants)
			}
			if !saved {
				_ = m.persister.SaveJSON("shares", m.grants)
				if rev, found, err := cp.PeekRevision("shares"); err == nil && found {
					m.lastRev = rev
					m.lastSync = time.Now()
				}
			}
		} else {
			_ = m.persister.SaveJSON("shares", m.grants)
			if vp, ok := m.persister.(versionedKeyValuePersister); ok {
				if rev, found, err := vp.PeekRevision("shares"); err == nil && found {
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
		_ = os.MkdirAll(dir, 0o700)
	}
	raw, err := json.MarshalIndent(m.grants, "", "  ")
	if err != nil {
		return
	}
	tmp := m.stateFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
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
		m.mu.Lock()
		defer m.mu.Unlock()
		m.lastSync = time.Now()
		var grants map[string]*ShareGrant
		if okLoad, err := p.LoadJSON("shares", &grants); err == nil && okLoad {
			if grants != nil {
				m.grants = grants
			} else {
				m.grants = make(map[string]*ShareGrant)
			}
		}
		return
	}
	rev, found, err := vp.PeekRevision("shares")
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastSync = time.Now()
	if !found || (rev == m.lastRev && rev == lastRev) {
		return
	}
	var grants map[string]*ShareGrant
	loadedRev, okLoad, lerr := vp.LoadVersionedJSON("shares", &grants)
	if lerr != nil || !okLoad {
		return
	}
	if grants != nil {
		m.grants = grants
	} else {
		m.grants = make(map[string]*ShareGrant)
	}
	m.lastRev = loadedRev
}

// NewManager creates a workspace port-sharing Manager with SSRF-guarded proxying.
func NewManager(auditRec audit.Recorder, clock func() time.Time) *Manager {
	if clock == nil {
		clock = time.Now
	}
	return &Manager{
		grants:        make(map[string]*ShareGrant),
		audit:         auditRec,
		clock:         clock,
		safeTransport: netguard.NewSafeTransport(true, netguard.ControlPlaneLoopbackPorts...),
	}
}

func visibilityRank(v Visibility) int {
	switch Visibility(strings.ToLower(strings.TrimSpace(string(v)))) {
	case VisibilityOwner:
		return 1
	case VisibilityGroup:
		return 2
	case VisibilityAuthenticated:
		return 3
	case VisibilityPublic:
		return 4
	default:
		return 0
	}
}

// SetMaxVisibility dynamically enforces the cluster-wide maximum port-share visibility ceiling
// (owner < group < authenticated < public). Empty string clears the ceiling.
func (m *Manager) SetMaxVisibility(v Visibility) {
	norm := Visibility(strings.ToLower(strings.TrimSpace(string(v))))
	if norm != "" && visibilityRank(norm) == 0 {
		return
	}
	m.mu.Lock()
	m.maxVisibility = norm
	m.mu.Unlock()
}

// MaxVisibility returns the currently enforced maximum port-share visibility ceiling.
func (m *Manager) MaxVisibility() Visibility {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.maxVisibility
}

// Upsert registers or updates a ShareGrant after validating the target against SSRF blocklists.
func (m *Manager) Upsert(g ShareGrant) (*ShareGrant, error) {
	m.syncFromPersister(true)
	g.ID = strings.TrimSpace(g.ID)
	g.Workspace = strings.TrimSpace(g.Workspace)
	g.OwnerUPN = strings.TrimSpace(g.OwnerUPN)
	g.TargetIP = strings.TrimSpace(g.TargetIP)
	if g.ID == "" || g.Workspace == "" || g.OwnerUPN == "" || g.TargetIP == "" {
		return nil, fmt.Errorf("id, workspace, owner_upn, and target_ip are required")
	}
	if strings.ContainsAny(g.ID, "/\\?#\r\n\t ") {
		return nil, fmt.Errorf("invalid share id %q", g.ID)
	}
	if g.TargetPort <= 0 || g.TargetPort > 65535 {
		return nil, fmt.Errorf("invalid target_port %d", g.TargetPort)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := netguard.ValidateHostPort(ctx, g.TargetIP, g.TargetPort, true, netguard.ControlPlaneLoopbackPorts...); err != nil {
		return nil, fmt.Errorf("blocked share target %s:%d: %w", g.TargetIP, g.TargetPort, err)
	}

	switch g.Visibility {
	case "", VisibilityOwner:
		g.Visibility = VisibilityOwner
	case VisibilityGroup:
		if len(g.AllowedEntraGroups) == 0 {
			return nil, fmt.Errorf("allowed_entra_groups is required when visibility is %q", VisibilityGroup)
		}
	case VisibilityAuthenticated, VisibilityPublic:
	default:
		return nil, fmt.Errorf("unsupported visibility %q (allowed: owner, group, authenticated, public)", g.Visibility)
	}
	if maxV := m.MaxVisibility(); maxV != "" && visibilityRank(g.Visibility) > visibilityRank(maxV) {
		if m.audit != nil {
			_ = m.audit.Record(audit.Event{
				Action:    "portshare.policy.denied",
				Actor:     g.OwnerUPN,
				Workspace: g.Workspace,
				Namespace: g.Namespace,
				Outcome:   "denied",
				Reason:    fmt.Sprintf("visibility %q exceeds cluster ceiling %q", g.Visibility, maxV),
			})
		}
		return nil, fmt.Errorf("port share visibility %q exceeds cluster policy ceiling %q", g.Visibility, maxV)
	}
	if g.CreatedAt.IsZero() {
		g.CreatedAt = m.clock().UTC()
	}

	cp := cloneGrant(g)
	m.mu.Lock()
	m.persistMutationLocked(func(grants map[string]*ShareGrant) {
		c := cloneGrant(cp)
		grants[c.ID] = &c
	})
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

// Get looks up a single non-expired ShareGrant by ID, syncing across HA replicas if needed.
func (m *Manager) Get(id string) (*ShareGrant, bool) {
	m.syncFromPersister(false)
	key := strings.TrimSpace(id)
	if key == "" {
		return nil, false
	}
	now := m.clock().UTC()
	m.mu.RLock()
	g, ok := m.grants[key]
	var cp ShareGrant
	if ok && g != nil {
		cp = cloneGrant(*g)
	}
	m.mu.RUnlock()
	if !ok || g == nil {
		m.syncFromPersister(true)
		m.mu.RLock()
		g, ok = m.grants[key]
		if ok && g != nil {
			cp = cloneGrant(*g)
		}
		m.mu.RUnlock()
	}
	if !ok || g == nil {
		return nil, false
	}
	if !cp.ExpiresAt.IsZero() && !now.Before(cp.ExpiresAt) {
		return nil, false
	}
	return &cp, true
}

// Delete removes a ShareGrant by ID.
func (m *Manager) Delete(id string) bool {
	m.syncFromPersister(true)
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.grants[id]; !ok {
		return false
	}
	m.persistMutationLocked(func(grants map[string]*ShareGrant) {
		delete(grants, id)
	})
	return true
}

// List returns all non-expired ShareGrants sorted by ID.
func (m *Manager) List() []ShareGrant {
	m.syncFromPersister(false)
	now := m.clock().UTC()
	m.mu.RLock()
	resolver := m.resolver
	out := make([]ShareGrant, 0, len(m.grants))
	for _, g := range m.grants {
		if !g.ExpiresAt.IsZero() && !now.Before(g.ExpiresAt) {
			continue
		}
		cp := cloneGrant(*g)
		out = append(out, cp)
	}
	m.mu.RUnlock()
	if resolver != nil {
		for i := range out {
			if strings.TrimSpace(out[i].Workspace) != "" {
				if _, livePodIP, found := resolver(out[i].Workspace); found && strings.TrimSpace(livePodIP) != "" {
					out[i].TargetIP = strings.TrimSpace(livePodIP)
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ListForCaller returns all non-expired ShareGrants visible to caller.
func (m *Manager) ListForCaller(caller Identity) []ShareGrant {
	all := m.List()
	if caller.Role == "admin" || caller.UPN == "" {
		return all
	}
	out := make([]ShareGrant, 0, len(all))
	for _, g := range all {
		if strings.EqualFold(g.OwnerUPN, caller.UPN) {
			out = append(out, g)
			continue
		}
		if _, ok, _ := m.Authorize(g.ID, caller); ok {
			out = append(out, g)
		}
	}
	return out
}

// Authorize checks whether caller may access shareID.
func (m *Manager) Authorize(shareID string, caller Identity) (*ShareGrant, bool, string) {
	m.syncFromPersister(false)
	now := m.clock().UTC()
	m.mu.RLock()
	g, ok := m.grants[shareID]
	var cp ShareGrant
	if ok && g != nil {
		cp = cloneGrant(*g)
	}
	m.mu.RUnlock()
	if !ok || g == nil {
		m.syncFromPersister(true)
		m.mu.RLock()
		g, ok = m.grants[shareID]
		if ok && g != nil {
			cp = cloneGrant(*g)
		}
		m.mu.RUnlock()
	}

	if !ok || g == nil {
		return nil, false, "share not found"
	}
	if !cp.ExpiresAt.IsZero() && !now.Before(cp.ExpiresAt) {
		return nil, false, "share expired"
	}
	if cp.Visibility == VisibilityPublic {
		return &cp, true, "public"
	}
	upn := strings.TrimSpace(caller.UPN)
	if upn == "" {
		return nil, false, "unauthenticated caller"
	}
	if caller.Role == "admin" || strings.EqualFold(upn, cp.OwnerUPN) {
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

// ServeShare serves ACL-checked and SSRF-guarded HTTP reverse proxy requests on /share/<id>/...
func (m *Manager) ServeShare(w http.ResponseWriter, r *http.Request) {
	m.syncFromPersister(false)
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

	// Dynamically resolve the workspace's live pod IP so shares survive Stop/Start and node rescheduling.
	targetIP := grant.TargetIP
	m.mu.RLock()
	resolver := m.resolver
	m.mu.RUnlock()
	if resolver != nil && strings.TrimSpace(grant.Workspace) != "" {
		if _, livePodIP, found := resolver(grant.Workspace); found && strings.TrimSpace(livePodIP) != "" {
			targetIP = strings.TrimSpace(livePodIP)
		}
	}

	// Re-validate grant target before proxying in case shares.json on disk was tampered with.
	if err := netguard.ValidateHostPort(r.Context(), targetIP, grant.TargetPort, true, netguard.ControlPlaneLoopbackPorts...); err != nil {
		http.Error(w, "blocked share target", http.StatusForbidden)
		return
	}

	targetURL := &url.URL{
		Scheme: "http",
		Host:   fmt.Sprintf("%s:%d", targetIP, grant.TargetPort),
	}
	proxy := httputil.NewSingleHostReverseProxy(targetURL)
	proxy.Transport = m.safeTransport
	origDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		origDirector(req)
		if hasSlash {
			req.URL.Path = "/" + rest
		} else {
			req.URL.Path = "/"
		}
		req.URL.RawPath = ""
		// Never leak control-plane tokens, internal identity headers, or console session cookies to shared user apps.
		req.Header.Del("X-Che-Internal-Token")
		req.Header.Del("X-Che-Agent-Token")
		req.Header.Del("X-Forwarded-Email")
		req.Header.Del("X-Forwarded-User")
		req.Header.Del("X-Forwarded-Groups")
		req.Header.Del("X-Che-Role")
		req.Header.Del("Authorization")
		stripConsoleCookie(req)
		req.Header.Set("X-Che-Share-ID", grant.ID)
		req.Header.Set("X-Che-Caller-UPN", caller.UPN)
	}
	proxy.ServeHTTP(w, r)
}

// HTTPHandler serves:
//   - GET/POST/DELETE /v1/shares (manage share grants with workspace-owner authorization)
//   - ANY /share/<id>/... (ACL-checked + SSRF-guarded reverse HTTP proxy)
func (m *Manager) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/shares", func(w http.ResponseWriter, r *http.Request) {
		caller := identityFromRequest(r)
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(m.ListForCaller(caller))
		case http.MethodPost:
			m.syncFromPersister(true)
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			var g ShareGrant
			if err := json.NewDecoder(r.Body).Decode(&g); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			g.ID = strings.TrimSpace(g.ID)
			g.Workspace = strings.TrimSpace(g.Workspace)

			m.mu.RLock()
			resolver := m.resolver
			existing, exists := m.grants[g.ID]
			var existingOwner string
			if exists && existing != nil {
				existingOwner = existing.OwnerUPN
			}
			m.mu.RUnlock()

			// Prevent overwriting another user's share ID.
			if exists && caller.Role != "admin" && caller.UPN != "" && !strings.EqualFold(existingOwner, caller.UPN) {
				http.Error(w, "forbidden: share ID belongs to another user", http.StatusForbidden)
				return
			}

			if resolver != nil {
				wsOwner, wsPodIP, found := resolver(g.Workspace)
				if !found {
					http.Error(w, fmt.Sprintf("workspace %q not found", g.Workspace), http.StatusNotFound)
					return
				}
				if caller.Role != "admin" {
					if caller.UPN == "" || !strings.EqualFold(wsOwner, caller.UPN) {
						http.Error(w, "forbidden: caller does not own workspace", http.StatusForbidden)
						return
					}
				}
				if strings.TrimSpace(wsOwner) != "" {
					g.OwnerUPN = strings.TrimSpace(wsOwner)
				} else if caller.UPN != "" {
					g.OwnerUPN = caller.UPN
				}
				// Never trust client-supplied TargetIP when workspace resolver is wired.
				if strings.TrimSpace(wsPodIP) != "" {
					g.TargetIP = strings.TrimSpace(wsPodIP)
				} else {
					g.TargetIP = "127.0.0.1"
				}
			} else if caller.UPN != "" && caller.Role != "admin" {
				// Bind OwnerUPN strictly to the authenticated caller.
				g.OwnerUPN = caller.UPN
			}

			saved, err := m.Upsert(g)
			if err != nil {
				status := http.StatusBadRequest
				if errors.Is(err, netguard.ErrBlockedAddress) {
					status = http.StatusForbidden
				}
				http.Error(w, err.Error(), status)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(saved)
		case http.MethodDelete:
			m.syncFromPersister(true)
			id := strings.TrimSpace(r.URL.Query().Get("id"))
			if id == "" {
				http.Error(w, "share not found", http.StatusNotFound)
				return
			}
			m.mu.RLock()
			existing, exists := m.grants[id]
			var existingOwner string
			if exists && existing != nil {
				existingOwner = existing.OwnerUPN
			}
			m.mu.RUnlock()
			if !exists {
				http.Error(w, "share not found", http.StatusNotFound)
				return
			}
			if caller.Role != "admin" && caller.UPN != "" && !strings.EqualFold(existingOwner, caller.UPN) {
				http.Error(w, "forbidden: share belongs to another user", http.StatusForbidden)
				return
			}
			if !m.Delete(id) {
				http.Error(w, "share not found", http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "deleted", "id": id})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/share/", m.ServeShare)
	return mux
}

func stripConsoleCookie(req *http.Request) {
	cookies := req.Cookies()
	if len(cookies) == 0 {
		return
	}
	req.Header.Del("Cookie")
	for _, ck := range cookies {
		if ck.Name == "che_console_session" || ck.Name == "che_oidc_state" {
			continue
		}
		req.AddCookie(ck)
	}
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
	role := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Che-Role")))
	return Identity{UPN: upn, Groups: groups, Role: role}
}

func cloneGrant(g ShareGrant) ShareGrant {
	out := g
	if g.AllowedEntraGroups != nil {
		out.AllowedEntraGroups = append([]string(nil), g.AllowedEntraGroups...)
	}
	return out
}
