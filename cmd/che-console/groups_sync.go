// SPDX-License-Identifier: EPL-2.0

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

type cachedEffectiveGroups struct {
	groups         []string
	leaderGroups   []string
	isPlatformAdm  bool
	effectiveRole  string
	copilotEnabled *bool
	valid          bool
	expiresAt      time.Time
}

var effGroupsCache sync.Map // lower(email) -> cachedEffectiveGroups

func invalidateEffectiveGroupsCache() {
	effGroupsCache.Range(func(k, _ any) bool {
		effGroupsCache.Delete(k)
		return true
	})
}

func isGroupMemberMutationPath(path string) bool {
	if !strings.HasPrefix(path, "/api/lifecycle/v1/groups/") {
		return false
	}
	rest := strings.Trim(strings.TrimPrefix(path, "/api/lifecycle/v1/groups/"), "/")
	parts := strings.Split(rest, "/")
	return len(parts) == 2 && parts[1] == "members" && parts[0] != ""
}

func (a *authConfig) lifecycleConfigSnapshot() (string, *http.Client) {
	a.mu.RLock()
	base := strings.TrimSpace(a.LifecycleURL)
	client := a.HTTPClient
	a.mu.RUnlock()
	return base, client
}

// fetchEffectiveGroups queries che-lifecycle-controller /v1/groups/effective?email=<upn>
// with a 1.5s TTL cache so active sessions immediately reflect group/role mutations.
func (a *authConfig) fetchEffectiveGroups(email string) (cachedEffectiveGroups, bool) {
	key := strings.ToLower(strings.TrimSpace(email))
	base, client := a.lifecycleConfigSnapshot()
	if key == "" || base == "" {
		return cachedEffectiveGroups{}, false
	}
	now := time.Now()
	if v, ok := effGroupsCache.Load(key); ok {
		entry := v.(cachedEffectiveGroups)
		if now.Before(entry.expiresAt) {
			return entry, entry.valid
		}
	}
	if client == nil {
		client = &http.Client{Timeout: 1200 * time.Millisecond}
	}
	hdrs := map[string]string{
		"X-Che-Role":        "admin",
		"X-Forwarded-Email": "system:che-console",
	}
	if tok := a.internalToken(); tok != "" {
		hdrs["X-Che-Internal-Token"] = tok
	}
	resp, err := doLifecycleRequest(client, base, http.MethodGet, "/v1/groups/effective?email="+url.QueryEscape(email), nil, hdrs)
	if err != nil {
		return cachedEffectiveGroups{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		neg := cachedEffectiveGroups{valid: false, expiresAt: now.Add(2 * time.Second)}
		effGroupsCache.Store(key, neg)
		return neg, false
	}
	var doc struct {
		Groups         []string `json:"groups"`
		LeaderGroups   []string `json:"leader_groups"`
		IsPlatformAdm  bool     `json:"is_platform_admin"`
		EffectiveRole  string   `json:"effective_role"`
		CopilotEnabled *bool    `json:"copilot_enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&doc); err != nil {
		return cachedEffectiveGroups{}, false
	}
	var copilotCopy *bool
	if doc.CopilotEnabled != nil {
		v := *doc.CopilotEnabled
		copilotCopy = &v
	}
	entry := cachedEffectiveGroups{
		groups:         doc.Groups,
		leaderGroups:   doc.LeaderGroups,
		isPlatformAdm:  doc.IsPlatformAdm,
		effectiveRole:  strings.TrimSpace(doc.EffectiveRole),
		copilotEnabled: copilotCopy,
		valid:          true,
		expiresAt:      now.Add(1500 * time.Millisecond),
	}
	effGroupsCache.Store(key, entry)
	return entry, true
}

// enrichSessionUser applies live local-account and PostgreSQL group memberships & Team Leader
// assignments onto an authenticated sessionUser without requiring re-login.
func (a *authConfig) enrichSessionUser(u *sessionUser) {
	if u == nil || strings.TrimSpace(u.Email) == "" {
		return
	}
	a.syncUsersStateFromLifecycle(false)
	key := strings.ToLower(strings.TrimSpace(u.Email))

	// 1. Start from live local account groups if this user is a managed local account
	baseGroups := u.Groups
	a.mu.RLock()
	if acc, exists := a.Accounts[key]; exists {
		baseGroups = append([]string(nil), acc.Groups...)
	}
	a.mu.RUnlock()

	seen := make(map[string]bool, len(baseGroups)+4)
	merged := make([]string, 0, len(baseGroups)+4)
	for _, g := range baseGroups {
		t := strings.TrimSpace(g)
		if t == "" {
			continue
		}
		lk := strings.ToLower(t)
		if !seen[lk] {
			seen[lk] = true
			merged = append(merged, t)
		}
	}

	// 2. Merge live PostgreSQL HA group memberships & Team Leader roles
	if eff, ok := a.fetchEffectiveGroups(u.Email); ok {
		for _, g := range eff.groups {
			t := strings.TrimSpace(g)
			if t == "" {
				continue
			}
			lk := strings.ToLower(t)
			if !seen[lk] {
				seen[lk] = true
				merged = append(merged, t)
			}
		}
		u.LeaderGroups = eff.leaderGroups
		u.Groups = merged
		if eff.effectiveRole != "" {
			u.EffectiveRole = eff.effectiveRole
		}
		if eff.copilotEnabled != nil {
			v := *eff.copilotEnabled
			u.CopilotEnabled = &v
		}
		if eff.isPlatformAdm || strings.EqualFold(u.EffectiveRole, "platform-admin") {
			u.Role = "admin"
			u.EffectiveRole = "platform-admin"
			tr := true
			u.CopilotEnabled = &tr
			return
		}
	} else {
		u.Groups = merged
	}
	u.Role = a.roleForGroups(u.Groups)
	if u.Role == "admin" {
		u.EffectiveRole = "platform-admin"
		tr := true
		u.CopilotEnabled = &tr
		return
	}
	if u.EffectiveRole == "" {
		if len(u.LeaderGroups) > 0 {
			u.EffectiveRole = "team-leader"
		} else {
			u.EffectiveRole = "developer"
		}
	}
}

type userMembershipInput struct {
	GroupID string `json:"group_id"`
	Role    string `json:"role"`
}

// pushUserMembershipsToLifecycle synchronizes a user's group assignments from /admin/users
// into che-lifecycle-controller's PostgreSQL HA group store.
func (a *authConfig) pushUserMembershipsToLifecycle(email string, groupsList []string, memberships []userMembershipInput) {
	base, client := a.lifecycleConfigSnapshot()
	if base == "" || strings.TrimSpace(email) == "" {
		return
	}
	payload, err := json.Marshal(map[string]any{
		"email":       email,
		"groups":      groupsList,
		"memberships": memberships,
	})
	if err != nil {
		return
	}
	if client == nil {
		client = &http.Client{Timeout: 2500 * time.Millisecond}
	}
	hdrs := map[string]string{
		"Content-Type":      "application/json",
		"X-Che-Role":        "admin",
		"X-Forwarded-Email": "system:che-console",
	}
	if tok := a.internalToken(); tok != "" {
		hdrs["X-Che-Internal-Token"] = tok
	}
	if resp, err := doLifecycleRequest(client, base, http.MethodPost, "/v1/groups/user-memberships", payload, hdrs); err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	invalidateEffectiveGroupsCache()
}

// pullGroupSnapshotToLocalAccounts synchronizes local users.json Groups slices after any
// group membership mutation (/api/lifecycle/v1/groups*) so removing a local user from a
// group immediately removes it from their local account record too.
func (a *authConfig) pullGroupSnapshotToLocalAccounts() {
	invalidateEffectiveGroupsCache()
	a.syncUsersStateFromLifecycle(true)
	base, client := a.lifecycleConfigSnapshot()
	if base == "" {
		return
	}
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Second}
	}
	hdrs := map[string]string{
		"X-Che-Role":        "admin",
		"X-Forwarded-Email": "system:che-console",
	}
	if tok := a.internalToken(); tok != "" {
		hdrs["X-Che-Internal-Token"] = tok
	}
	resp, err := doLifecycleRequest(client, base, http.MethodGet, "/v1/groups", nil, hdrs)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	var allGroups []struct {
		ID      string `json:"id"`
		Members []struct {
			Email string `json:"email"`
		} `json:"members"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512<<10)).Decode(&allGroups); err != nil {
		return
	}
	byUser := make(map[string][]string)
	for _, g := range allGroups {
		for _, m := range g.Members {
			ek := strings.ToLower(strings.TrimSpace(m.Email))
			if ek != "" {
				byUser[ek] = append(byUser[ek], g.ID)
			}
		}
	}

	a.mu.Lock()
	changed := false
	for ek, acc := range a.Accounts {
		// Only overwrite local account groups if the user has been enrolled in at least one group
		// OR previously belonged to a group managed in allGroups.
		knownGroups := make(map[string]bool, len(allGroups))
		for _, g := range allGroups {
			knownGroups[strings.ToLower(g.ID)] = true
		}
		var retainedExternal []string
		hadKnownGroup := false
		for _, oldG := range acc.Groups {
			if knownGroups[strings.ToLower(strings.TrimSpace(oldG))] {
				hadKnownGroup = true
			} else if strings.TrimSpace(oldG) != "" {
				retainedExternal = append(retainedExternal, strings.TrimSpace(oldG))
			}
		}
		live := byUser[ek]
		if len(live) > 0 || hadKnownGroup {
			next := append(retainedExternal, live...)
			sort.Strings(next)
			acc.Groups = next
			a.Accounts[ek] = acc
			changed = true
		}
	}
	if changed {
		a.persistUsersFileOnlyLocked()
	}
	a.mu.Unlock()
	if changed {
		a.pushUsersStateToLifecycle()
	}
	invalidateEffectiveGroupsCache()
}

// seedLocalAccountsIntoLifecycleGroups idempotently seeds initial local accounts into pkg/groups
// on startup so existing users appear immediately inside their assigned groups.
func (a *authConfig) seedLocalAccountsIntoLifecycleGroups() {
	a.mu.RLock()
	base := strings.TrimSpace(a.LifecycleURL)
	type item struct {
		email  string
		groups []string
	}
	items := make([]item, 0, len(a.Accounts))
	for _, acc := range a.Accounts {
		if len(acc.Groups) > 0 {
			items = append(items, item{email: acc.Email, groups: append([]string(nil), acc.Groups...)})
		}
	}
	a.mu.RUnlock()

	if base == "" || len(items) == 0 {
		return
	}
	client := &http.Client{Timeout: 2 * time.Second}
	hdrs := map[string]string{
		"Content-Type":      "application/json",
		"X-Che-Role":        "admin",
		"X-Forwarded-Email": "system:che-console",
	}
	if tok := a.internalToken(); tok != "" {
		hdrs["X-Che-Internal-Token"] = tok
	}
	for _, it := range items {
		body, _ := json.Marshal(map[string]any{
			"email":  it.email,
			"source": "local",
			"groups": it.groups,
		})
		if resp, err := doLifecycleRequest(client, base, http.MethodPost, "/v1/groups/sync", body, hdrs); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}
	invalidateEffectiveGroupsCache()
}

// handleDirectoryUsers serves GET /api/directory/users for Platform Admins and Team Leaders,
// returning a unified, secret-free user directory merging Local Accounts, SCIM 2.0 Users, and SSO Group Members.
func (a *authConfig) handleDirectoryUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	u, ok := a.currentUser(r)
	if !ok {
		http.Error(w, `{"error":"authentication required"}`, http.StatusUnauthorized)
		return
	}
	if u.Role != "admin" && len(u.LeaderGroups) == 0 {
		http.Error(w, `{"error":"forbidden: Platform Admin or Team Leader role required"}`, http.StatusForbidden)
		return
	}

	type dirUser struct {
		Email        string   `json:"email"`
		DisplayName  string   `json:"display_name"`
		Source       string   `json:"source"`
		Active       bool     `json:"active"`
		Role         string   `json:"role"`
		Groups       []string `json:"groups"`
		LeaderGroups []string `json:"leader_groups"`
	}
	usersByKey := make(map[string]*dirUser)
	ensureEntry := func(email, source string) *dirUser {
		clean := strings.TrimSpace(email)
		k := strings.ToLower(clean)
		if k == "" {
			return nil
		}
		if existing, exists := usersByKey[k]; exists {
			return existing
		}
		localPart := clean
		if idx := strings.Index(clean, "@"); idx > 0 {
			localPart = clean[:idx]
		}
		entry := &dirUser{
			Email:        clean,
			DisplayName:  localPart,
			Source:       source,
			Active:       true,
			Role:         "user",
			Groups:       []string{},
			LeaderGroups: []string{},
		}
		usersByKey[k] = entry
		return entry
	}
	addUnique := func(slice []string, val string) []string {
		v := strings.TrimSpace(val)
		if v == "" {
			return slice
		}
		for _, s := range slice {
			if strings.EqualFold(s, v) {
				return slice
			}
		}
		return append(slice, v)
	}

	// 1. Local accounts (sync across multi-replica che-console instances first)
	a.syncUsersStateFromLifecycle(true)
	a.mu.RLock()
	for _, acc := range a.Accounts {
		e := ensureEntry(acc.Email, "local")
		if e == nil {
			continue
		}
		e.Active = acc.Active
		for _, g := range acc.Groups {
			e.Groups = addUnique(e.Groups, g)
		}
	}
	a.mu.RUnlock()

	base, client := a.lifecycleConfigSnapshot()
	if base != "" {
		if client == nil {
			client = &http.Client{Timeout: 2 * time.Second}
		}
		hdrs := map[string]string{
			"X-Che-Role":        "admin",
			"X-Forwarded-Email": "system:che-console",
		}
		if tok := a.internalToken(); tok != "" {
			hdrs["X-Che-Internal-Token"] = tok
		}
		if scimTok := strings.TrimSpace(getenvOrEmpty("SCIM_BEARER_TOKEN")); scimTok != "" {
			scimHdrs := map[string]string{
				"Authorization": "Bearer " + scimTok,
			}
			if tok := a.internalToken(); tok != "" {
				scimHdrs["X-Che-Internal-Token"] = tok
			}
			if resp, err := doLifecycleRequest(client, base, http.MethodGet, "/scim/v2/Users", nil, scimHdrs); err == nil {
				if resp.StatusCode == http.StatusOK {
					var scimDoc struct {
						Resources []struct {
							UserName    string `json:"userName"`
							DisplayName string `json:"displayName"`
							Active      bool   `json:"active"`
						} `json:"Resources"`
					}
					if json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&scimDoc) == nil {
						for _, su := range scimDoc.Resources {
							e := ensureEntry(su.UserName, "scim")
							if e != nil {
								if strings.TrimSpace(su.DisplayName) != "" {
									e.DisplayName = strings.TrimSpace(su.DisplayName)
								}
								e.Active = su.Active
								if e.Source == "local" {
									e.Source = "local+scim"
								}
							}
						}
					}
				}
				_ = resp.Body.Close()
			}
		}

		// 3. Authoritative group memberships & Team Leader roles from pkg/groups
		if resp, err := doLifecycleRequest(client, base, http.MethodGet, "/v1/groups", nil, hdrs); err == nil {
			if resp.StatusCode == http.StatusOK {
				var grps []struct {
					ID      string `json:"id"`
					Source  string `json:"source"`
					Members []struct {
						Email  string `json:"email"`
						Role   string `json:"role"`
						Source string `json:"source"`
					} `json:"members"`
				}
				if json.NewDecoder(io.LimitReader(resp.Body, 512<<10)).Decode(&grps) == nil {
					for _, g := range grps {
						for _, m := range g.Members {
							src := m.Source
							if src == "" || src == "manual" || src == "admin" {
								src = g.Source
							}
							e := ensureEntry(m.Email, src)
							if e == nil {
								continue
							}
							e.Groups = addUnique(e.Groups, g.ID)
							if m.Role == "leader" {
								e.LeaderGroups = addUnique(e.LeaderGroups, g.ID)
							}
						}
					}
				}
			}
			_ = resp.Body.Close()
		}
	}

	out := make([]dirUser, 0, len(usersByKey))
	for _, e := range usersByKey {
		sort.Strings(e.Groups)
		sort.Strings(e.LeaderGroups)
		e.Role = a.roleForGroups(e.Groups)
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Email) < strings.ToLower(out[j].Email) })

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")
	_ = json.NewEncoder(w).Encode(out)
}

func getenvOrEmpty(k string) string {
	return strings.TrimSpace(envOr(k, ""))
}
