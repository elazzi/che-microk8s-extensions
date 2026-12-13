// SPDX-License-Identifier: EPL-2.0

package templates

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

// Preset defines a curated named parameter bundle (e.g. "standard-4cpu", "large-16cpu")
// optionally paired with Dell PowerStore CSI prebuild pool sizing.
type Preset struct {
	Name              string            `yaml:"name" json:"name"`
	Description       string            `yaml:"description,omitempty" json:"description,omitempty"`
	Default           bool              `yaml:"default,omitempty" json:"default,omitempty"`
	Parameters        map[string]string `yaml:"parameters" json:"parameters"`
	PrebuildInstances int               `yaml:"prebuild_instances,omitempty" json:"prebuild_instances,omitempty"`
}

// TemplateVersion represents an immutable versioned DevWorkspaceTemplate release
// with Entra ID group ACLs, Copilot policy, and curated Presets.
type TemplateVersion struct {
	TemplateName       string            `yaml:"template_name" json:"template_name"`
	Version            string            `yaml:"version" json:"version"`
	ContainerImage     string            `yaml:"container_image,omitempty" json:"container_image,omitempty"`
	PostStartScript    string            `yaml:"post_start_script,omitempty" json:"post_start_script,omitempty"`
	ChangeMessage      string            `yaml:"change_message,omitempty" json:"change_message,omitempty"`
	AllowedEntraGroups []string          `yaml:"allowed_entra_groups,omitempty" json:"allowed_entra_groups,omitempty"`
	CopilotPolicy      string            `yaml:"copilot_policy,omitempty" json:"copilot_policy,omitempty"`
	Presets            []Preset          `yaml:"presets,omitempty" json:"presets,omitempty"`
	DevfileVariables   map[string]string `yaml:"devfile_variables,omitempty" json:"devfile_variables,omitempty"`
	Active             bool              `yaml:"active" json:"active"`
	Archived           bool              `yaml:"archived" json:"archived"`
	CreatedAt          time.Time         `yaml:"created_at" json:"created_at"`
	CreatedBy          string            `yaml:"created_by,omitempty" json:"created_by,omitempty"`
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

type templatesSnapshot struct {
	Versions map[string]map[string]*TemplateVersion `json:"versions"`
	Active   map[string]string                      `json:"active"`
}

// Registry manages immutable DevWorkspaceTemplate versions, active promotion,
// preset resolution, and outdated-workspace checks.
type Registry struct {
	mu                sync.RWMutex
	versions          map[string]map[string]*TemplateVersion // templateName -> version -> record
	active            map[string]string                      // templateName -> active version
	allowedRegistries []string
	stateFile string
	persister KeyValuePersister
	lastRev   uint64
	lastSync  time.Time
	onChange  func()
	clock     func() time.Time
}

// SetOnChange registers an optional callback invoked after template mutations.
func (r *Registry) SetOnChange(fn func()) {
	r.mu.Lock()
	r.onChange = fn
	r.mu.Unlock()
}

// SetPersister attaches an HA Store (e.g. PostgresStore) using key "templates".
// If PostgreSQL already holds "templates", PostgreSQL is authoritative; if absent and local
// state was already loaded, local state is auto-migrated into PostgreSQL.
func (r *Registry) SetPersister(p KeyValuePersister) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.persister = p
	r.lastRev = 0
	r.lastSync = time.Time{}
	if p == nil {
		return nil
	}
	var snap templatesSnapshot
	if vp, isVP := p.(versionedKeyValuePersister); isVP {
		rev, ok, err := vp.LoadVersionedJSON("templates", &snap)
		if err != nil {
			return err
		}
		if ok {
			r.applySnapshotLocked(snap)
			r.lastRev = rev
			r.lastSync = time.Now()
			return nil
		}
	} else {
		ok, err := p.LoadJSON("templates", &snap)
		if err != nil {
			return err
		}
		if ok {
			r.applySnapshotLocked(snap)
			r.lastSync = time.Now()
			return nil
		}
	}
	if len(r.versions) > 0 || len(r.active) > 0 {
		_ = p.SaveJSON("templates", templatesSnapshot{Versions: r.versions, Active: r.active})
		if vp, isVP := p.(versionedKeyValuePersister); isVP {
			if rev, found, err := vp.PeekRevision("templates"); err == nil && found {
				r.lastRev = rev
				r.lastSync = time.Now()
			}
		}
	}
	return nil
}

func (r *Registry) applySnapshotLocked(snap templatesSnapshot) {
	if snap.Versions != nil {
		r.versions = snap.Versions
	} else {
		r.versions = make(map[string]map[string]*TemplateVersion)
	}
	if snap.Active != nil {
		r.active = snap.Active
	} else {
		r.active = make(map[string]string)
	}
}

// SetStateFile loads any persisted template versions from path and persists future mutations atomically.
// When an HA Persister is attached and already holds "templates", PostgreSQL remains authoritative.
func (r *Registry) SetStateFile(path string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stateFile = strings.TrimSpace(path)
	if r.persister != nil {
		if vp, isVP := r.persister.(versionedKeyValuePersister); isVP {
			if _, found, err := vp.PeekRevision("templates"); err == nil && found {
				return nil
			}
		} else {
			var existing map[string]any
			if ok, err := r.persister.LoadJSON("templates", &existing); err == nil && ok {
				return nil
			}
		}
	}
	if r.stateFile == "" {
		return nil
	}
	raw, err := os.ReadFile(r.stateFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var snap templatesSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return fmt.Errorf("decode templates state %q: %w", r.stateFile, err)
	}
	r.applySnapshotLocked(snap)
	if r.persister != nil {
		_ = r.persister.SaveJSON("templates", templatesSnapshot{Versions: r.versions, Active: r.active})
		if vp, isVP := r.persister.(versionedKeyValuePersister); isVP {
			if rev, found, err := vp.PeekRevision("templates"); err == nil && found {
				r.lastRev = rev
				r.lastSync = time.Now()
			}
		}
	}
	return nil
}

func (r *Registry) persistLocked() {
	snapshot := templatesSnapshot{
		Versions: r.versions,
		Active:   r.active,
	}
	if r.persister != nil {
		if cp, ok := r.persister.(casKeyValuePersister); ok {
			saved := false
			for attempt := 0; attempt < 5; attempt++ {
				newRev, err := cp.CompareAndSwapJSON("templates", r.lastRev, snapshot)
				if err == nil {
					r.lastRev = newRev
					r.lastSync = time.Now()
					saved = true
					break
				}
				var remote templatesSnapshot
				rev, found, loadErr := cp.LoadVersionedJSON("templates", &remote)
				if loadErr != nil {
					break
				}
				if found {
					for name, vers := range remote.Versions {
						if r.versions[name] == nil {
							r.versions[name] = make(map[string]*TemplateVersion, len(vers))
						}
						for ver, tv := range vers {
							if _, exists := r.versions[name][ver]; !exists && tv != nil {
								r.versions[name][ver] = tv
							}
						}
					}
					for name, act := range remote.Active {
						if _, exists := r.active[name]; !exists {
							r.active[name] = act
						}
					}
				}
				r.lastRev = rev
				snapshot = templatesSnapshot{Versions: r.versions, Active: r.active}
			}
			if !saved {
				_ = r.persister.SaveJSON("templates", snapshot)
				if rev, found, err := cp.PeekRevision("templates"); err == nil && found {
					r.lastRev = rev
					r.lastSync = time.Now()
				}
			}
		} else {
			_ = r.persister.SaveJSON("templates", snapshot)
			if vp, ok := r.persister.(versionedKeyValuePersister); ok {
				if rev, found, err := vp.PeekRevision("templates"); err == nil && found {
					r.lastRev = rev
					r.lastSync = time.Now()
				}
			}
		}
	}
	if r.onChange != nil {
		go r.onChange()
	}
	if r.stateFile == "" {
		return
	}
	if dir := filepath.Dir(r.stateFile); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o750)
	}
	raw, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return
	}
	tmp := r.stateFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o640) == nil {
		_ = os.Rename(tmp, r.stateFile)
	}
}

func (r *Registry) syncFromPersister(force bool) {
	r.mu.RLock()
	p := r.persister
	lastRev := r.lastRev
	recent := !force && !r.lastSync.IsZero() && time.Since(r.lastSync) < 120*time.Millisecond
	r.mu.RUnlock()
	if p == nil || recent {
		return
	}
	vp, ok := p.(versionedKeyValuePersister)
	if !ok {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.lastSync = time.Now()
		var snap templatesSnapshot
		if okLoad, err := p.LoadJSON("templates", &snap); err == nil && okLoad {
			r.applySnapshotLocked(snap)
		}
		return
	}
	rev, found, err := vp.PeekRevision("templates")
	if err != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lastSync = time.Now()
	if !found || (rev == r.lastRev && rev == lastRev) {
		return
	}
	var snap templatesSnapshot
	loadedRev, okLoad, lerr := vp.LoadVersionedJSON("templates", &snap)
	if lerr != nil || !okLoad {
		return
	}
	r.applySnapshotLocked(snap)
	r.lastRev = loadedRev
}

// NewRegistry creates an empty TemplateVersion Registry.
func NewRegistry(clock func() time.Time) *Registry {
	if clock == nil {
		clock = time.Now
	}
	return &Registry{
		versions: make(map[string]map[string]*TemplateVersion),
		active:   make(map[string]string),
		clock:    clock,
	}
}

// Publish registers a new immutable TemplateVersion. Publishing an already-existing
// (templateName, version) pair is rejected to preserve immutability.
// SetAllowedImageRegistries configures comma-separated approved OCI image prefixes.
// Empty string permits any container image.
func (r *Registry) SetAllowedImageRegistries(raw string) {
	var list []string
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			list = append(list, strings.ToLower(p))
		}
	}
	r.mu.Lock()
	r.allowedRegistries = list
	r.mu.Unlock()
}

func (r *Registry) checkImageAllowed(img string) error {
	img = strings.TrimSpace(img)
	r.mu.RLock()
	allowed := r.allowedRegistries
	r.mu.RUnlock()
	if img == "" || len(allowed) == 0 {
		return nil
	}
	lower := strings.ToLower(img)
	for _, prefix := range allowed {
		if strings.HasPrefix(lower, prefix) {
			return nil
		}
	}
	return fmt.Errorf("container image %q is blocked by allowed_image_registries policy %v", img, allowed)
}

func (r *Registry) Publish(tv TemplateVersion) (*TemplateVersion, error) {
	r.syncFromPersister(true)
	name := strings.TrimSpace(tv.TemplateName)
	ver := strings.TrimSpace(tv.Version)
	if name == "" || ver == "" {
		return nil, fmt.Errorf("template_name and version are required")
	}
	if err := r.checkImageAllowed(tv.ContainerImage); err != nil {
		return nil, err
	}
	tv.TemplateName = name
	tv.Version = ver
	if tv.CreatedAt.IsZero() {
		tv.CreatedAt = r.clock().UTC()
	}
	if tv.CopilotPolicy == "" {
		tv.CopilotPolicy = "group-required"
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.versions[name] == nil {
		r.versions[name] = make(map[string]*TemplateVersion)
	}
	if _, exists := r.versions[name][ver]; exists {
		return nil, fmt.Errorf("template %q version %q is immutable and already exists", name, ver)
	}

	copyTV := cloneTV(tv)
	if copyTV.Active || r.active[name] == "" {
		if prev := r.active[name]; prev != "" && r.versions[name][prev] != nil {
			r.versions[name][prev].Active = false
		}
		copyTV.Active = true
		r.active[name] = ver
	}
	r.versions[name][ver] = &copyTV
	r.persistLocked()
	out := cloneTV(copyTV)
	return &out, nil
}

// Promote switches the active version pointer for templateName to an existing non-archived version.
func (r *Registry) Promote(templateName, version string) (*TemplateVersion, error) {
	r.syncFromPersister(true)
	r.mu.Lock()
	defer r.mu.Unlock()

	vers := r.versions[templateName]
	if vers == nil || vers[version] == nil {
		return nil, fmt.Errorf("template %q version %q not found", templateName, version)
	}
	if vers[version].Archived {
		return nil, fmt.Errorf("cannot promote archived version %q of template %q", version, templateName)
	}
	if prev := r.active[templateName]; prev != "" && vers[prev] != nil {
		vers[prev].Active = false
	}
	vers[version].Active = true
	r.active[templateName] = version
	r.persistLocked()
	out := cloneTV(*vers[version])
	return &out, nil
}

// UpdateAllowedGroups mutates AllowedEntraGroups on the active TemplateVersion in-place
// and persists the change across HA replicas (allowing dynamic group ACL updates without
// breaking version immutability).
func (r *Registry) UpdateAllowedGroups(templateName string, groups []string) error {
	r.syncFromPersister(true)
	target := strings.TrimSpace(templateName)
	if target == "" {
		return fmt.Errorf("template_name is required")
	}

	var cleaned []string
	seen := make(map[string]struct{}, len(groups))
	for _, g := range groups {
		t := strings.TrimSpace(g)
		if t == "" {
			continue
		}
		k := strings.ToLower(t)
		if _, dup := seen[k]; !dup {
			seen[k] = struct{}{}
			cleaned = append(cleaned, t)
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	actualName := target
	ver, ok := r.active[actualName]
	if !ok || ver == "" {
		for k, v := range r.active {
			if strings.EqualFold(k, target) && v != "" {
				actualName = k
				ver = v
				ok = true
				break
			}
		}
	}
	if !ok || ver == "" || r.versions[actualName] == nil || r.versions[actualName][ver] == nil {
		return fmt.Errorf("active template %q not found", target)
	}

	r.versions[actualName][ver].AllowedEntraGroups = cleaned
	r.persistLocked()
	return nil
}

// Delete removes a template and all of its versions from the registry and persists the deletion.
func (r *Registry) Delete(templateName string) error {
	r.syncFromPersister(true)
	target := strings.TrimSpace(templateName)
	if target == "" {
		return fmt.Errorf("template_name is required")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	actualName := target
	_, hasVer := r.versions[actualName]
	_, hasAct := r.active[actualName]
	if !hasVer && !hasAct {
		for k := range r.versions {
			if strings.EqualFold(k, target) {
				actualName = k
				hasVer = true
				break
			}
		}
	}
	if !hasVer && !hasAct {
		return fmt.Errorf("template %q not found", target)
	}
	delete(r.versions, actualName)
	delete(r.active, actualName)
	r.persistLocked()
	return nil
}

// Active returns the currently promoted active version for templateName.
func (r *Registry) Active(templateName string) (*TemplateVersion, bool) {
	r.syncFromPersister(false)
	r.mu.RLock()
	defer r.mu.RUnlock()
	ver := r.active[templateName]
	if ver == "" {
		return nil, false
	}
	tv := r.versions[templateName][ver]
	if tv == nil {
		return nil, false
	}
	out := cloneTV(*tv)
	return &out, true
}

// IsWorkspaceOutdated returns true when a workspace's pinned version lags behind the active version.
func (r *Registry) IsWorkspaceOutdated(templateName, pinnedVersion string) (bool, string) {
	activeTV, ok := r.Active(templateName)
	if !ok {
		return false, ""
	}
	return pinnedVersion != activeTV.Version, activeTV.Version
}

// ResolvePresetParams merges a template version's default/named preset parameters with caller overrides.
func (r *Registry) ResolvePresetParams(templateName, version, presetName string, overrides map[string]string) (map[string]string, error) {
	r.syncFromPersister(false)
	r.mu.RLock()
	vers := r.versions[templateName]
	var tv *TemplateVersion
	if vers != nil {
		if version == "" {
			version = r.active[templateName]
		}
		tv = vers[version]
	}
	r.mu.RUnlock()

	if tv == nil {
		return nil, fmt.Errorf("template %q version %q not found", templateName, version)
	}

	resolved := make(map[string]string)
	for k, v := range tv.DevfileVariables {
		resolved[k] = v
	}

	var chosen *Preset
	for i := range tv.Presets {
		if presetName != "" && tv.Presets[i].Name == presetName {
			chosen = &tv.Presets[i]
			break
		}
		if presetName == "" && tv.Presets[i].Default {
			chosen = &tv.Presets[i]
		}
	}
	if presetName != "" && chosen == nil {
		return nil, fmt.Errorf("preset %q not found in template %q@%s", presetName, templateName, tv.Version)
	}
	if chosen != nil {
		for k, v := range chosen.Parameters {
			resolved[k] = v
		}
	}
	for k, v := range overrides {
		resolved[k] = v
	}
	return resolved, nil
}

// ListVersions returns all versions for a template sorted by creation timestamp ascending.
func (r *Registry) ListVersions(templateName string) []TemplateVersion {
	r.syncFromPersister(false)
	r.mu.RLock()
	defer r.mu.RUnlock()
	vers := r.versions[templateName]
	out := make([]TemplateVersion, 0, len(vers))
	for _, tv := range vers {
		out = append(out, cloneTV(*tv))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].Version < out[j].Version
	})
	return out
}

// ListTemplates returns the currently active version for every registered template sorted by name.
func (r *Registry) ListTemplates() []TemplateVersion {
	r.syncFromPersister(false)
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]TemplateVersion, 0, len(r.active))
	for name, ver := range r.active {
		if tv := r.versions[name][ver]; tv != nil {
			out = append(out, cloneTV(*tv))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TemplateName < out[j].TemplateName })
	return out
}

// HTTPHandler serves GET/DELETE /v1/templates, POST /v1/templates/publish, POST /v1/templates/promote,
// and GET /v1/templates/versions?name=<tpl>.
func (r *Registry) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	handleDelete := func(w http.ResponseWriter, name string) {
		name = strings.TrimSpace(name)
		if name == "" {
			http.Error(w, "name query parameter is required", http.StatusBadRequest)
			return
		}
		if err := r.Delete(name); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "deleted", "name": name})
	}

	mux.HandleFunc("/v1/templates", func(w http.ResponseWriter, req *http.Request) {
		switch req.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(r.ListTemplates())
		case http.MethodDelete:
			name := strings.TrimSpace(req.URL.Query().Get("name"))
			if name == "" {
				name = strings.TrimSpace(req.URL.Query().Get("template_name"))
			}
			handleDelete(w, name)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/v1/templates/publish", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		req.Body = http.MaxBytesReader(w, req.Body, 1<<20)
		var tv TemplateVersion
		if err := json.NewDecoder(req.Body).Decode(&tv); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		out, err := r.Publish(tv)
		if err != nil {
			status := http.StatusConflict
			if strings.Contains(err.Error(), "are required") {
				status = http.StatusBadRequest
			}
			http.Error(w, err.Error(), status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("/v1/templates/promote", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		req.Body = http.MaxBytesReader(w, req.Body, 256<<10)
		var body struct {
			TemplateName string `json:"template_name"`
			Version      string `json:"version"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		out, err := r.Promote(body.TemplateName, body.Version)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("/v1/templates/versions", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimSpace(req.URL.Query().Get("name"))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(r.ListVersions(name))
	})
	mux.HandleFunc("/v1/templates/", func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodDelete {
			name := strings.TrimPrefix(req.URL.Path, "/v1/templates/")
			handleDelete(w, name)
			return
		}
		http.NotFound(w, req)
	})
	return mux
}

func cloneTV(in TemplateVersion) TemplateVersion {
	out := in
	if in.AllowedEntraGroups != nil {
		out.AllowedEntraGroups = append([]string(nil), in.AllowedEntraGroups...)
	}
	if in.DevfileVariables != nil {
		out.DevfileVariables = make(map[string]string, len(in.DevfileVariables))
		for k, v := range in.DevfileVariables {
			out.DevfileVariables[k] = v
		}
	}
	if in.Presets != nil {
		out.Presets = make([]Preset, len(in.Presets))
		for i, p := range in.Presets {
			cp := p
			if p.Parameters != nil {
				cp.Parameters = make(map[string]string, len(p.Parameters))
				for k, v := range p.Parameters {
					cp.Parameters[k] = v
				}
			}
			out.Presets[i] = cp
		}
	}
	return out
}
