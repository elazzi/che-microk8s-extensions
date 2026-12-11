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

// Registry manages immutable DevWorkspaceTemplate versions, active promotion,
// preset resolution, and outdated-workspace checks.
type Registry struct {
	mu        sync.RWMutex
	versions  map[string]map[string]*TemplateVersion // templateName -> version -> record
	active    map[string]string                      // templateName -> active version
	stateFile string
	clock     func() time.Time
}

// SetStateFile loads any persisted template versions from path and persists future mutations atomically.
func (r *Registry) SetStateFile(path string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stateFile = strings.TrimSpace(path)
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
	var snap struct {
		Versions map[string]map[string]*TemplateVersion `json:"versions"`
		Active   map[string]string                      `json:"active"`
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		return fmt.Errorf("decode templates state %q: %w", r.stateFile, err)
	}
	if snap.Versions != nil {
		r.versions = snap.Versions
	}
	if snap.Active != nil {
		r.active = snap.Active
	}
	return nil
}

func (r *Registry) persistLocked() {
	if r.stateFile == "" {
		return
	}
	if dir := filepath.Dir(r.stateFile); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o750)
	}
	raw, err := json.MarshalIndent(map[string]any{
		"versions": r.versions,
		"active":   r.active,
	}, "", "  ")
	if err != nil {
		return
	}
	tmp := r.stateFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o640) == nil {
		_ = os.Rename(tmp, r.stateFile)
	}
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
func (r *Registry) Publish(tv TemplateVersion) (*TemplateVersion, error) {
	name := strings.TrimSpace(tv.TemplateName)
	ver := strings.TrimSpace(tv.Version)
	if name == "" || ver == "" {
		return nil, fmt.Errorf("template_name and version are required")
	}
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

// Active returns the currently promoted active version for templateName.
func (r *Registry) Active(templateName string) (*TemplateVersion, bool) {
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

// HTTPHandler serves /v1/templates, /v1/templates/publish, /v1/templates/promote, and /v1/templates/versions?name=<tpl>.
func (r *Registry) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/templates", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(r.ListTemplates())
	})
	mux.HandleFunc("/v1/templates/publish", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var tv TemplateVersion
		if err := json.NewDecoder(req.Body).Decode(&tv); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		out, err := r.Publish(tv)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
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
		name := strings.TrimSpace(req.URL.Query().Get("name"))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(r.ListVersions(name))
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
