// SPDX-License-Identifier: EPL-2.0

package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	// DefaultNoProxy is injected alongside HTTP_PROXY/HTTPS_PROXY when Copilot egress proxy is enabled.
	DefaultNoProxy = "localhost,127.0.0.1,.svc,.cluster.local"
)

// ParseConfigYAML parses and validates a YAML PolicyConfig document.
func ParseConfigYAML(data []byte) (*PolicyConfig, error) {
	var cfg PolicyConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse policy yaml: %w", err)
	}
	if err := NormalizeAndValidateConfig(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// LoadConfigFile reads, parses, and validates a YAML PolicyConfig from disk.
func LoadConfigFile(path string) (*PolicyConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy config %q: %w", path, err)
	}
	return ParseConfigYAML(raw)
}

// NormalizeAndValidateConfig applies safe enterprise defaults and validates
// all template rules and typed parameter schemas.
func NormalizeAndValidateConfig(cfg *PolicyConfig) error {
	if cfg == nil {
		return fmt.Errorf("policy config must not be nil")
	}
	if strings.TrimSpace(cfg.TemplateAnnotationKey) == "" {
		cfg.TemplateAnnotationKey = AnnotationTemplateName
	}
	if strings.TrimSpace(cfg.NoProxy) == "" {
		cfg.NoProxy = DefaultNoProxy
	}
	if cfg.BlockThirdPartyAI != nil && !*cfg.BlockThirdPartyAI {
		cfg.ForbiddenEnvVars = nil
	} else if len(cfg.ForbiddenEnvVars) == 0 {
		cfg.ForbiddenEnvVars = append([]string(nil), DefaultForbiddenBYOAIEnvVars...)
	}
	if cfg.Templates == nil {
		cfg.Templates = make(map[string]TemplateRule)
	}

	for tmplName, rule := range cfg.Templates {
		policyVal := strings.ToLower(strings.TrimSpace(rule.CopilotPolicy))
		switch policyVal {
		case "", "allowed", "denied", "group-required":
			if policyVal == "" {
				rule.CopilotPolicy = "group-required"
			} else {
				rule.CopilotPolicy = policyVal
			}
		default:
			return fmt.Errorf("template %q has invalid copilotPolicy %q (expected allowed|denied|group-required)", tmplName, rule.CopilotPolicy)
		}

		for paramName, schema := range rule.Parameters {
			pType := strings.ToLower(strings.TrimSpace(schema.Type))
			switch pType {
			case "", "string":
				schema.Type = "string"
			case "number", "bool":
				schema.Type = pType
			default:
				return fmt.Errorf("template %q parameter %q has invalid type %q (expected string|number|bool)", tmplName, paramName, schema.Type)
			}

			if schema.Min != nil && schema.Max != nil && *schema.Min > *schema.Max {
				return fmt.Errorf("template %q parameter %q has min (%v) > max (%v)", tmplName, paramName, *schema.Min, *schema.Max)
			}

			if schema.Regex != "" {
				re, err := regexp.Compile(schema.Regex)
				if err != nil {
					return fmt.Errorf("template %q parameter %q has invalid regex %q: %w", tmplName, paramName, schema.Regex, err)
				}
				schema.compiledRegex = re
			}
			rule.Parameters[paramName] = schema
		}
		cfg.Templates[tmplName] = rule
	}
	return nil
}

// RuntimeTemplateSpec describes an active catalog template returned by GET /v1/internal/runtime-policy.
type RuntimeTemplateSpec struct {
	TemplateName       string                     `json:"template_name"`
	Version            string                     `json:"version,omitempty"`
	AllowedEntraGroups []string                   `json:"allowed_entra_groups,omitempty"`
	CopilotPolicy      string                     `json:"copilot_policy,omitempty"`
	Parameters         map[string]ParameterSchema `json:"parameters,omitempty"`
}

// RuntimeDeploymentSettings mirrors the AI/Copilot, Admission, and SSH governance fields of enterprise.DeploymentSettings.
type RuntimeDeploymentSettings struct {
	CopilotEnterpriseHost  string `json:"copilot_enterprise_host,omitempty"`
	BlockThirdPartyAI      *bool  `json:"block_third_party_ai,omitempty"`
	RequireCatalogTemplate *bool  `json:"require_catalog_template,omitempty"`
	SSHCertTTL             string `json:"ssh_cert_ttl,omitempty"`
	RoutableIPv4CIDR       string `json:"routable_ipv4_cidr,omitempty"`
	SSHRelayDefault        *bool  `json:"ssh_relay_default,omitempty"`
}

// RuntimePolicySnapshot models the JSON payload returned by GET /v1/internal/runtime-policy.
type RuntimePolicySnapshot struct {
	Templates              []RuntimeTemplateSpec      `json:"templates,omitempty"`
	TemplateRules          map[string]TemplateRule    `json:"template_rules,omitempty"`
	CopilotGroups          []string                   `json:"copilot_groups,omitempty"`
	CopilotEntraGroups     []string                   `json:"copilot_entra_groups,omitempty"`
	BlockThirdPartyAI      *bool                      `json:"block_third_party_ai,omitempty"`
	RequireCatalogTemplate *bool                      `json:"require_catalog_template,omitempty"`
	CopilotEnterpriseHost  string                     `json:"copilot_enterprise_host,omitempty"`
	SSHCertTTL             string                     `json:"ssh_cert_ttl,omitempty"`
	RoutableIPv4CIDR       string                     `json:"routable_ipv4_cidr,omitempty"`
	SSHRelayDefault        *bool                      `json:"ssh_relay_default,omitempty"`
	DeploymentSettings     *RuntimeDeploymentSettings `json:"deployment_settings,omitempty"`
}

// ConfigStore holds a hot-reloadable PolicyConfig protected by an RWMutex.
type ConfigStore struct {
	mu              sync.RWMutex
	cfg             *PolicyConfig
	path            string
	lastRuntimeSnap *RuntimePolicySnapshot
}

// NewConfigStore wraps an already-validated PolicyConfig.
func NewConfigStore(cfg *PolicyConfig) (*ConfigStore, error) {
	if err := NormalizeAndValidateConfig(cfg); err != nil {
		return nil, err
	}
	return &ConfigStore{cfg: cfg}, nil
}

// NewFileConfigStore loads a PolicyConfig from path and enables Reload().
func NewFileConfigStore(path string) (*ConfigStore, error) {
	cfg, err := LoadConfigFile(path)
	if err != nil {
		return nil, err
	}
	return &ConfigStore{cfg: cfg, path: path}, nil
}

// Get returns the currently active PolicyConfig.
func (s *ConfigStore) Get() *PolicyConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

// Set atomically replaces the active PolicyConfig after validation.
func (s *ConfigStore) Set(cfg *PolicyConfig) error {
	if err := NormalizeAndValidateConfig(cfg); err != nil {
		return err
	}
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	return nil
}

// Reload reloads the PolicyConfig from disk if initialized via NewFileConfigStore,
// preserving any active control-plane RuntimePolicySnapshot overlay.
func (s *ConfigStore) Reload() error {
	if s.path == "" {
		return nil
	}
	cfg, err := LoadConfigFile(s.path)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.lastRuntimeSnap != nil {
		if merged, mErr := buildMergedPolicyConfig(cfg, *s.lastRuntimeSnap); mErr == nil {
			cfg = merged
		}
	}
	s.cfg = cfg
	s.mu.Unlock()
	return nil
}

func clonePolicyConfig(src *PolicyConfig) *PolicyConfig {
	if src == nil {
		return &PolicyConfig{Templates: make(map[string]TemplateRule)}
	}
	cp := *src
	cp.CopilotEntraGroups = append([]string(nil), src.CopilotEntraGroups...)
	cp.ForbiddenEnvVars = append([]string(nil), src.ForbiddenEnvVars...)
	if src.BlockThirdPartyAI != nil {
		v := *src.BlockThirdPartyAI
		cp.BlockThirdPartyAI = &v
	}
	cp.Templates = make(map[string]TemplateRule, len(src.Templates))
	for k, r := range src.Templates {
		rcp := TemplateRule{
			AllowedEntraGroups: append([]string(nil), r.AllowedEntraGroups...),
			CopilotPolicy:      r.CopilotPolicy,
		}
		if r.Parameters != nil {
			rcp.Parameters = make(map[string]ParameterSchema, len(r.Parameters))
			for pk, pv := range r.Parameters {
				pcp := pv
				pcp.Options = append([]string(nil), pv.Options...)
				rcp.Parameters[pk] = pcp
			}
		}
		cp.Templates[k] = rcp
	}
	return &cp
}

func buildMergedPolicyConfig(base *PolicyConfig, snap RuntimePolicySnapshot) (*PolicyConfig, error) {
	next := clonePolicyConfig(base)

	if len(snap.Templates) > 0 || len(snap.TemplateRules) > 0 {
		nextTpls := make(map[string]TemplateRule, len(snap.Templates)+len(snap.TemplateRules))
		for _, t := range snap.Templates {
			name := strings.TrimSpace(t.TemplateName)
			if name == "" {
				continue
			}
			params := t.Parameters
			if len(params) == 0 {
				if prev, ok := next.Templates[name]; ok && len(prev.Parameters) > 0 {
					params = prev.Parameters
				}
			}
			nextTpls[name] = TemplateRule{
				AllowedEntraGroups: append([]string(nil), t.AllowedEntraGroups...),
				CopilotPolicy:      t.CopilotPolicy,
				Parameters:         params,
			}
		}
		for name, rule := range snap.TemplateRules {
			trimmed := strings.TrimSpace(name)
			if trimmed == "" {
				continue
			}
			params := rule.Parameters
			if len(params) == 0 {
				if prev, ok := next.Templates[trimmed]; ok && len(prev.Parameters) > 0 {
					params = prev.Parameters
				}
			}
			nextTpls[trimmed] = TemplateRule{
				AllowedEntraGroups: append([]string(nil), rule.AllowedEntraGroups...),
				CopilotPolicy:      rule.CopilotPolicy,
				Parameters:         params,
			}
		}
		next.Templates = nextTpls
	}

	rawGroups := snap.CopilotGroups
	if len(rawGroups) == 0 {
		rawGroups = snap.CopilotEntraGroups
	}
	if len(rawGroups) > 0 {
		seen := make(map[string]struct{}, len(rawGroups))
		cleaned := make([]string, 0, len(rawGroups))
		for _, g := range rawGroups {
			t := strings.TrimSpace(g)
			if t == "" {
				continue
			}
			norm := strings.ToLower(strings.TrimPrefix(t, EntraGroupPrefix))
			if _, dup := seen[norm]; !dup {
				seen[norm] = struct{}{}
				cleaned = append(cleaned, t)
			}
		}
		next.CopilotEntraGroups = cleaned
	}

	var blockAI *bool
	if snap.BlockThirdPartyAI != nil {
		blockAI = snap.BlockThirdPartyAI
	} else if snap.DeploymentSettings != nil && snap.DeploymentSettings.BlockThirdPartyAI != nil {
		blockAI = snap.DeploymentSettings.BlockThirdPartyAI
	}
	if blockAI != nil {
		v := *blockAI
		next.BlockThirdPartyAI = &v
		if !v {
			next.ForbiddenEnvVars = nil
		} else if len(next.ForbiddenEnvVars) == 0 {
			next.ForbiddenEnvVars = append([]string(nil), DefaultForbiddenBYOAIEnvVars...)
		}
	}

	if err := NormalizeAndValidateConfig(next); err != nil {
		return nil, err
	}
	return next, nil
}

// ApplyRuntimePolicy atomically updates the active PolicyConfig with UI-published templates,
// Copilot group ACLs, and block_third_party_ai governance from che-lifecycle-controller.
func (s *ConfigStore) ApplyRuntimePolicy(snap RuntimePolicySnapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next, err := buildMergedPolicyConfig(s.cfg, snap)
	if err != nil {
		return err
	}
	snapCopy := snap
	if snap.DeploymentSettings != nil {
		ds := *snap.DeploymentSettings
		snapCopy.DeploymentSettings = &ds
	}
	s.lastRuntimeSnap = &snapCopy
	s.cfg = next
	return nil
}

func decodeRuntimePolicySnapshotJSON(raw []byte) (RuntimePolicySnapshot, error) {
	var snap RuntimePolicySnapshot
	if err := json.Unmarshal(raw, &snap); err == nil {
		return snap, nil
	}
	// Tolerate "templates" encoded as a JSON object map[string]TemplateRule rather than []RuntimeTemplateSpec.
	var alt struct {
		Templates             map[string]TemplateRule    `json:"templates"`
		CopilotGroups         []string                   `json:"copilot_groups,omitempty"`
		CopilotEntraGroups    []string                   `json:"copilot_entra_groups,omitempty"`
		BlockThirdPartyAI     *bool                      `json:"block_third_party_ai,omitempty"`
		CopilotEnterpriseHost string                     `json:"copilot_enterprise_host,omitempty"`
		SSHCertTTL            string                     `json:"ssh_cert_ttl,omitempty"`
		RoutableIPv4CIDR      string                     `json:"routable_ipv4_cidr,omitempty"`
		SSHRelayDefault       *bool                      `json:"ssh_relay_default,omitempty"`
		DeploymentSettings    *RuntimeDeploymentSettings `json:"deployment_settings,omitempty"`
	}
	if err := json.Unmarshal(raw, &alt); err != nil {
		return RuntimePolicySnapshot{}, err
	}
	return RuntimePolicySnapshot{
		TemplateRules:         alt.Templates,
		CopilotGroups:         alt.CopilotGroups,
		CopilotEntraGroups:    alt.CopilotEntraGroups,
		BlockThirdPartyAI:     alt.BlockThirdPartyAI,
		CopilotEnterpriseHost: alt.CopilotEnterpriseHost,
		SSHCertTTL:            alt.SSHCertTTL,
		RoutableIPv4CIDR:      alt.RoutableIPv4CIDR,
		SSHRelayDefault:       alt.SSHRelayDefault,
		DeploymentSettings:    alt.DeploymentSettings,
	}, nil
}

// SyncControlPlaneOnce fetches GET /v1/internal/runtime-policy from che-lifecycle-controller
// using X-Che-Internal-Token and applies it via ApplyRuntimePolicy.
func (s *ConfigStore) SyncControlPlaneOnce(ctx context.Context, lifecycleURL, internalToken string) error {
	base := strings.TrimRight(strings.TrimSpace(lifecycleURL), "/")
	if base == "" {
		return nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, base+"/v1/internal/runtime-policy", nil)
	if err != nil {
		return err
	}
	if tok := strings.TrimSpace(internalToken); tok != "" {
		req.Header.Set("X-Che-Internal-Token", tok)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET /v1/internal/runtime-policy returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	snap, err := decodeRuntimePolicySnapshotJSON(body)
	if err != nil {
		return fmt.Errorf("decode runtime policy snapshot: %w", err)
	}
	return s.ApplyRuntimePolicy(snap)
}

// StartControlPlaneSync polls GET /v1/internal/runtime-policy on che-lifecycle-controller
// in the background until ctx is canceled, hot-applying UI-published templates and AI policies.
func (s *ConfigStore) StartControlPlaneSync(ctx context.Context, lifecycleURL, internalToken string, interval time.Duration) {
	base := strings.TrimRight(strings.TrimSpace(lifecycleURL), "/")
	if base == "" {
		return
	}
	if interval <= 0 {
		interval = 15 * time.Second
	}
	go func() {
		_ = s.SyncControlPlaneOnce(ctx, base, internalToken)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = s.SyncControlPlaneOnce(ctx, base, internalToken)
			}
		}
	}()
}
