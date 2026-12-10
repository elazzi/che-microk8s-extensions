// SPDX-License-Identifier: EPL-2.0

package policy

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"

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
	if len(cfg.ForbiddenEnvVars) == 0 {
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

// ConfigStore holds a hot-reloadable PolicyConfig protected by an RWMutex.
type ConfigStore struct {
	mu   sync.RWMutex
	cfg  *PolicyConfig
	path string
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

// Reload reloads the PolicyConfig from disk if initialized via NewFileConfigStore.
func (s *ConfigStore) Reload() error {
	if s.path == "" {
		return nil
	}
	cfg, err := LoadConfigFile(s.path)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	return nil
}
