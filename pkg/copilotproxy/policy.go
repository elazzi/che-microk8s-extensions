// SPDX-License-Identifier: EPL-2.0

package copilotproxy

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path"
	"strings"

	"go.yaml.in/yaml/v3"
)

// DefaultCopilotAllowedHosts are the standard GitHub Copilot Enterprise service endpoints.
var DefaultCopilotAllowedHosts = []string{
	"api.githubcopilot.com",
	"copilot-proxy.githubusercontent.com",
	"copilot-telemetry.githubusercontent.com",
}

// DefaultDeniedAIHosts enumerates third-party LLM / generative AI endpoints that are
// explicitly blocked under GitHub Copilot Enterprise-only governance.
var DefaultDeniedAIHosts = []string{
	"api.openai.com",
	"*.openai.com",
	"*.openai.azure.com",
	"api.anthropic.com",
	"*.anthropic.com",
	"generativelanguage.googleapis.com",
	"aiplatform.googleapis.com",
	"api.mistral.ai",
	"api.deepseek.com",
	"bedrock-runtime.*.amazonaws.com",
	"huggingface.co",
	"*.huggingface.co",
	"api.cohere.ai",
	"api.cohere.com",
	"api.groq.com",
	"openrouter.ai",
}

// Config configures the L7 GitHub Copilot Enterprise-only egress proxy policy.
type Config struct {
	// AllowedHosts overrides the base Copilot allowlist if non-empty.
	// Defaults to DefaultCopilotAllowedHosts when omitted.
	AllowedHosts []string `yaml:"allowedHosts" json:"allowedHosts"`
	// EnterpriseDomains specifies GitHub Enterprise Cloud Data Residency domains
	// (e.g. "contoso.ghe.com"), automatically allowing the apex and standard Copilot
	// subdomains (api.<d>, copilot-api.<d>, copilot-proxy.<d>, copilot-telemetry.<d>).
	EnterpriseDomains []string `yaml:"enterpriseDomains" json:"enterpriseDomains"`
	// ExtraAllowedHosts appends additional approved hostnames or wildcard patterns.
	ExtraAllowedHosts []string `yaml:"extraAllowedHosts" json:"extraAllowedHosts"`
	// EnterpriseDomainOnly forces strict enterprise-only mode and blocks personal github.com.
	EnterpriseDomainOnly bool `yaml:"enterpriseDomainOnly" json:"enterpriseDomainOnly"`
	// AllowPublicGitHubCom optionally permits github.com and api.github.com.
	// Defaults to false when EnterpriseDomains is configured or EnterpriseDomainOnly is true.
	AllowPublicGitHubCom bool `yaml:"allowPublicGitHubCom" json:"allowPublicGitHubCom"`
	// DeniedHosts appends additional explicitly denied host patterns on top of DefaultDeniedAIHosts.
	DeniedHosts []string `yaml:"deniedHosts" json:"deniedHosts"`
	// AllowedPorts restricts CONNECT target ports (defaults to [443]).
	AllowedPorts []int `yaml:"allowedPorts" json:"allowedPorts"`
	// AllowLoopbackDial is a test-only flag permitting resolved 127.0.0.1/::1 dials
	// for local httptest.Server unit/scalebench tests (always false in production).
	AllowLoopbackDial bool `yaml:"allowLoopbackDial,omitempty" json:"allowLoopbackDial,omitempty"`
}

// Policy enforces default-deny L7 host/port checks for GitHub Copilot Enterprise egress.
type Policy struct {
	cfg           Config
	allowPatterns []string
	denyPatterns  []string
	allowedPorts  map[int]struct{}
	blockPublicGH bool
}

// AllowLoopbackDial reports whether test-only loopback dialing is enabled on this policy.
func (p *Policy) AllowLoopbackDial() bool {
	if p == nil {
		return false
	}
	return p.cfg.AllowLoopbackDial
}

// ParseConfigYAML parses a YAML Config document.
func ParseConfigYAML(data []byte) (Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse copilot proxy config yaml: %w", err)
	}
	return cfg, nil
}

// LoadConfigFile reads and parses a YAML Config file from disk.
func LoadConfigFile(filePath string) (Config, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return Config{}, fmt.Errorf("read copilot proxy config %q: %w", filePath, err)
	}
	return ParseConfigYAML(raw)
}

func isRawIPLiteral(host string) bool {
	if host == "" {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	return net.ParseIP(host) != nil
}

// NewPolicy compiles a Config into an enforceable default-deny Policy.
func NewPolicy(cfg Config) *Policy {
	p := &Policy{
		cfg:          cfg,
		allowedPorts: make(map[int]struct{}),
	}

	ports := cfg.AllowedPorts
	if len(ports) == 0 {
		ports = []int{443}
	}
	for _, port := range ports {
		if port > 0 && port <= 65535 {
			p.allowedPorts[port] = struct{}{}
		}
	}

	seenDeny := make(map[string]struct{})
	for _, h := range append(append([]string(nil), DefaultDeniedAIHosts...), cfg.DeniedHosts...) {
		norm := normalizeHost(h)
		if norm == "" {
			continue
		}
		if _, ok := seenDeny[norm]; !ok {
			seenDeny[norm] = struct{}{}
			p.denyPatterns = append(p.denyPatterns, norm)
		}
	}

	if cfg.EnterpriseDomainOnly {
		p.blockPublicGH = true
	} else if len(cfg.EnterpriseDomains) > 0 && !cfg.AllowPublicGitHubCom {
		p.blockPublicGH = true
	} else if !cfg.AllowPublicGitHubCom {
		p.blockPublicGH = true
	}

	seenAllow := make(map[string]struct{})
	addAllow := func(host string) {
		norm := normalizeHost(host)
		if norm == "" || isRawIPLiteral(norm) {
			return
		}
		if _, ok := seenAllow[norm]; !ok {
			seenAllow[norm] = struct{}{}
			p.allowPatterns = append(p.allowPatterns, norm)
		}
	}

	baseAllowed := cfg.AllowedHosts
	if len(baseAllowed) == 0 {
		baseAllowed = DefaultCopilotAllowedHosts
	}
	for _, h := range baseAllowed {
		addAllow(h)
	}

	for _, domain := range cfg.EnterpriseDomains {
		d := normalizeHost(domain)
		if d == "" || isRawIPLiteral(d) {
			continue
		}
		addAllow(d)
		addAllow("api." + d)
		addAllow("copilot-api." + d)
		addAllow("copilot-proxy." + d)
		addAllow("copilot-telemetry." + d)
	}

	if !p.blockPublicGH {
		addAllow("github.com")
		addAllow("api.github.com")
	}

	for _, extra := range cfg.ExtraAllowedHosts {
		addAllow(extra)
	}

	return p
}

// Evaluate checks whether egress to host:port is permitted under the Copilot Enterprise policy.
func (p *Policy) Evaluate(rawHost string, port int) (bool, string) {
	host := normalizeHost(rawHost)
	if host == "" {
		return false, "empty target host"
	}

	// Unconditionally reject raw IPv4 / IPv6 literals (prevents direct IP SSRF & bypass of SNI/domain governance).
	if isRawIPLiteral(host) {
		return false, fmt.Sprintf("raw IP literal %q is forbidden; only approved GitHub Copilot Enterprise DNS hostnames are permitted", host)
	}

	if _, ok := p.allowedPorts[port]; !ok {
		return false, fmt.Sprintf("target port %d is not allowed (only HTTPS/443 permitted)", port)
	}

	// 1. Explicit deny list always wins.
	for _, pattern := range p.denyPatterns {
		if matchHostPattern(pattern, host) {
			return false, fmt.Sprintf("host %q matches explicit third-party AI deny rule %q", host, pattern)
		}
	}

	// 2. Explicit block on personal/public github.com when enterprise-only mode is active.
	if p.blockPublicGH && (host == "github.com" || host == "api.github.com" || strings.HasSuffix(host, ".github.com")) {
		return false, fmt.Sprintf("host %q is blocked: personal github.com is disabled under GitHub Copilot Enterprise-only policy", host)
	}

	// 3. Strict allowlist check (default-deny).
	for _, pattern := range p.allowPatterns {
		if matchHostPattern(pattern, host) {
			return true, fmt.Sprintf("host %q matched GitHub Copilot Enterprise allowlist rule %q", host, pattern)
		}
	}

	return false, fmt.Sprintf("host %q is not in the GitHub Copilot Enterprise allowlist (default-deny)", host)
}

// Summary returns a read-only view of the active policy for diagnostics (/v1/policy).
func (p *Policy) Summary() map[string]any {
	ports := make([]int, 0, len(p.allowedPorts))
	for port := range p.allowedPorts {
		ports = append(ports, port)
	}
	return map[string]any{
		"allowed_hosts":          append([]string(nil), p.allowPatterns...),
		"denied_hosts":           append([]string(nil), p.denyPatterns...),
		"allowed_ports":          ports,
		"enterprise_domain_only": p.blockPublicGH,
	}
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	if zoneIdx := strings.IndexByte(h, '%'); zoneIdx >= 0 {
		h = h[:zoneIdx]
	}
	h = strings.TrimSuffix(h, ".")
	return h
}

func matchHostPattern(pattern, host string) bool {
	if pattern == host {
		return true
	}
	if !strings.Contains(pattern, "*") {
		return false
	}
	pLabels := strings.Split(pattern, ".")
	hLabels := strings.Split(host, ".")
	if len(pLabels) != len(hLabels) {
		return false
	}
	for i := range pLabels {
		ok, err := path.Match(pLabels[i], hLabels[i])
		if err != nil || !ok {
			return false
		}
	}
	return true
}
