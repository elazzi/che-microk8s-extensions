// SPDX-License-Identifier: EPL-2.0

package policy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
)

// Engine evaluates Kubernetes AdmissionRequests for DevWorkspace objects,
// enforcing Entra ID template RBAC, GitHub Copilot Enterprise-only AI controls,
// anti-spoofing checks, BYO AI key blocking, and typed parameter validation.
type Engine struct {
	store                  *ConfigStore
	audit                  audit.Recorder
	stampSecret            []byte
	requireCatalogTemplate bool
}

// EngineOption customizes Engine construction.
type EngineOption func(*Engine)

// WithRequireCatalogTemplate enforces default-deny for DevWorkspaces missing a
// recognized enterprise catalog template annotation/label even if omitted in YAML.
func WithRequireCatalogTemplate(require bool) EngineOption {
	return func(e *Engine) {
		e.requireCatalogTemplate = require
	}
}

// WithAuditRecorder attaches a structured audit logger to the policy engine.
func WithAuditRecorder(rec audit.Recorder) EngineOption {
	return func(e *Engine) {
		e.audit = rec
	}
}

// WithStampSecret sets a deterministic HMAC key for webhook policy stamps.
// If omitted, a cryptographically random 32-byte key is generated.
func WithStampSecret(secret []byte) EngineOption {
	return func(e *Engine) {
		if len(secret) > 0 {
			e.stampSecret = append([]byte(nil), secret...)
		}
	}
}

// NewEngine creates a new policy Engine backed by store.
func NewEngine(store *ConfigStore, opts ...EngineOption) (*Engine, error) {
	if store == nil {
		return nil, fmt.Errorf("config store must not be nil")
	}
	e := &Engine{store: store}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	if len(e.stampSecret) == 0 {
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, fmt.Errorf("generate webhook stamp secret: %w", err)
		}
		e.stampSecret = secret
	}
	return e, nil
}

// Validate evaluates a Kubernetes AdmissionRequest without mutating the object.
func (e *Engine) Validate(req *AdmissionRequest) *AdmissionResponse {
	return e.evaluate(req, false)
}

// Mutate evaluates a Kubernetes AdmissionRequest and returns an RFC 6902 JSON Patch
// stamping Copilot access labels, egress proxy environment variables, owner UPN,
// and resolved typed Devfile v2 parameters.
func (e *Engine) Mutate(req *AdmissionRequest) *AdmissionResponse {
	return e.evaluate(req, true)
}

func (e *Engine) evaluate(req *AdmissionRequest, mutate bool) *AdmissionResponse {
	if req == nil {
		return denyResponse("", http.StatusBadRequest, "admission request is nil")
	}

	op := strings.ToUpper(strings.TrimSpace(req.Operation))
	if op != "CREATE" && op != "UPDATE" {
		return &AdmissionResponse{UID: req.UID, Allowed: true}
	}

	if len(req.Object) == 0 {
		return denyResponse(req.UID, http.StatusBadRequest, "admission request object is empty")
	}

	var rawObj map[string]any
	if err := json.Unmarshal(req.Object, &rawObj); err != nil {
		return denyResponse(req.UID, http.StatusBadRequest, fmt.Sprintf("invalid DevWorkspace JSON: %v", err))
	}

	var dw DevWorkspace
	if err := json.Unmarshal(req.Object, &dw); err != nil {
		return denyResponse(req.UID, http.StatusBadRequest, fmt.Sprintf("decode DevWorkspace: %v", err))
	}

	var oldDW *DevWorkspace
	if op == "UPDATE" && len(req.OldObject) > 0 && string(req.OldObject) != "null" {
		var parsedOld DevWorkspace
		if err := json.Unmarshal(req.OldObject, &parsedOld); err == nil {
			oldDW = &parsedOld
		}
	}

	cfg := e.store.Get()
	wsName := workspaceName(req, &dw)
	wsNamespace := workspaceNamespace(req, &dw)
	actor := req.UserInfo.Username
	ownerUPN := extractOwnerUPN(actor)

	// 1. Entra ID Group-Based Template RBAC.
	templateName := resolveTemplateName(&dw, cfg.TemplateAnnotationKey)
	rule, hasRule := cfg.Templates[templateName]
	if templateName == "" || !hasRule {
		if cfg.RequireCatalogTemplate || e.requireCatalogTemplate {
			reason := fmt.Sprintf("template %q is not registered in the enterprise catalog", templateName)
			if templateName == "" {
				reason = fmt.Sprintf("missing required catalog template annotation %q", cfg.TemplateAnnotationKey)
			}
			e.emitAudit(audit.Event{
				Action:    "template.denied",
				Actor:     actor,
				Groups:    req.UserInfo.Groups,
				Workspace: wsName,
				Namespace: wsNamespace,
				Outcome:   "denied",
				Reason:    reason,
				Details:   map[string]any{"template": templateName, "operation": op},
			})
			return denyResponse(req.UID, http.StatusForbidden, reason)
		}
	} else if len(rule.AllowedEntraGroups) > 0 {
		if !hasAnyMatchingGroup(req.UserInfo.Groups, rule.AllowedEntraGroups) {
			reason := fmt.Sprintf("user %q is not a member of any Entra ID group authorized for template %q", actor, templateName)
			e.emitAudit(audit.Event{
				Action:    "template.denied",
				Actor:     actor,
				Groups:    req.UserInfo.Groups,
				Workspace: wsName,
				Namespace: wsNamespace,
				Outcome:   "denied",
				Reason:    reason,
				Details: map[string]any{
					"template":       templateName,
					"allowed_groups": rule.AllowedEntraGroups,
					"operation":      op,
				},
			})
			return denyResponse(req.UID, http.StatusForbidden, reason)
		}
	}

	// 2. Compute GitHub Copilot Enterprise eligibility.
	// Formula: copilotAllowed = (user in copilotEntraGroups) && (template.copilotPolicy != "denied").
	userInCopilotGroup := hasAnyMatchingGroup(req.UserInfo.Groups, cfg.CopilotEntraGroups)
	copilotAllowed := userInCopilotGroup && strings.ToLower(rule.CopilotPolicy) != "denied"
	copilotVal := strconv.FormatBool(copilotAllowed)

	// 3. Reject spoofing of ai.che.eclipse.org/copilot-access in pod-overrides or top-level labels.
	if err := e.checkCopilotLabelSpoofing(op, wsNamespace, wsName, &dw, oldDW, copilotVal); err != nil {
		e.emitAudit(audit.Event{
			Action:    "policy.spoofing.denied",
			Actor:     actor,
			Groups:    req.UserInfo.Groups,
			Workspace: wsName,
			Namespace: wsNamespace,
			Outcome:   "denied",
			Reason:    err.Error(),
			Details:   map[string]any{"template": templateName, "operation": op},
		})
		return denyResponse(req.UID, http.StatusForbidden, err.Error())
	}

	// 4. Reject raw BYO AI API keys in container env vars, variables, or overrides.
	if forbiddenKey, location := findForbiddenEnvVar(&dw, cfg.ForbiddenEnvVars); forbiddenKey != "" {
		reason := fmt.Sprintf("BYO AI credential %q detected in %s is forbidden; only managed GitHub Copilot Enterprise is authorized", forbiddenKey, location)
		e.emitAudit(audit.Event{
			Action:    "policy.byo_ai.denied",
			Actor:     actor,
			Groups:    req.UserInfo.Groups,
			Workspace: wsName,
			Namespace: wsNamespace,
			Outcome:   "denied",
			Reason:    reason,
			Details: map[string]any{
				"forbidden_env": forbiddenKey,
				"location":      location,
				"template":      templateName,
			},
		})
		return denyResponse(req.UID, http.StatusForbidden, reason)
	}

	// 5. Validate & resolve typed template parameters.
	var resolvedParams map[string]string
	if hasRule && len(rule.Parameters) > 0 {
		var err error
		resolvedParams, err = validateAndResolveParameters(rule.Parameters, dw.Spec.Template.Variables)
		if err != nil {
			e.emitAudit(audit.Event{
				Action:    "template.parameters.denied",
				Actor:     actor,
				Groups:    req.UserInfo.Groups,
				Workspace: wsName,
				Namespace: wsNamespace,
				Outcome:   "denied",
				Reason:    err.Error(),
				Details:   map[string]any{"template": templateName},
			})
			return denyResponse(req.UID, http.StatusUnprocessableEntity, err.Error())
		}
	}

	if !mutate {
		e.emitAudit(audit.Event{
			Action:    "workspace.admitted",
			Actor:     actor,
			Groups:    req.UserInfo.Groups,
			Workspace: wsName,
			Namespace: wsNamespace,
			Outcome:   "allowed",
			Reason:    "validation passed",
			Details: map[string]any{
				"phase":           "validate",
				"template":        templateName,
				"copilot_allowed": copilotAllowed,
			},
		})
		return &AdmissionResponse{UID: req.UID, Allowed: true}
	}

	// 6. Build RFC 6902 JSON Patch for Mutating Admission.
	stamp := e.computeStamp(wsNamespace, wsName, copilotVal)
	ops := buildMutationPatch(rawObj, &dw, mutationParams{
		copilotAllowed:  copilotAllowed,
		copilotVal:      copilotVal,
		policyStamp:     stamp,
		copilotProxyURL: strings.TrimSpace(cfg.CopilotProxyURL),
		noProxy:         strings.TrimSpace(cfg.NoProxy),
		ownerUPN:        ownerUPN,
		resolvedParams:  resolvedParams,
	})

	patchBytes, err := json.Marshal(ops)
	if err != nil {
		return denyResponse(req.UID, http.StatusInternalServerError, fmt.Sprintf("marshal json patch: %v", err))
	}

	e.emitAudit(audit.Event{
		Action:    "copilot.label.assigned",
		Actor:     actor,
		Groups:    req.UserInfo.Groups,
		Workspace: wsName,
		Namespace: wsNamespace,
		Outcome:   "allowed",
		Reason:    fmt.Sprintf("assigned %s=%s", LabelCopilotAccess, copilotVal),
		Details: map[string]any{
			"template":        templateName,
			"copilot_allowed": copilotAllowed,
			"label_value":     copilotVal,
			"proxy_injected":  copilotAllowed && strings.TrimSpace(cfg.CopilotProxyURL) != "",
		},
	})
	e.emitAudit(audit.Event{
		Action:    "workspace.admitted",
		Actor:     actor,
		Groups:    req.UserInfo.Groups,
		Workspace: wsName,
		Namespace: wsNamespace,
		Outcome:   "allowed",
		Reason:    "mutating policy applied",
		Details: map[string]any{
			"phase":           "mutate",
			"template":        templateName,
			"copilot_allowed": copilotAllowed,
			"owner_upn":       ownerUPN,
		},
	})

	patchType := "JSONPatch"
	return &AdmissionResponse{
		UID:       req.UID,
		Allowed:   true,
		Patch:     patchBytes,
		PatchType: &patchType,
	}
}

func (e *Engine) checkCopilotLabelSpoofing(op, namespace, name string, dw, oldDW *DevWorkspace, expectedVal string) error {
	// Reject manual label on DevWorkspace metadata.labels directly.
	if val, exists := dw.Metadata.Labels[LabelCopilotAccess]; exists {
		return fmt.Errorf("spoofing detected: manual label %s=%q on DevWorkspace metadata is forbidden", LabelCopilotAccess, val)
	}

	labelVal, labelPresent, stampVal := extractPodOverrideCopilotState(dw)
	if !labelPresent {
		return nil
	}

	// Verify HMAC stamp written by this webhook's /mutate handler.
	expectedStamp := e.computeStamp(namespace, name, expectedVal)
	if labelVal == expectedVal && stampVal != "" && hmac.Equal([]byte(stampVal), []byte(expectedStamp)) {
		return nil
	}

	// On UPDATE, allow if the previous persisted object already carried the exact same
	// valid label+stamp (or unchanged label matching computed policy) and the caller
	// did not tamper with it.
	if op == "UPDATE" && oldDW != nil {
		oldVal, oldPresent, oldStamp := extractPodOverrideCopilotState(oldDW)
		if oldPresent && oldVal == labelVal && labelVal == expectedVal && oldStamp == stampVal && oldStamp != "" {
			return nil
		}
	}

	return fmt.Errorf("spoofing detected: manual %s=%q in %s is forbidden", LabelCopilotAccess, labelVal, AttrPodOverrides)
}

func extractPodOverrideCopilotState(dw *DevWorkspace) (labelVal string, present bool, stampVal string) {
	if dw == nil || dw.Spec.Template.Attributes == nil {
		return "", false, ""
	}
	rawPO, ok := dw.Spec.Template.Attributes[AttrPodOverrides]
	if !ok || rawPO == nil {
		return "", false, ""
	}
	poMap, ok := rawPO.(map[string]any)
	if !ok {
		return "", false, ""
	}
	metaMap, ok := poMap["metadata"].(map[string]any)
	if !ok {
		return "", false, ""
	}
	if labelsMap, ok := metaMap["labels"].(map[string]any); ok {
		if rawVal, exists := labelsMap[LabelCopilotAccess]; exists {
			present = true
			if s, ok := rawVal.(string); ok {
				labelVal = s
			} else {
				labelVal = fmt.Sprint(rawVal)
			}
		}
	}
	if annMap, ok := metaMap["annotations"].(map[string]any); ok {
		if rawStamp, exists := annMap[AnnotationPolicyStamp]; exists {
			if s, ok := rawStamp.(string); ok {
				stampVal = s
			}
		}
	}
	return labelVal, present, stampVal
}

func (e *Engine) computeStamp(namespace, name, copilotVal string) string {
	mac := hmac.New(sha256.New, e.stampSecret)
	mac.Write([]byte(namespace))
	mac.Write([]byte{0})
	mac.Write([]byte(name))
	mac.Write([]byte{0})
	mac.Write([]byte(copilotVal))
	return hex.EncodeToString(mac.Sum(nil))
}

func findForbiddenEnvVar(dw *DevWorkspace, forbiddenList []string) (string, string) {
	forbidden := make(map[string]struct{}, len(forbiddenList))
	for _, k := range forbiddenList {
		trimmed := strings.ToUpper(strings.TrimSpace(k))
		if trimmed != "" {
			forbidden[trimmed] = struct{}{}
		}
	}
	isForbidden := func(name string) bool {
		_, ok := forbidden[strings.ToUpper(strings.TrimSpace(name))]
		return ok
	}

	// Check Devfile v2 container components.
	for _, comp := range dw.Spec.Template.Components {
		if comp.Container == nil {
			continue
		}
		for _, env := range comp.Container.Env {
			if isForbidden(env.Name) {
				return env.Name, fmt.Sprintf("component %q container.env", comp.Name)
			}
		}
	}

	// Check Devfile v2 template variables (sorted for deterministic reporting).
	varKeys := make([]string, 0, len(dw.Spec.Template.Variables))
	for k := range dw.Spec.Template.Variables {
		varKeys = append(varKeys, k)
	}
	sort.Strings(varKeys)
	for _, k := range varKeys {
		if isForbidden(k) {
			return k, "spec.template.variables"
		}
	}

	// Check pod-overrides spec.containers / spec.initContainers.
	if rawPO, ok := dw.Spec.Template.Attributes[AttrPodOverrides]; ok {
		if poMap, ok := rawPO.(map[string]any); ok {
			if specMap, ok := poMap["spec"].(map[string]any); ok {
				for _, field := range []string{"containers", "initContainers"} {
					if list, ok := specMap[field].([]any); ok {
						for _, item := range list {
							cMap, ok := item.(map[string]any)
							if !ok {
								continue
							}
							if envs, ok := cMap["env"].([]any); ok {
								for _, eItem := range envs {
									eMap, ok := eItem.(map[string]any)
									if !ok {
										continue
									}
									if name, ok := eMap["name"].(string); ok && isForbidden(name) {
										return name, fmt.Sprintf("%s.spec.%s.env", AttrPodOverrides, field)
									}
								}
							}
						}
					}
				}
			}
		}
	}

	// Check container-overrides env.
	if rawCO, ok := dw.Spec.Template.Attributes[AttrContainerOverrides]; ok {
		if coMap, ok := rawCO.(map[string]any); ok {
			if envs, ok := coMap["env"].([]any); ok {
				for _, eItem := range envs {
					eMap, ok := eItem.(map[string]any)
					if !ok {
						continue
					}
					if name, ok := eMap["name"].(string); ok && isForbidden(name) {
						return name, fmt.Sprintf("%s.env", AttrContainerOverrides)
					}
				}
			}
		}
	}

	return "", ""
}

func validateAndResolveParameters(schemas map[string]ParameterSchema, vars map[string]string) (map[string]string, error) {
	resolved := make(map[string]string, len(schemas))

	names := make([]string, 0, len(schemas))
	for name := range schemas {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		schema := schemas[name]
		val, provided := vars[name]
		if !provided || strings.TrimSpace(val) == "" {
			if schema.Default != "" {
				val = schema.Default
			} else if schema.Required {
				return nil, fmt.Errorf("required template parameter %q is missing", name)
			} else {
				continue
			}
		}

		switch schema.Type {
		case "", "string":
			if len(schema.Options) > 0 && !containsString(schema.Options, val) {
				return nil, fmt.Errorf("parameter %q value %q is not in allowed options %v", name, val, schema.Options)
			}
			if schema.compiledRegex != nil && !schema.compiledRegex.MatchString(val) {
				return nil, fmt.Errorf("parameter %q value %q does not match pattern %q", name, val, schema.Regex)
			}
			resolved[name] = val

		case "number":
			num, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
			if err != nil {
				return nil, fmt.Errorf("parameter %q value %q is not a valid number", name, val)
			}
			if schema.Min != nil && num < *schema.Min {
				return nil, fmt.Errorf("parameter %q value %v is below minimum %v", name, num, *schema.Min)
			}
			if schema.Max != nil && num > *schema.Max {
				return nil, fmt.Errorf("parameter %q value %v exceeds maximum %v", name, num, *schema.Max)
			}
			if len(schema.Options) > 0 && !containsString(schema.Options, val) {
				return nil, fmt.Errorf("parameter %q value %q is not in allowed options %v", name, val, schema.Options)
			}
			resolved[name] = val

		case "bool":
			parsed, err := strconv.ParseBool(strings.TrimSpace(strings.ToLower(val)))
			if err != nil {
				return nil, fmt.Errorf("parameter %q value %q is not a valid boolean (true|false)", name, val)
			}
			resolved[name] = strconv.FormatBool(parsed)

		default:
			return nil, fmt.Errorf("parameter %q has unsupported type %q", name, schema.Type)
		}
	}

	return resolved, nil
}

type mutationParams struct {
	copilotAllowed  bool
	copilotVal      string
	policyStamp     string
	copilotProxyURL string
	noProxy         string
	ownerUPN        string
	resolvedParams  map[string]string
}

func buildMutationPatch(rawObj map[string]any, dw *DevWorkspace, p mutationParams) []JSONPatchOp {
	var ops []JSONPatchOp

	// Ensure spec and spec.template exist.
	specMap, hasSpec := rawObj["spec"].(map[string]any)
	if !hasSpec {
		ops = append(ops, JSONPatchOp{Op: "add", Path: "/spec", Value: map[string]any{}})
		specMap = map[string]any{}
	}
	tmplMap, hasTmpl := specMap["template"].(map[string]any)
	if !hasTmpl {
		ops = append(ops, JSONPatchOp{Op: "add", Path: "/spec/template", Value: map[string]any{}})
		tmplMap = map[string]any{}
	}

	// Ensure spec.template.attributes exists.
	attrMap, hasAttrs := tmplMap["attributes"].(map[string]any)
	if !hasAttrs {
		ops = append(ops, JSONPatchOp{Op: "add", Path: "/spec/template/attributes", Value: map[string]any{}})
		attrMap = map[string]any{}
	}

	// Merge pod-overrides with immutable copilot-access label + HMAC policy stamp.
	podOverrides := cloneMap(asMap(attrMap[AttrPodOverrides]))
	poMeta := cloneMap(asMap(podOverrides["metadata"]))
	poLabels := cloneMap(asMap(poMeta["labels"]))
	poAnnotations := cloneMap(asMap(poMeta["annotations"]))
	poLabels[LabelCopilotAccess] = p.copilotVal
	poAnnotations[AnnotationPolicyStamp] = p.policyStamp
	poMeta["labels"] = poLabels
	poMeta["annotations"] = poAnnotations
	podOverrides["metadata"] = poMeta

	poPath := "/spec/template/attributes/" + escapeJSONPointer(AttrPodOverrides)
	poOp := "add"
	if _, exists := attrMap[AttrPodOverrides]; exists {
		poOp = "replace"
	}
	ops = append(ops, JSONPatchOp{Op: poOp, Path: poPath, Value: podOverrides})

	// When Copilot Enterprise is allowed and proxy URL is configured, inject proxy env vars
	// into container-overrides and all container components.
	if p.copilotAllowed && p.copilotProxyURL != "" {
		proxyEnvs := []DevfileEnv{
			{Name: "HTTP_PROXY", Value: p.copilotProxyURL},
			{Name: "HTTPS_PROXY", Value: p.copilotProxyURL},
			{Name: "NO_PROXY", Value: p.noProxy},
		}

		// 1. controller.devfile.io/container-overrides ensures every pod container (including injected che-code) receives proxy env.
		coMap := cloneMap(asMap(attrMap[AttrContainerOverrides]))
		coMap["env"] = mergeRawEnvList(coMap["env"], proxyEnvs)
		coPath := "/spec/template/attributes/" + escapeJSONPointer(AttrContainerOverrides)
		coOp := "add"
		if _, exists := attrMap[AttrContainerOverrides]; exists {
			coOp = "replace"
		}
		ops = append(ops, JSONPatchOp{Op: coOp, Path: coPath, Value: coMap})

		// 2. Patch each Devfile container component directly as well.
		for idx, comp := range dw.Spec.Template.Components {
			if comp.Container == nil {
				continue
			}
			mergedEnv := mergeDevfileEnv(comp.Container.Env, proxyEnvs)
			envPath := fmt.Sprintf("/spec/template/components/%d/container/env", idx)
			envOp := "add"
			if len(comp.Container.Env) > 0 {
				envOp = "replace"
			}
			ops = append(ops, JSONPatchOp{Op: envOp, Path: envPath, Value: mergedEnv})
		}
	}

	// Ensure spec.template.variables exists and inject CHE_WORKSPACE_OWNER_UPN + resolved typed params.
	varsMap, hasVars := tmplMap["variables"].(map[string]any)
	if !hasVars {
		ops = append(ops, JSONPatchOp{Op: "add", Path: "/spec/template/variables", Value: map[string]any{}})
		varsMap = map[string]any{}
	}

	varsToSet := make(map[string]string, len(p.resolvedParams)+1)
	for k, v := range p.resolvedParams {
		varsToSet[k] = v
	}
	if p.ownerUPN != "" {
		varsToSet[VarWorkspaceOwnerUPN] = p.ownerUPN
	}

	varKeys := make([]string, 0, len(varsToSet))
	for k := range varsToSet {
		varKeys = append(varKeys, k)
	}
	sort.Strings(varKeys)

	for _, k := range varKeys {
		varPath := "/spec/template/variables/" + escapeJSONPointer(k)
		varOp := "add"
		if _, exists := varsMap[k]; exists {
			varOp = "replace"
		}
		ops = append(ops, JSONPatchOp{Op: varOp, Path: varPath, Value: varsToSet[k]})
	}

	return ops
}

func mergeDevfileEnv(existing []DevfileEnv, injected []DevfileEnv) []DevfileEnv {
	out := make([]DevfileEnv, 0, len(existing)+len(injected))
	index := make(map[string]int, len(existing))
	for _, e := range existing {
		index[e.Name] = len(out)
		out = append(out, e)
	}
	for _, inj := range injected {
		if pos, ok := index[inj.Name]; ok {
			out[pos].Value = inj.Value
		} else {
			index[inj.Name] = len(out)
			out = append(out, inj)
		}
	}
	return out
}

func mergeRawEnvList(existing any, injected []DevfileEnv) []map[string]any {
	var out []map[string]any
	index := make(map[string]int)
	if list, ok := existing.([]any); ok {
		for _, item := range list {
			m := cloneMap(asMap(item))
			if name, ok := m["name"].(string); ok && name != "" {
				index[name] = len(out)
			}
			out = append(out, m)
		}
	}
	for _, inj := range injected {
		if pos, ok := index[inj.Name]; ok {
			out[pos]["value"] = inj.Value
		} else {
			index[inj.Name] = len(out)
			out = append(out, map[string]any{"name": inj.Name, "value": inj.Value})
		}
	}
	return out
}

func resolveTemplateName(dw *DevWorkspace, primaryKey string) string {
	if dw == nil {
		return ""
	}
	if primaryKey != "" {
		if v := strings.TrimSpace(dw.Metadata.Annotations[primaryKey]); v != "" {
			return v
		}
	}
	if v := strings.TrimSpace(dw.Metadata.Annotations[AnnotationTemplateName]); v != "" {
		return v
	}
	if v := strings.TrimSpace(dw.Metadata.Annotations[AnnotationRBACTemplateName]); v != "" {
		return v
	}
	if v := strings.TrimSpace(dw.Metadata.Labels[AnnotationTemplateName]); v != "" {
		return v
	}
	if v := strings.TrimSpace(dw.Metadata.Labels["che.microk8s.io/template"]); v != "" {
		return v
	}
	if v := strings.TrimSpace(dw.Metadata.Annotations["che.microk8s.io/template"]); v != "" {
		return v
	}
	return ""
}

func hasAnyMatchingGroup(userGroups, allowedGroups []string) bool {
	if len(userGroups) == 0 || len(allowedGroups) == 0 {
		return false
	}
	allowedSet := make(map[string]struct{}, len(allowedGroups)*2)
	for _, g := range allowedGroups {
		norm := normalizeGroup(g)
		if norm != "" {
			allowedSet[norm] = struct{}{}
		}
	}
	for _, ug := range userGroups {
		norm := normalizeGroup(ug)
		if norm == "" {
			continue
		}
		if _, ok := allowedSet[norm]; ok {
			return true
		}
	}
	return false
}

// normalizeGroup normalizes both "entra-group:<OID>" and raw "<OID>" forms
// so group comparisons succeed regardless of prefix configuration.
func normalizeGroup(group string) string {
	g := strings.TrimSpace(group)
	if g == "" {
		return ""
	}
	g = strings.TrimPrefix(g, EntraGroupPrefix)
	return strings.ToLower(strings.TrimSpace(g))
}

func extractOwnerUPN(username string) string {
	u := strings.TrimSpace(username)
	u = strings.TrimPrefix(u, EntraUserPrefix)
	return strings.TrimSpace(u)
}

func workspaceName(req *AdmissionRequest, dw *DevWorkspace) string {
	if dw != nil && dw.Metadata.Name != "" {
		return dw.Metadata.Name
	}
	if req != nil && req.Name != "" {
		return req.Name
	}
	if dw != nil && dw.Metadata.GenerateName != "" {
		return dw.Metadata.GenerateName
	}
	return ""
}

func workspaceNamespace(req *AdmissionRequest, dw *DevWorkspace) string {
	if dw != nil && dw.Metadata.Namespace != "" {
		return dw.Metadata.Namespace
	}
	if req != nil && req.Namespace != "" {
		return req.Namespace
	}
	return ""
}

func denyResponse(uid string, code int32, msg string) *AdmissionResponse {
	return &AdmissionResponse{
		UID:     uid,
		Allowed: false,
		Status: &Status{
			Code:    code,
			Reason:  "Forbidden",
			Message: msg,
		},
	}
}

func (e *Engine) emitAudit(evt audit.Event) {
	if e.audit == nil {
		return
	}
	_ = e.audit.Record(evt)
}

func escapeJSONPointer(token string) string {
	token = strings.ReplaceAll(token, "~", "~0")
	token = strings.ReplaceAll(token, "/", "~1")
	return token
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func cloneMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
