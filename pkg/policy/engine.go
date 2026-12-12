// SPDX-License-Identifier: EPL-2.0

package policy

import (
	"context"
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
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
)

// Engine evaluates Kubernetes AdmissionRequests for DevWorkspace AND v1/Pod (including
// pods/ephemeralcontainers) objects, enforcing Entra ID template RBAC, GitHub Copilot
// Enterprise-only AI controls, anti-spoofing HMAC checks, BYO AI key blocking across
// containers/commands/ephemeralContainers/envFrom, pod-overrides privilege-escalation
// rejection, lowercase proxy-env stripping, and typed parameter validation.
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

// Mutate evaluates a Kubernetes AdmissionRequest and returns an RFC 6902 JSON Patch.
func (e *Engine) Mutate(req *AdmissionRequest) *AdmissionResponse {
	return e.evaluate(req, true)
}

// ApplyRuntimePolicy hot-updates the Engine's underlying ConfigStore from a control-plane RuntimePolicySnapshot.
func (e *Engine) ApplyRuntimePolicy(snap RuntimePolicySnapshot) error {
	if e == nil || e.store == nil {
		return fmt.Errorf("policy engine store is nil")
	}
	return e.store.ApplyRuntimePolicy(snap)
}

// SyncControlPlaneOnce performs a single GET /v1/internal/runtime-policy fetch and applies it to the Engine's ConfigStore.
func (e *Engine) SyncControlPlaneOnce(ctx context.Context, lifecycleURL, internalToken string) error {
	if e == nil || e.store == nil {
		return fmt.Errorf("policy engine store is nil")
	}
	return e.store.SyncControlPlaneOnce(ctx, lifecycleURL, internalToken)
}

// StartControlPlaneSync runs a background loop polling GET /v1/internal/runtime-policy until ctx is canceled.
func (e *Engine) StartControlPlaneSync(ctx context.Context, lifecycleURL, internalToken string, interval time.Duration) {
	if e == nil || e.store == nil {
		return
	}
	e.store.StartControlPlaneSync(ctx, lifecycleURL, internalToken, interval)
}

func isPodAdmission(req *AdmissionRequest, rawObj map[string]any) bool {
	if req != nil {
		if strings.EqualFold(req.Kind.Kind, "Pod") || strings.EqualFold(req.Resource.Resource, "pods") {
			return true
		}
	}
	if kindStr, ok := rawObj["kind"].(string); ok && strings.EqualFold(strings.TrimSpace(kindStr), "Pod") {
		return true
	}
	return false
}

func isProxyEnvVarName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "http_proxy", "https_proxy", "no_proxy", "all_proxy":
		return true
	default:
		return false
	}
}

func isLowercaseProxyEnvName(name string) bool {
	trimmed := strings.TrimSpace(name)
	if !isProxyEnvVarName(trimmed) {
		return false
	}
	return trimmed != "HTTP_PROXY" && trimmed != "HTTPS_PROXY" && trimmed != "NO_PROXY"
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
		return denyResponse(req.UID, http.StatusBadRequest, fmt.Sprintf("invalid admission object JSON: %v", err))
	}

	if isPodAdmission(req, rawObj) {
		return e.evaluatePod(req, rawObj, op, mutate)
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

	// 3b. Reject privilege escalation in pod-overrides / container-overrides (privileged, hostNetwork, hostPID, hostPath, runAsUser=0, automountServiceAccountToken=true).
	if err := validateOverridesSecurity(&dw); err != nil {
		e.emitAudit(audit.Event{
			Action:    "policy.privilege_escalation.denied",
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

	// 4. Reject raw BYO AI API keys or unauthorized envFrom across components, commands, variables, ephemeralContainers, and overrides.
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
		// During /validate, ensure no lowercase proxy bypass variables slipped past /mutate.
		if bypassVar, loc := findLowercaseProxyBypass(&dw); bypassVar != "" {
			return denyResponse(req.UID, http.StatusForbidden, fmt.Sprintf("lowercase proxy override %q in %s is forbidden", bypassVar, loc))
		}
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

// evaluatePod enforces direct v1/Pod and pods/ephemeralcontainers security invariants so
// raw kubectl run / kubectl debug pods cannot bypass BYO AI key blocking, PSS-restricted
// pod security, unified NetworkPolicy label selection, or copilot-access anti-spoofing.
func (e *Engine) evaluatePod(req *AdmissionRequest, rawObj map[string]any, op string, mutate bool) *AdmissionResponse {
	cfg := e.store.Get()
	metaMap := asMap(rawObj["metadata"])
	specMap := asMap(rawObj["spec"])

	podName, _ := metaMap["name"].(string)
	if podName == "" {
		podName = req.Name
	}
	if podName == "" {
		podName, _ = metaMap["generateName"].(string)
	}
	podNS, _ := metaMap["namespace"].(string)
	if podNS == "" {
		podNS = req.Namespace
	}
	actor := req.UserInfo.Username

	// 1. Validate PodSpec against privilege escalation (hostNetwork, hostPID, hostIPC, hostPath, privileged, runAsUser=0).
	if err := validateRawPodSpecSecurity(specMap, "pod.spec"); err != nil {
		e.emitAudit(audit.Event{
			Action:    "policy.privilege_escalation.denied",
			Actor:     actor,
			Groups:    req.UserInfo.Groups,
			Workspace: podName,
			Namespace: podNS,
			Outcome:   "denied",
			Reason:    err.Error(),
			Details:   map[string]any{"kind": "Pod", "subresource": req.SubResource, "operation": op},
		})
		return denyResponse(req.UID, http.StatusForbidden, err.Error())
	}

	// 2. Reject BYO AI keys and unauthorized envFrom across containers, initContainers, and ephemeralContainers.
	if forbiddenKey, loc := findForbiddenInRawPodSpec(specMap, cfg.ForbiddenEnvVars, "pod.spec"); forbiddenKey != "" {
		reason := fmt.Sprintf("BYO AI credential %q detected in %s is forbidden; only managed GitHub Copilot Enterprise is authorized", forbiddenKey, loc)
		e.emitAudit(audit.Event{
			Action:    "policy.byo_ai.denied",
			Actor:     actor,
			Groups:    req.UserInfo.Groups,
			Workspace: podName,
			Namespace: podNS,
			Outcome:   "denied",
			Reason:    reason,
			Details:   map[string]any{"forbidden_env": forbiddenKey, "location": loc, "kind": "Pod", "subresource": req.SubResource},
		})
		return denyResponse(req.UID, http.StatusForbidden, reason)
	}

	// 3. Reject spoofed ai.che.eclipse.org/copilot-access="true" on raw v1/Pod without a valid webhook HMAC stamp.
	labelsMap := asMap(metaMap["labels"])
	annMap := asMap(metaMap["annotations"])
	if rawVal, exists := labelsMap[LabelCopilotAccess]; exists {
		valStr := fmt.Sprint(rawVal)
		if valStr == "true" {
			stampStr, _ := annMap[AnnotationPolicyStamp].(string)
			dwName, _ := labelsMap["controller.devfile.io/devworkspace_name"].(string)
			validForPod := stampStr != "" && hmac.Equal([]byte(stampStr), []byte(e.computeStamp(podNS, podName, "true")))
			validForDW := stampStr != "" && dwName != "" && hmac.Equal([]byte(stampStr), []byte(e.computeStamp(podNS, dwName, "true")))
			if !validForPod && !validForDW {
				reason := fmt.Sprintf("spoofing detected: manual %s=%q on Pod without valid %s is forbidden", LabelCopilotAccess, valStr, AnnotationPolicyStamp)
				e.emitAudit(audit.Event{
					Action:    "policy.spoofing.denied",
					Actor:     actor,
					Groups:    req.UserInfo.Groups,
					Workspace: podName,
					Namespace: podNS,
					Outcome:   "denied",
					Reason:    reason,
				})
				return denyResponse(req.UID, http.StatusForbidden, reason)
			}
		}
	}

	if !mutate || strings.TrimSpace(req.SubResource) != "" {
		return &AdmissionResponse{UID: req.UID, Allowed: true}
	}

	// 4. Mutate v1/Pod: enforce unified app=che-workspace label, default copilot-access=false,
	//    automountServiceAccountToken=false, runAsNonRoot=true, seccompProfile=RuntimeDefault,
	//    and strip lowercase proxy env vars.
	var ops []JSONPatchOp
	newLabels := cloneMap(labelsMap)
	newLabels[LabelWorkspaceApp] = ValueWorkspaceApp
	if _, exists := newLabels[LabelCopilotAccess]; !exists {
		newLabels[LabelCopilotAccess] = "false"
	}
	if _, hasMeta := rawObj["metadata"].(map[string]any); !hasMeta {
		ops = append(ops, JSONPatchOp{Op: "add", Path: "/metadata", Value: map[string]any{"labels": newLabels}})
	} else if _, hasLabels := metaMap["labels"]; !hasLabels {
		ops = append(ops, JSONPatchOp{Op: "add", Path: "/metadata/labels", Value: newLabels})
	} else {
		ops = append(ops, JSONPatchOp{Op: "replace", Path: "/metadata/labels", Value: newLabels})
	}

	if _, hasSpec := rawObj["spec"].(map[string]any); hasSpec {
		amOp := "add"
		if _, exists := specMap["automountServiceAccountToken"]; exists {
			amOp = "replace"
		}
		ops = append(ops, JSONPatchOp{Op: amOp, Path: "/spec/automountServiceAccountToken", Value: false})

		scMap := cloneMap(asMap(specMap["securityContext"]))
		scMap["runAsNonRoot"] = true
		if _, hasSeccomp := scMap["seccompProfile"]; !hasSeccomp {
			scMap["seccompProfile"] = map[string]any{"type": "RuntimeDefault"}
		}
		scOp := "add"
		if _, exists := specMap["securityContext"]; exists {
			scOp = "replace"
		}
		ops = append(ops, JSONPatchOp{Op: scOp, Path: "/spec/securityContext", Value: scMap})

		for _, field := range []string{"containers", "initContainers"} {
			if list, ok := specMap[field].([]any); ok {
				for idx, item := range list {
					cMap := asMap(item)
					if envs, hasEnv := cMap["env"].([]any); hasEnv {
						cleaned, changed := stripLowercaseProxyRawEnvs(envs)
						if changed {
							ops = append(ops, JSONPatchOp{
								Op:    "replace",
								Path:  fmt.Sprintf("/spec/%s/%d/env", field, idx),
								Value: cleaned,
							})
						}
					}
				}
			}
		}
	}

	patchBytes, err := json.Marshal(ops)
	if err != nil {
		return denyResponse(req.UID, http.StatusInternalServerError, fmt.Sprintf("marshal pod patch: %v", err))
	}
	patchType := "JSONPatch"
	return &AdmissionResponse{
		UID:       req.UID,
		Allowed:   true,
		Patch:     patchBytes,
		PatchType: &patchType,
	}
}

func validateOverridesSecurity(dw *DevWorkspace) error {
	if dw == nil || dw.Spec.Template.Attributes == nil {
		return nil
	}
	if rawPO, ok := dw.Spec.Template.Attributes[AttrPodOverrides]; ok && rawPO != nil {
		poMap, ok := rawPO.(map[string]any)
		if !ok {
			return fmt.Errorf("%s must be a JSON object", AttrPodOverrides)
		}
		if specMap, hasSpec := poMap["spec"].(map[string]any); hasSpec {
			if am, ok := specMap["automountServiceAccountToken"].(bool); ok && am {
				return fmt.Errorf("%s.spec.automountServiceAccountToken=true is forbidden", AttrPodOverrides)
			}
			for _, saField := range []string{"serviceAccountName", "serviceAccount"} {
				if sa, ok := specMap[saField].(string); ok && strings.TrimSpace(sa) != "" {
					return fmt.Errorf("%s.spec.%s override is forbidden", AttrPodOverrides, saField)
				}
			}
			if err := validateRawPodSpecSecurity(specMap, AttrPodOverrides+".spec"); err != nil {
				return err
			}
		}
	}
	if rawCO, ok := dw.Spec.Template.Attributes[AttrContainerOverrides]; ok && rawCO != nil {
		coMap, ok := rawCO.(map[string]any)
		if !ok {
			return fmt.Errorf("%s must be a JSON object", AttrContainerOverrides)
		}
		if sc, hasSC := coMap["securityContext"].(map[string]any); hasSC {
			if err := validateContainerSecurityContext(sc, AttrContainerOverrides+".securityContext"); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateRawPodSpecSecurity(specMap map[string]any, prefix string) error {
	if len(specMap) == 0 {
		return nil
	}
	for _, hostFlag := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if b, ok := specMap[hostFlag].(bool); ok && b {
			return fmt.Errorf("%s.%s=true is forbidden under PSS restricted policy", prefix, hostFlag)
		}
	}
	if sc, hasSC := specMap["securityContext"].(map[string]any); hasSC {
		if nonRoot, ok := sc["runAsNonRoot"].(bool); ok && !nonRoot {
			return fmt.Errorf("%s.securityContext.runAsNonRoot=false is forbidden", prefix)
		}
		if uid, ok := asInt64(sc["runAsUser"]); ok && uid == 0 {
			return fmt.Errorf("%s.securityContext.runAsUser=0 (root) is forbidden", prefix)
		}
	}
	if vols, ok := specMap["volumes"].([]any); ok {
		for _, vItem := range vols {
			vMap := asMap(vItem)
			if _, hasHostPath := vMap["hostPath"]; hasHostPath {
				return fmt.Errorf("%s.volumes hostPath mount is forbidden", prefix)
			}
		}
	}
	for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
		if list, ok := specMap[field].([]any); ok {
			for idx, item := range list {
				cMap := asMap(item)
				if sc, hasSC := cMap["securityContext"].(map[string]any); hasSC {
					if err := validateContainerSecurityContext(sc, fmt.Sprintf("%s.%s[%d].securityContext", prefix, field, idx)); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func validateContainerSecurityContext(sc map[string]any, loc string) error {
	if priv, ok := sc["privileged"].(bool); ok && priv {
		return fmt.Errorf("%s.privileged=true is forbidden", loc)
	}
	if ape, ok := sc["allowPrivilegeEscalation"].(bool); ok && ape {
		return fmt.Errorf("%s.allowPrivilegeEscalation=true is forbidden", loc)
	}
	if nonRoot, ok := sc["runAsNonRoot"].(bool); ok && !nonRoot {
		return fmt.Errorf("%s.runAsNonRoot=false is forbidden", loc)
	}
	if uid, ok := asInt64(sc["runAsUser"]); ok && uid == 0 {
		return fmt.Errorf("%s.runAsUser=0 (root) is forbidden", loc)
	}
	return nil
}

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
	}
	return 0, false
}

func (e *Engine) checkCopilotLabelSpoofing(op, namespace, name string, dw, oldDW *DevWorkspace, expectedVal string) error {
	if val, exists := dw.Metadata.Labels[LabelCopilotAccess]; exists {
		return fmt.Errorf("spoofing detected: manual label %s=%q on DevWorkspace metadata is forbidden", LabelCopilotAccess, val)
	}

	labelVal, labelPresent, stampVal := extractPodOverrideCopilotState(dw)
	if !labelPresent {
		return nil
	}

	expectedStamp := e.computeStamp(namespace, name, expectedVal)
	if labelVal == expectedVal && stampVal != "" && hmac.Equal([]byte(stampVal), []byte(expectedStamp)) {
		return nil
	}

	if op == "UPDATE" && oldDW != nil {
		oldVal, oldPresent, oldStamp := extractPodOverrideCopilotState(oldDW)
		if oldPresent && oldVal == labelVal && labelVal == expectedVal && oldStamp == stampVal && oldStamp != "" &&
			hmac.Equal([]byte(oldStamp), []byte(expectedStamp)) {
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

func isAllowedSystemEnvFromSource(entry map[string]any) bool {
	if len(entry) == 0 {
		return true
	}
	if prefix, ok := entry["prefix"].(string); ok && strings.TrimSpace(prefix) != "" {
		up := strings.ToUpper(strings.TrimSpace(prefix))
		for _, blocked := range []string{"OPENAI_", "ANTHROPIC_", "GEMINI_", "AZURE_OPENAI_", "COHERE_", "MISTRAL_"} {
			if strings.HasPrefix(up, blocked) {
				return false
			}
		}
	}
	for _, refKey := range []string{"secretRef", "configMapRef"} {
		if ref, ok := entry[refKey].(map[string]any); ok {
			name, _ := ref["name"].(string)
			name = strings.TrimSpace(name)
			if strings.HasPrefix(name, "devworkspace-") || strings.HasPrefix(name, "che-ssh-ca-") {
				return true
			}
			return false
		}
	}
	return false
}

func findForbiddenInRawPodSpec(specMap map[string]any, forbiddenList []string, prefix string) (string, string) {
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

	for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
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
							return name, fmt.Sprintf("%s.%s.env", prefix, field)
						}
					}
				}
				if envFromList, ok := cMap["envFrom"].([]any); ok {
					for _, efItem := range envFromList {
						if !isAllowedSystemEnvFromSource(asMap(efItem)) {
							return "envFrom", fmt.Sprintf("%s.%s.envFrom", prefix, field)
						}
					}
				}
			}
		}
	}
	return "", ""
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

	// 1. Check Devfile v2 container components (env + envFrom).
	for _, comp := range dw.Spec.Template.Components {
		if comp.Container == nil {
			continue
		}
		for _, env := range comp.Container.Env {
			if isForbidden(env.Name) {
				return env.Name, fmt.Sprintf("component %q container.env", comp.Name)
			}
		}
		for _, ef := range comp.Container.EnvFrom {
			if !isAllowedSystemEnvFromSource(ef) {
				return "envFrom", fmt.Sprintf("component %q container.envFrom", comp.Name)
			}
		}
	}

	// 2. Check Devfile v2 commands[].exec.env.
	for _, cmd := range dw.Spec.Template.Commands {
		if cmd.Exec == nil {
			continue
		}
		for _, env := range cmd.Exec.Env {
			if isForbidden(env.Name) {
				return env.Name, fmt.Sprintf("command %q exec.env", cmd.ID)
			}
		}
	}

	// 3. Check Devfile v2 template variables (sorted for deterministic reporting).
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

	// 4. Check pod-overrides spec.{containers,initContainers,ephemeralContainers} (env + envFrom).
	if rawPO, ok := dw.Spec.Template.Attributes[AttrPodOverrides]; ok {
		if poMap, ok := rawPO.(map[string]any); ok {
			if specMap, ok := poMap["spec"].(map[string]any); ok {
				if key, loc := findForbiddenInRawPodSpec(specMap, forbiddenList, AttrPodOverrides+".spec"); key != "" {
					return key, loc
				}
			}
		}
	}

	// 5. Check container-overrides (env + envFrom).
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
			if envFromList, ok := coMap["envFrom"].([]any); ok {
				for _, efItem := range envFromList {
					if !isAllowedSystemEnvFromSource(asMap(efItem)) {
						return "envFrom", fmt.Sprintf("%s.envFrom", AttrContainerOverrides)
					}
				}
			}
		}
	}

	return "", ""
}

func findLowercaseProxyBypass(dw *DevWorkspace) (string, string) {
	if dw == nil {
		return "", ""
	}
	for _, comp := range dw.Spec.Template.Components {
		if comp.Container == nil {
			continue
		}
		for _, env := range comp.Container.Env {
			if isLowercaseProxyEnvName(env.Name) {
				return env.Name, fmt.Sprintf("component %q container.env", comp.Name)
			}
		}
	}
	for _, cmd := range dw.Spec.Template.Commands {
		if cmd.Exec == nil {
			continue
		}
		for _, env := range cmd.Exec.Env {
			if isLowercaseProxyEnvName(env.Name) {
				return env.Name, fmt.Sprintf("command %q exec.env", cmd.ID)
			}
		}
	}
	if rawCO, ok := dw.Spec.Template.Attributes[AttrContainerOverrides]; ok {
		if coMap, ok := rawCO.(map[string]any); ok {
			if envs, ok := coMap["env"].([]any); ok {
				for _, item := range envs {
					if name, _ := asMap(item)["name"].(string); isLowercaseProxyEnvName(name) {
						return name, AttrContainerOverrides + ".env"
					}
				}
			}
		}
	}
	if rawPO, ok := dw.Spec.Template.Attributes[AttrPodOverrides]; ok {
		if specMap, ok := asMap(rawPO)["spec"].(map[string]any); ok {
			for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
				if list, ok := specMap[field].([]any); ok {
					for _, c := range list {
						if envs, ok := asMap(c)["env"].([]any); ok {
							for _, item := range envs {
								if name, _ := asMap(item)["name"].(string); isLowercaseProxyEnvName(name) {
									return name, fmt.Sprintf("%s.spec.%s.env", AttrPodOverrides, field)
								}
							}
						}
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

func stripLowercaseProxyRawEnvs(existing []any) ([]map[string]any, bool) {
	out := make([]map[string]any, 0, len(existing))
	changed := false
	for _, item := range existing {
		m := cloneMap(asMap(item))
		if name, _ := m["name"].(string); isLowercaseProxyEnvName(name) {
			changed = true
			continue
		}
		out = append(out, m)
	}
	return out, changed
}

func stripLowercaseProxyDevfileEnvs(existing []DevfileEnv) ([]DevfileEnv, bool) {
	out := make([]DevfileEnv, 0, len(existing))
	changed := false
	for _, e := range existing {
		if isLowercaseProxyEnvName(e.Name) {
			changed = true
			continue
		}
		out = append(out, e)
	}
	return out, changed
}

func buildMutationPatch(rawObj map[string]any, dw *DevWorkspace, p mutationParams) []JSONPatchOp {
	var ops []JSONPatchOp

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

	attrMap, hasAttrs := tmplMap["attributes"].(map[string]any)
	if !hasAttrs {
		ops = append(ops, JSONPatchOp{Op: "add", Path: "/spec/template/attributes", Value: map[string]any{}})
		attrMap = map[string]any{}
	}

	// Merge pod-overrides with unified app=che-workspace label, immutable copilot-access label,
	// HMAC policy stamp, automountServiceAccountToken=false, and PSS-restricted securityContext.
	podOverrides := cloneMap(asMap(attrMap[AttrPodOverrides]))
	poMeta := cloneMap(asMap(podOverrides["metadata"]))
	poLabels := cloneMap(asMap(poMeta["labels"]))
	poAnnotations := cloneMap(asMap(poMeta["annotations"]))
	poLabels[LabelWorkspaceApp] = ValueWorkspaceApp
	poLabels[LabelCopilotAccess] = p.copilotVal
	poAnnotations[AnnotationPolicyStamp] = p.policyStamp
	poMeta["labels"] = poLabels
	poMeta["annotations"] = poAnnotations
	podOverrides["metadata"] = poMeta

	poSpec := cloneMap(asMap(podOverrides["spec"]))
	poSpec["automountServiceAccountToken"] = false
	poSC := cloneMap(asMap(poSpec["securityContext"]))
	poSC["runAsNonRoot"] = true
	if _, exists := poSC["seccompProfile"]; !exists {
		poSC["seccompProfile"] = map[string]any{"type": "RuntimeDefault"}
	}
	poSpec["securityContext"] = poSC

	var proxyEnvs []DevfileEnv
	if p.copilotAllowed && p.copilotProxyURL != "" {
		proxyEnvs = []DevfileEnv{
			{Name: "HTTP_PROXY", Value: p.copilotProxyURL},
			{Name: "HTTPS_PROXY", Value: p.copilotProxyURL},
			{Name: "NO_PROXY", Value: p.noProxy},
		}
	}

	// Sanitize any containers / initContainers inside pod-overrides.spec (strip lowercase proxy overrides & enforce proxy Envs).
	for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
		if list, ok := poSpec[field].([]any); ok {
			newList := make([]any, 0, len(list))
			for _, item := range list {
				cMap := cloneMap(asMap(item))
				if _, hasEnv := cMap["env"]; hasEnv || len(proxyEnvs) > 0 {
					cMap["env"] = mergeRawEnvList(cMap["env"], proxyEnvs)
				}
				newList = append(newList, cMap)
			}
			poSpec[field] = newList
		}
	}
	podOverrides["spec"] = poSpec

	poPath := "/spec/template/attributes/" + escapeJSONPointer(AttrPodOverrides)
	poOp := "add"
	if _, exists := attrMap[AttrPodOverrides]; exists {
		poOp = "replace"
	}
	ops = append(ops, JSONPatchOp{Op: poOp, Path: poPath, Value: podOverrides})

	// Strip lowercase proxy overrides in container-overrides (and inject uppercase proxy env when Copilot is allowed).
	if len(proxyEnvs) > 0 {
		coMap := cloneMap(asMap(attrMap[AttrContainerOverrides]))
		coMap["env"] = mergeRawEnvList(coMap["env"], proxyEnvs)
		coPath := "/spec/template/attributes/" + escapeJSONPointer(AttrContainerOverrides)
		coOp := "add"
		if _, exists := attrMap[AttrContainerOverrides]; exists {
			coOp = "replace"
		}
		ops = append(ops, JSONPatchOp{Op: coOp, Path: coPath, Value: coMap})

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
	} else {
		// Even when Copilot is denied, strip any lowercase proxy overrides if user supplied them.
		if rawCO, exists := attrMap[AttrContainerOverrides]; exists {
			coMap := cloneMap(asMap(rawCO))
			if rawEnvs, ok := coMap["env"].([]any); ok {
				if cleaned, changed := stripLowercaseProxyRawEnvs(rawEnvs); changed {
					coMap["env"] = cleaned
					coPath := "/spec/template/attributes/" + escapeJSONPointer(AttrContainerOverrides)
					ops = append(ops, JSONPatchOp{Op: "replace", Path: coPath, Value: coMap})
				}
			}
		}
		for idx, comp := range dw.Spec.Template.Components {
			if comp.Container == nil || len(comp.Container.Env) == 0 {
				continue
			}
			if cleaned, changed := stripLowercaseProxyDevfileEnvs(comp.Container.Env); changed {
				envPath := fmt.Sprintf("/spec/template/components/%d/container/env", idx)
				ops = append(ops, JSONPatchOp{Op: "replace", Path: envPath, Value: cleaned})
			}
		}
	}

	// Strip lowercase proxy overrides from commands[].exec.env if present.
	for idx, cmd := range dw.Spec.Template.Commands {
		if cmd.Exec == nil || len(cmd.Exec.Env) == 0 {
			continue
		}
		if cleaned, changed := stripLowercaseProxyDevfileEnvs(cmd.Exec.Env); changed {
			envPath := fmt.Sprintf("/spec/template/commands/%d/exec/env", idx)
			ops = append(ops, JSONPatchOp{Op: "replace", Path: envPath, Value: cleaned})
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

// mergeDevfileEnv strips all case-insensitive proxy env variants (`http_proxy`, `no_proxy`,
// `all_proxy`, etc.) before merging authoritative uppercase proxy settings.
func mergeDevfileEnv(existing []DevfileEnv, injected []DevfileEnv) []DevfileEnv {
	out := make([]DevfileEnv, 0, len(existing)+len(injected))
	index := make(map[string]int, len(existing))
	for _, e := range existing {
		if isProxyEnvVarName(e.Name) {
			continue
		}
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
			name, _ := m["name"].(string)
			if isProxyEnvVarName(name) {
				continue
			}
			if name != "" {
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
	return strings.ReplaceAll(token, "/", "~1")
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok && m != nil {
		return m
	}
	return map[string]any{}
}

func cloneMap(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src))
	for k, v := range src {
		switch typed := v.(type) {
		case map[string]any:
			dst[k] = cloneMap(typed)
		default:
			dst[k] = v
		}
	}
	return dst
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}
