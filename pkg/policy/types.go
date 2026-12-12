// SPDX-License-Identifier: EPL-2.0

package policy

import (
	"encoding/json"
	"regexp"
)

const (
	// AdmissionReviewAPIVersion is the Kubernetes admission API version served by this webhook.
	AdmissionReviewAPIVersion = "admission.k8s.io/v1"
	// AdmissionReviewKind is the Kubernetes AdmissionReview kind.
	AdmissionReviewKind = "AdmissionReview"

	// LabelCopilotAccess is the immutable pod label enforced by zero-trust NetworkPolicies.
	LabelCopilotAccess = "ai.che.eclipse.org/copilot-access"
	// LabelWorkspaceApp is the unified workspace pod label selected by K8s & Calico NetworkPolicies.
	LabelWorkspaceApp = "app"
	// ValueWorkspaceApp is the canonical value for LabelWorkspaceApp ("che-workspace").
	ValueWorkspaceApp = "che-workspace"
	// AnnotationPolicyStamp carries an HMAC-SHA256 signature proving the webhook
	// stamped LabelCopilotAccess rather than a user attempting to spoof it.
	AnnotationPolicyStamp = "ai.che.eclipse.org/policy-stamp"

	// AnnotationTemplateName is the primary DevWorkspace annotation identifying its catalog template.
	AnnotationTemplateName = "che.eclipse.org/template-name"
	// AnnotationRBACTemplateName is an alternate catalog template annotation key.
	AnnotationRBACTemplateName = "rbac.che.eclipse.org/template-name"

	// AttrPodOverrides is the DevWorkspace attribute key for pod metadata/spec overrides.
	AttrPodOverrides = "controller.devfile.io/pod-overrides"
	// AttrContainerOverrides is the DevWorkspace attribute key for container overrides.
	AttrContainerOverrides = "controller.devfile.io/container-overrides"

	// VarWorkspaceOwnerUPN is the Devfile v2 variable stamped with the owning Entra ID UPN.
	VarWorkspaceOwnerUPN = "CHE_WORKSPACE_OWNER_UPN"

	// EntraGroupPrefix is the standard kube-apiserver --oidc-groups-prefix value.
	EntraGroupPrefix = "entra-group:"
	// EntraUserPrefix is the standard kube-apiserver --oidc-username-prefix value.
	EntraUserPrefix = "entra:"
)

// DefaultForbiddenBYOAIEnvVars lists third-party AI API key environment variables
// blocked under GitHub Copilot Enterprise-only AI governance.
var DefaultForbiddenBYOAIEnvVars = []string{
	"OPENAI_API_KEY",
	"ANTHROPIC_API_KEY",
	"GEMINI_API_KEY",
	"AZURE_OPENAI_API_KEY",
	"COHERE_API_KEY",
	"MISTRAL_API_KEY",
}

// AdmissionReview is a clean-room representation of Kubernetes admission.k8s.io/v1 AdmissionReview.
type AdmissionReview struct {
	APIVersion string             `json:"apiVersion"`
	Kind       string             `json:"kind"`
	Request    *AdmissionRequest  `json:"request,omitempty"`
	Response   *AdmissionResponse `json:"response,omitempty"`
}

// AdmissionRequest models Kubernetes admission.k8s.io/v1 AdmissionRequest.
type AdmissionRequest struct {
	UID         string               `json:"uid"`
	Kind        GroupVersionKind     `json:"kind,omitempty"`
	Resource    GroupVersionResource `json:"resource,omitempty"`
	SubResource string               `json:"subResource,omitempty"`
	Name        string               `json:"name,omitempty"`
	Namespace   string               `json:"namespace,omitempty"`
	Operation   string               `json:"operation"`
	UserInfo    UserInfo             `json:"userInfo"`
	Object      json.RawMessage      `json:"object,omitempty"`
	OldObject   json.RawMessage      `json:"oldObject,omitempty"`
	DryRun      *bool                `json:"dryRun,omitempty"`
}

// AdmissionResponse models Kubernetes admission.k8s.io/v1 AdmissionResponse.
type AdmissionResponse struct {
	UID       string  `json:"uid"`
	Allowed   bool    `json:"allowed"`
	Status    *Status `json:"status,omitempty"`
	Patch     []byte  `json:"patch,omitempty"`
	PatchType *string `json:"patchType,omitempty"`
}

// GroupVersionKind identifies a Kubernetes API object kind.
type GroupVersionKind struct {
	Group   string `json:"group,omitempty"`
	Version string `json:"version,omitempty"`
	Kind    string `json:"kind,omitempty"`
}

// GroupVersionResource identifies a Kubernetes API resource.
type GroupVersionResource struct {
	Group    string `json:"group,omitempty"`
	Version  string `json:"version,omitempty"`
	Resource string `json:"resource,omitempty"`
}

// UserInfo holds the authenticated Kubernetes/OIDC caller identity.
type UserInfo struct {
	Username string              `json:"username,omitempty"`
	UID      string              `json:"uid,omitempty"`
	Groups   []string            `json:"groups,omitempty"`
	Extra    map[string][]string `json:"extra,omitempty"`
}

// Status holds a Kubernetes admission denial status payload.
type Status struct {
	Message string `json:"message,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Code    int32  `json:"code,omitempty"`
}

// JSONPatchOp represents a single RFC 6902 JSON Patch operation.
type JSONPatchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

// PolicyConfig defines the enterprise Entra ID template RBAC and Copilot AI policy catalog.
type PolicyConfig struct {
	RequireCatalogTemplate bool                    `yaml:"requireCatalogTemplate" json:"requireCatalogTemplate"`
	TemplateAnnotationKey  string                  `yaml:"templateAnnotationKey" json:"templateAnnotationKey"`
	CopilotEntraGroups     []string                `yaml:"copilotEntraGroups" json:"copilotEntraGroups"`
	CopilotProxyURL        string                  `yaml:"copilotProxyURL" json:"copilotProxyURL"`
	NoProxy                string                  `yaml:"noProxy" json:"noProxy"`
	BlockThirdPartyAI      *bool                   `yaml:"blockThirdPartyAI,omitempty" json:"blockThirdPartyAI,omitempty"`
	ForbiddenEnvVars       []string                `yaml:"forbiddenEnvVars" json:"forbiddenEnvVars"`
	Templates              map[string]TemplateRule `yaml:"templates" json:"templates"`
}

// TemplateRule configures Entra ID group RBAC, Copilot eligibility, and typed
// Devfile parameters for a registered catalog template.
type TemplateRule struct {
	AllowedEntraGroups []string                   `yaml:"allowedEntraGroups" json:"allowedEntraGroups"`
	CopilotPolicy      string                     `yaml:"copilotPolicy" json:"copilotPolicy"` // "allowed" | "denied" | "group-required"
	Parameters         map[string]ParameterSchema `yaml:"parameters" json:"parameters"`
}

// ParameterSchema validates and defaults a typed template parameter stored in
// Devfile v2 spec.template.variables.
type ParameterSchema struct {
	Type     string   `yaml:"type" json:"type"` // "string" | "number" | "bool"
	Required bool     `yaml:"required" json:"required"`
	Default  string   `yaml:"default" json:"default"`
	Options  []string `yaml:"options" json:"options"`
	Regex    string   `yaml:"regex" json:"regex"`
	Min      *float64 `yaml:"min" json:"min"`
	Max      *float64 `yaml:"max" json:"max"`

	compiledRegex *regexp.Regexp
}

// DevWorkspace is a structural projection of workspace.devfile.io/v1alpha2 DevWorkspace.
type DevWorkspace struct {
	APIVersion string           `json:"apiVersion,omitempty"`
	Kind       string           `json:"kind,omitempty"`
	Metadata   ObjectMeta       `json:"metadata"`
	Spec       DevWorkspaceSpec `json:"spec"`
}

// ObjectMeta models standard Kubernetes object metadata.
type ObjectMeta struct {
	Name         string            `json:"name,omitempty"`
	GenerateName string            `json:"generateName,omitempty"`
	Namespace    string            `json:"namespace,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

// DevWorkspaceSpec models DevWorkspace spec fields inspected or patched by policy.
type DevWorkspaceSpec struct {
	Started  *bool                    `json:"started,omitempty"`
	Template DevWorkspaceTemplateSpec `json:"template"`
}

// DevWorkspaceTemplateSpec models the embedded Devfile v2 template spec.
type DevWorkspaceTemplateSpec struct {
	Attributes map[string]any     `json:"attributes,omitempty"`
	Variables  map[string]string  `json:"variables,omitempty"`
	Components []DevfileComponent `json:"components,omitempty"`
	Commands   []DevfileCommand   `json:"commands,omitempty"`
}

// DevfileCommand models a command entry in a Devfile v2 template.
type DevfileCommand struct {
	ID   string              `json:"id,omitempty"`
	Exec *DevfileExecCommand `json:"exec,omitempty"`
}

// DevfileExecCommand models an exec command in a Devfile v2 template.
type DevfileExecCommand struct {
	Component   string       `json:"component,omitempty"`
	CommandLine string       `json:"commandLine,omitempty"`
	WorkingDir  string       `json:"workingDir,omitempty"`
	Env         []DevfileEnv `json:"env,omitempty"`
}

// DevfileComponent models a component entry in a Devfile v2 template.
type DevfileComponent struct {
	Name      string            `json:"name"`
	Container *DevfileContainer `json:"container,omitempty"`
}

// DevfileContainer models a container component in a Devfile v2 template.
type DevfileContainer struct {
	Image   string           `json:"image,omitempty"`
	Env     []DevfileEnv     `json:"env,omitempty"`
	EnvFrom []map[string]any `json:"envFrom,omitempty"`
}

// DevfileEnv models a name/value environment variable pair in a Devfile v2 container.
type DevfileEnv struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
