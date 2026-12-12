// SPDX-License-Identifier: EPL-2.0

package policy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
)

const samplePolicyYAML = `
requireCatalogTemplate: true
templateAnnotationKey: che.eclipse.org/template-name
copilotEntraGroups:
  - entra-group:11111111-1111-1111-1111-111111111111
copilotProxyURL: http://che-copilot-egress-proxy.che-extensions.svc.cluster.local:3128
noProxy: localhost,127.0.0.1,.svc,.cluster.local
templates:
  java-backend-copilot:
    allowedEntraGroups:
      - entra-group:22222222-2222-2222-2222-222222222222
    copilotPolicy: group-required
    parameters:
      JDK_VERSION:
        type: string
        options: ["17", "21"]
        default: "21"
      MAVEN_THREADS:
        type: number
        min: 1
        max: 16
        default: "4"
      ENABLE_DEBUG:
        type: bool
        default: "false"
      SERVICE_NAME:
        type: string
        required: true
        regex: "^[a-z][a-z0-9-]{2,30}$"
  restricted-no-ai-finance:
    allowedEntraGroups:
      - entra-group:33333333-3333-3333-3333-333333333333
    copilotPolicy: denied
`

func newTestPolicyServer(t *testing.T) (*Server, *audit.Logger) {
	t.Helper()
	cfg, err := ParseConfigYAML([]byte(samplePolicyYAML))
	if err != nil {
		t.Fatalf("ParseConfigYAML: %v", err)
	}
	store, err := NewConfigStore(cfg)
	if err != nil {
		t.Fatalf("NewConfigStore: %v", err)
	}
	auditLogger, err := audit.NewLogger(audit.Config{RingCapacity: 128})
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	t.Cleanup(func() { _ = auditLogger.Close() })

	engine, err := NewEngine(store,
		WithAuditRecorder(auditLogger),
		WithStampSecret([]byte("unit-test-hmac-secret-32-bytes!!")),
	)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return NewServer(engine, auditLogger), auditLogger
}

func postAdmissionReview(t *testing.T, handler http.Handler, path string, req *AdmissionRequest) *AdmissionResponse {
	t.Helper()
	review := AdmissionReview{
		APIVersion: AdmissionReviewAPIVersion,
		Kind:       AdmissionReviewKind,
		Request:    req,
	}
	body, err := json.Marshal(review)
	if err != nil {
		t.Fatalf("marshal AdmissionReview: %v", err)
	}
	httpReq := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	httpReq.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httpReq)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from %s, got %d: %s", path, rec.Code, rec.Body.String())
	}

	var respReview AdmissionReview
	if err := json.Unmarshal(rec.Body.Bytes(), &respReview); err != nil {
		t.Fatalf("decode AdmissionReview response: %v", err)
	}
	if respReview.Response == nil {
		t.Fatalf("missing response in AdmissionReview")
	}
	if respReview.Response.UID != req.UID {
		t.Fatalf("UID mismatch: want %q, got %q", req.UID, respReview.Response.UID)
	}
	return respReview.Response
}

func TestEntraGroupTemplateAllowAndDeny(t *testing.T) {
	t.Parallel()
	srv, auditLogger := newTestPolicyServer(t)
	h := srv.Handler()

	dwJSON := []byte(`{
		"apiVersion": "workspace.devfile.io/v1alpha2",
		"kind": "DevWorkspace",
		"metadata": {
			"name": "orders-api",
			"namespace": "alice-che",
			"annotations": {
				"che.eclipse.org/template-name": "java-backend-copilot"
			}
		},
		"spec": {
			"started": true,
			"template": {
				"variables": {
					"SERVICE_NAME": "orders-svc"
				},
				"components": [
					{
						"name": "tools",
						"container": {"image": "registry.internal/java-dev:21"}
					}
				]
			}
		}
	}`)

	// 1. User NOT in allowed Entra group -> DENIED + template.denied audit event.
	denyResp := postAdmissionReview(t, h, "/validate", &AdmissionRequest{
		UID:       "uid-deny-group",
		Operation: "CREATE",
		Namespace: "alice-che",
		UserInfo: UserInfo{
			Username: "entra:bob@contoso.com",
			Groups:   []string{"entra-group:99999999-9999-9999-9999-999999999999"},
		},
		Object: dwJSON,
	})
	if denyResp.Allowed {
		t.Fatalf("expected admission DENY for unauthorized Entra group")
	}
	if denyResp.Status == nil || !strings.Contains(denyResp.Status.Message, "not a member") {
		t.Fatalf("unexpected deny status: %+v", denyResp.Status)
	}

	deniedEvts := auditLogger.Recent(10, audit.Filter{Action: "template.denied"})
	if len(deniedEvts) != 1 || deniedEvts[0].Outcome != "denied" {
		t.Fatalf("expected 1 template.denied audit event, got %+v", deniedEvts)
	}

	// 2. Unregistered template with requireCatalogTemplate=true -> DENIED.
	unknownDW := []byte(`{
		"metadata": {
			"name": "rogue-ws",
			"namespace": "bob-che",
			"annotations": {"che.eclipse.org/template-name": "unapproved-template"}
		},
		"spec": {"template": {}}
	}`)
	unknownResp := postAdmissionReview(t, h, "/validate", &AdmissionRequest{
		UID:       "uid-unknown-template",
		Operation: "CREATE",
		Namespace: "bob-che",
		UserInfo: UserInfo{
			Username: "entra:bob@contoso.com",
			Groups:   []string{"entra-group:22222222-2222-2222-2222-222222222222"},
		},
		Object: unknownDW,
	})
	if unknownResp.Allowed {
		t.Fatalf("expected admission DENY for unregistered template")
	}

	// 3. Authorized Entra group (matching raw OID too) -> ALLOWED.
	allowResp := postAdmissionReview(t, h, "/validate", &AdmissionRequest{
		UID:       "uid-allow-group",
		Operation: "CREATE",
		Namespace: "alice-che",
		UserInfo: UserInfo{
			Username: "entra:alice@contoso.com",
			Groups:   []string{"22222222-2222-2222-2222-222222222222"},
		},
		Object: dwJSON,
	})
	if !allowResp.Allowed {
		t.Fatalf("expected admission ALLOW for authorized Entra group, got status: %+v", allowResp.Status)
	}
}

func TestSpoofedCopilotLabelAndBYOAIKeysRejected(t *testing.T) {
	t.Parallel()
	srv, auditLogger := newTestPolicyServer(t)
	h := srv.Handler()

	// 1. Spoofed ai.che.eclipse.org/copilot-access in pod-overrides must be rejected on BOTH /mutate and /validate.
	spoofedDW := []byte(`{
		"metadata": {
			"name": "spoof-ws",
			"namespace": "alice-che",
			"annotations": {"che.eclipse.org/template-name": "restricted-no-ai-finance"}
		},
		"spec": {
			"template": {
				"attributes": {
					"controller.devfile.io/pod-overrides": {
						"metadata": {
							"labels": {
								"ai.che.eclipse.org/copilot-access": "true"
							}
						}
					}
				}
			}
		}
	}`)

	for _, endpoint := range []string{"/mutate", "/validate"} {
		resp := postAdmissionReview(t, h, endpoint, &AdmissionRequest{
			UID:       "uid-spoof-" + endpoint,
			Operation: "CREATE",
			Namespace: "alice-che",
			UserInfo: UserInfo{
				Username: "entra:alice@contoso.com",
				Groups:   []string{"entra-group:33333333-3333-3333-3333-333333333333"},
			},
			Object: spoofedDW,
		})
		if resp.Allowed {
			t.Fatalf("expected %s to DENY spoofed copilot-access label", endpoint)
		}
		if resp.Status == nil || !strings.Contains(strings.ToLower(resp.Status.Message), "spoofing") {
			t.Fatalf("expected spoofing message from %s, got %+v", endpoint, resp.Status)
		}
	}

	// 2. BYO AI keys (OPENAI_API_KEY, ANTHROPIC_API_KEY, GEMINI_API_KEY, etc.) rejected in container env & variables.
	for _, key := range []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "AZURE_OPENAI_API_KEY", "COHERE_API_KEY", "MISTRAL_API_KEY"} {
		byoDW := []byte(`{
			"metadata": {
				"name": "byo-ws",
				"namespace": "alice-che",
				"annotations": {"che.eclipse.org/template-name": "java-backend-copilot"}
			},
			"spec": {
				"template": {
					"variables": {"SERVICE_NAME": "billing-api"},
					"components": [
						{
							"name": "dev",
							"container": {
								"image": "registry.internal/java-dev:21",
								"env": [{"name": "` + key + `", "value": "sk-secret"}]
							}
						}
					]
				}
			}
		}`)

		resp := postAdmissionReview(t, h, "/validate", &AdmissionRequest{
			UID:       "uid-byo-" + key,
			Operation: "CREATE",
			Namespace: "alice-che",
			UserInfo: UserInfo{
				Username: "entra:alice@contoso.com",
				Groups: []string{
					"entra-group:11111111-1111-1111-1111-111111111111",
					"entra-group:22222222-2222-2222-2222-222222222222",
				},
			},
			Object: byoDW,
		})
		if resp.Allowed {
			t.Fatalf("expected DENY when container injects %s", key)
		}
		if resp.Status == nil || !strings.Contains(resp.Status.Message, key) {
			t.Fatalf("expected deny message mentioning %s, got %+v", key, resp.Status)
		}
	}

	byoEvents := auditLogger.Recent(20, audit.Filter{Action: "policy.byo_ai.denied"})
	if len(byoEvents) != 6 {
		t.Fatalf("expected 6 policy.byo_ai.denied audit events, got %d", len(byoEvents))
	}
}

func TestMutateProducesValidRFC6902PatchAndPassesValidate(t *testing.T) {
	t.Parallel()
	srv, auditLogger := newTestPolicyServer(t)
	h := srv.Handler()

	rawDW := []byte(`{
		"apiVersion": "workspace.devfile.io/v1alpha2",
		"kind": "DevWorkspace",
		"metadata": {
			"name": "payments-svc",
			"namespace": "alice-che",
			"annotations": {
				"che.eclipse.org/template-name": "java-backend-copilot"
			}
		},
		"spec": {
			"started": true,
			"template": {
				"variables": {
					"SERVICE_NAME": "payments-api",
					"MAVEN_THREADS": "8"
				},
				"components": [
					{
						"name": "java-tools",
						"container": {
							"image": "registry.internal/java-dev:21",
							"env": [{"name": "JAVA_OPTS", "value": "-Xmx2g"}]
						}
					}
				]
			}
		}
	}`)

	userInfo := UserInfo{
		Username: "entra:alice@contoso.com",
		Groups: []string{
			"entra-group:11111111-1111-1111-1111-111111111111", // Copilot Enterprise group
			"entra-group:22222222-2222-2222-2222-222222222222", // Java template group
		},
	}

	mutateResp := postAdmissionReview(t, h, "/mutate", &AdmissionRequest{
		UID:       "uid-mutate-copilot-allowed",
		Operation: "CREATE",
		Namespace: "alice-che",
		UserInfo:  userInfo,
		Object:    rawDW,
	})
	if !mutateResp.Allowed {
		t.Fatalf("expected mutate ALLOW, got %+v", mutateResp.Status)
	}
	if mutateResp.PatchType == nil || *mutateResp.PatchType != "JSONPatch" {
		t.Fatalf("expected JSONPatch patchType, got %v", mutateResp.PatchType)
	}

	var ops []JSONPatchOp
	if err := json.Unmarshal(mutateResp.Patch, &ops); err != nil {
		t.Fatalf("unmarshal json patch: %v", err)
	}
	if len(ops) == 0 {
		t.Fatalf("expected non-empty JSON patch operations")
	}

	// Apply RFC 6902 patch onto the original JSON document and verify every mutated field.
	patchedJSON := applyRFC6902Patch(t, rawDW, ops)

	var patched DevWorkspace
	if err := json.Unmarshal(patchedJSON, &patched); err != nil {
		t.Fatalf("unmarshal patched DevWorkspace: %v", err)
	}

	// 1. Immutable pod-overrides label stamped as "true".
	labelVal, present, stampVal := extractPodOverrideCopilotState(&patched)
	if !present || labelVal != "true" {
		t.Fatalf("expected pod-overrides label %s=true, got present=%v val=%q", LabelCopilotAccess, present, labelVal)
	}
	if stampVal == "" {
		t.Fatalf("expected non-empty HMAC policy stamp")
	}

	// 2. Proxy env vars injected into container component and container-overrides.
	envMap := map[string]string{}
	for _, e := range patched.Spec.Template.Components[0].Container.Env {
		envMap[e.Name] = e.Value
	}
	if envMap["HTTP_PROXY"] != "http://che-copilot-egress-proxy.che-extensions.svc.cluster.local:3128" ||
		envMap["HTTPS_PROXY"] != "http://che-copilot-egress-proxy.che-extensions.svc.cluster.local:3128" ||
		envMap["NO_PROXY"] != "localhost,127.0.0.1,.svc,.cluster.local" ||
		envMap["JAVA_OPTS"] != "-Xmx2g" {
		t.Fatalf("unexpected container env after patch: %+v", envMap)
	}

	// 3. CHE_WORKSPACE_OWNER_UPN and resolved typed template variables stamped.
	vars := patched.Spec.Template.Variables
	if vars["CHE_WORKSPACE_OWNER_UPN"] != "alice@contoso.com" {
		t.Fatalf("expected CHE_WORKSPACE_OWNER_UPN=alice@contoso.com, got %q", vars["CHE_WORKSPACE_OWNER_UPN"])
	}
	if vars["JDK_VERSION"] != "21" || vars["MAVEN_THREADS"] != "8" || vars["ENABLE_DEBUG"] != "false" || vars["SERVICE_NAME"] != "payments-api" {
		t.Fatalf("unexpected resolved Devfile variables: %+v", vars)
	}

	// 4. Feed the mutated object into /validate (mirroring Kubernetes admission order) -> MUST PASS!
	valResp := postAdmissionReview(t, h, "/validate", &AdmissionRequest{
		UID:       "uid-validate-after-mutate",
		Operation: "CREATE",
		Namespace: "alice-che",
		UserInfo:  userInfo,
		Object:    patchedJSON,
	})
	if !valResp.Allowed {
		t.Fatalf("expected /validate to ALLOW legitimately mutated DevWorkspace, got: %+v", valResp.Status)
	}

	// 5. Verify audit events were emitted for copilot.label.assigned and workspace.admitted.
	labelEvents := auditLogger.Recent(10, audit.Filter{Action: "copilot.label.assigned"})
	if len(labelEvents) != 1 {
		t.Fatalf("expected 1 copilot.label.assigned event, got %d", len(labelEvents))
	}
	admittedEvents := auditLogger.Recent(10, audit.Filter{Action: "workspace.admitted"})
	if len(admittedEvents) < 2 {
		t.Fatalf("expected at least 2 workspace.admitted events (mutate+validate), got %d", len(admittedEvents))
	}
}

func TestMutateCopilotDeniedTemplateStampsFalseAndSkipsProxy(t *testing.T) {
	t.Parallel()
	srv, _ := newTestPolicyServer(t)
	h := srv.Handler()

	rawDW := []byte(`{
		"metadata": {
			"name": "ledger-ws",
			"namespace": "alice-che",
			"annotations": {"che.eclipse.org/template-name": "restricted-no-ai-finance"}
		},
		"spec": {
			"template": {
				"components": [
					{"name": "tools", "container": {"image": "registry.internal/finance:1"}}
				]
			}
		}
	}`)

	// Even though user is in copilotEntraGroups, template has copilotPolicy: denied -> label MUST be "false"!
	resp := postAdmissionReview(t, h, "/mutate", &AdmissionRequest{
		UID:       "uid-finance-denied-copilot",
		Operation: "CREATE",
		Namespace: "alice-che",
		UserInfo: UserInfo{
			Username: "entra:alice@contoso.com",
			Groups: []string{
				"entra-group:11111111-1111-1111-1111-111111111111", // Copilot group
				"entra-group:33333333-3333-3333-3333-333333333333", // Finance template group
			},
		},
		Object: rawDW,
	})
	if !resp.Allowed {
		t.Fatalf("expected mutate ALLOW for finance template, got %+v", resp.Status)
	}
	var ops []JSONPatchOp
	if err := json.Unmarshal(resp.Patch, &ops); err != nil {
		t.Fatalf("unmarshal patch: %v", err)
	}
	patchedJSON := applyRFC6902Patch(t, rawDW, ops)
	var patched DevWorkspace
	if err := json.Unmarshal(patchedJSON, &patched); err != nil {
		t.Fatalf("unmarshal patched: %v", err)
	}

	labelVal, present, _ := extractPodOverrideCopilotState(&patched)
	if !present || labelVal != "false" {
		t.Fatalf("expected copilot-access=false for copilotPolicy=denied template, got present=%v val=%q", present, labelVal)
	}
	if len(patched.Spec.Template.Components[0].Container.Env) != 0 {
		t.Fatalf("expected no proxy env injected when copilotAllowed=false, got %+v", patched.Spec.Template.Components[0].Container.Env)
	}
}

func TestTypedParameterValidationErrors(t *testing.T) {
	t.Parallel()
	srv, _ := newTestPolicyServer(t)
	h := srv.Handler()

	cases := []struct {
		name string
		vars string
	}{
		{name: "missing required SERVICE_NAME", vars: `{}`},
		{name: "regex violation on SERVICE_NAME", vars: `{"SERVICE_NAME":"INVALID_UPPER"}`},
		{name: "invalid option on JDK_VERSION", vars: `{"SERVICE_NAME":"valid-svc","JDK_VERSION":"8"}`},
		{name: "number above max on MAVEN_THREADS", vars: `{"SERVICE_NAME":"valid-svc","MAVEN_THREADS":"64"}`},
		{name: "invalid bool on ENABLE_DEBUG", vars: `{"SERVICE_NAME":"valid-svc","ENABLE_DEBUG":"maybe"}`},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			dw := []byte(`{
				"metadata": {
					"name": "param-test",
					"namespace": "alice-che",
					"annotations": {"che.eclipse.org/template-name": "java-backend-copilot"}
				},
				"spec": {"template": {"variables": ` + tc.vars + `}}
			}`)
			resp := postAdmissionReview(t, h, "/validate", &AdmissionRequest{
				UID:       "uid-" + tc.name,
				Operation: "CREATE",
				Namespace: "alice-che",
				UserInfo: UserInfo{
					Username: "entra:alice@contoso.com",
					Groups:   []string{"entra-group:22222222-2222-2222-2222-222222222222"},
				},
				Object: dw,
			})
			if resp.Allowed {
				t.Fatalf("case %q: expected parameter validation DENY", tc.name)
			}
		})
	}
}

func TestPolicyHardening_PodAdmissionCommandsEnvFromPrivEscAndLowercaseProxy(t *testing.T) {
	t.Parallel()
	srv, _ := newTestPolicyServer(t)
	h := srv.Handler()

	authorizedUser := UserInfo{
		Username: "entra:alice@contoso.com",
		Groups: []string{
			"entra-group:11111111-1111-1111-1111-111111111111",
			"entra-group:22222222-2222-2222-2222-222222222222",
		},
	}

	// 1. BYO AI keys inside spec.template.commands[].exec.env MUST be denied!
	cmdBYO := []byte(`{
		"metadata": {"name": "cmd-byo", "namespace": "alice-che", "annotations": {"che.eclipse.org/template-name": "java-backend-copilot"}},
		"spec": {
			"template": {
				"variables": {"SERVICE_NAME": "orders-svc"},
				"commands": [{"id": "run", "exec": {"component": "dev", "commandLine": "python app.py", "env": [{"name": "OPENAI_API_KEY", "value": "sk-cmd"}]}}]
			}
		}
	}`)
	if resp := postAdmissionReview(t, h, "/validate", &AdmissionRequest{UID: "u-cmd", Operation: "CREATE", Namespace: "alice-che", UserInfo: authorizedUser, Object: cmdBYO}); resp.Allowed {
		t.Fatal("expected BYO key in spec.template.commands[].exec.env to be denied")
	}

	// 2. Arbitrary envFrom secretRef MUST be denied!
	envFromBYO := []byte(`{
		"metadata": {"name": "ef-byo", "namespace": "alice-che", "annotations": {"che.eclipse.org/template-name": "java-backend-copilot"}},
		"spec": {
			"template": {
				"variables": {"SERVICE_NAME": "orders-svc"},
				"components": [{"name": "dev", "container": {"image": "img:1", "envFrom": [{"secretRef": {"name": "my-openai-secret"}}]}}]
			}
		}
	}`)
	if resp := postAdmissionReview(t, h, "/validate", &AdmissionRequest{UID: "u-ef", Operation: "CREATE", Namespace: "alice-che", UserInfo: authorizedUser, Object: envFromBYO}); resp.Allowed {
		t.Fatal("expected arbitrary envFrom secretRef to be denied")
	}

	// 3. Privileged / hostNetwork / hostPath / runAsUser:0 in pod-overrides MUST be denied!
	for name, poSpec := range map[string]string{
		"privileged":  `{"containers":[{"name":"c","securityContext":{"privileged":true}}]}`,
		"hostNetwork": `{"hostNetwork":true}`,
		"hostPath":    `{"volumes":[{"name":"hp","hostPath":{"path":"/"}}]}`,
		"rootUID":     `{"securityContext":{"runAsUser":0}}`,
		"automountSA": `{"automountServiceAccountToken":true}`,
	} {
		privDW := []byte(`{
			"metadata": {"name": "priv-ws", "namespace": "alice-che", "annotations": {"che.eclipse.org/template-name": "java-backend-copilot"}},
			"spec": {
				"template": {
					"variables": {"SERVICE_NAME": "orders-svc"},
					"attributes": {"controller.devfile.io/pod-overrides": {"spec": ` + poSpec + `}}
				}
			}
		}`)
		if resp := postAdmissionReview(t, h, "/validate", &AdmissionRequest{UID: "u-" + name, Operation: "CREATE", Namespace: "alice-che", UserInfo: authorizedUser, Object: privDW}); resp.Allowed {
			t.Fatalf("expected dangerous pod-overrides (%s) to be denied", name)
		}
	}

	// 4. Lowercase no_proxy="*" / https_proxy MUST be stripped on /mutate and unified app=che-workspace stamped!
	lowerProxyDW := []byte(`{
		"metadata": {"name": "lower-proxy", "namespace": "alice-che", "annotations": {"che.eclipse.org/template-name": "java-backend-copilot"}},
		"spec": {
			"template": {
				"variables": {"SERVICE_NAME": "orders-svc"},
				"components": [{
					"name": "dev",
					"container": {
						"image": "img:1",
						"env": [
							{"name": "no_proxy", "value": "*"},
							{"name": "https_proxy", "value": "http://evil.proxy:8080"},
							{"name": "KEEP_ME", "value": "1"}
						]
					}
				}]
			}
		}
	}`)
	mutResp := postAdmissionReview(t, h, "/mutate", &AdmissionRequest{UID: "u-lower", Operation: "CREATE", Namespace: "alice-che", UserInfo: authorizedUser, Object: lowerProxyDW})
	if !mutResp.Allowed {
		t.Fatalf("expected mutate ALLOW, got %+v", mutResp.Status)
	}
	var ops []JSONPatchOp
	_ = json.Unmarshal(mutResp.Patch, &ops)
	patchedRaw := applyRFC6902Patch(t, lowerProxyDW, ops)
	var patchedDW DevWorkspace
	_ = json.Unmarshal(patchedRaw, &patchedDW)
	for _, e := range patchedDW.Spec.Template.Components[0].Container.Env {
		if e.Name == "no_proxy" || e.Name == "https_proxy" {
			t.Fatalf("expected lowercase proxy env %s stripped, got %+v", e.Name, patchedDW.Spec.Template.Components[0].Container.Env)
		}
	}
	poMap := asMap(patchedDW.Spec.Template.Attributes[AttrPodOverrides])
	poLabels := asMap(asMap(poMap["metadata"])["labels"])
	if poLabels["app"] != "che-workspace" {
		t.Fatalf("expected unified app=che-workspace label in pod-overrides, got %+v", poLabels)
	}

	// 5. Direct v1/Pod & pods/ephemeralcontainers interception: blocks BYO AI key, blocks spoofed copilot-access=true, and stamps app=che-workspace + automountServiceAccountToken=false!
	ephemeralBYOPod := []byte(`{
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "ws-debug", "namespace": "alice-che"},
		"spec": {
			"containers": [{"name": "ws", "image": "busybox:1.37.0"}],
			"ephemeralContainers": [{"name": "debugger", "image": "busybox:1.37.0", "env": [{"name": "ANTHROPIC_API_KEY", "value": "sk-ant-123"}]}]
		}
	}`)
	if resp := postAdmissionReview(t, h, "/validate", &AdmissionRequest{
		UID:         "u-ephem",
		Kind:        GroupVersionKind{Version: "v1", Kind: "Pod"},
		Resource:    GroupVersionResource{Version: "v1", Resource: "pods"},
		SubResource: "ephemeralcontainers",
		Operation:   "UPDATE",
		Namespace:   "alice-che",
		UserInfo:    authorizedUser,
		Object:      ephemeralBYOPod,
	}); resp.Allowed {
		t.Fatal("expected ephemeralContainer with ANTHROPIC_API_KEY to be denied")
	}

	spoofedRawPod := []byte(`{
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "rogue-pod", "namespace": "alice-che", "labels": {"ai.che.eclipse.org/copilot-access": "true"}},
		"spec": {"containers": [{"name": "c", "image": "busybox:1.37.0"}]}
	}`)
	if resp := postAdmissionReview(t, h, "/validate", &AdmissionRequest{
		UID:       "u-spoof-pod",
		Kind:      GroupVersionKind{Version: "v1", Kind: "Pod"},
		Operation: "CREATE",
		Namespace: "alice-che",
		UserInfo:  authorizedUser,
		Object:    spoofedRawPod,
	}); resp.Allowed {
		t.Fatal("expected raw Pod with spoofed ai.che.eclipse.org/copilot-access=true to be denied")
	}

	cleanRawPod := []byte(`{
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "ws-raw", "namespace": "alice-che"},
		"spec": {"containers": [{"name": "c", "image": "busybox:1.37.0"}]}
	}`)
	podMut := postAdmissionReview(t, h, "/mutate", &AdmissionRequest{
		UID:       "u-clean-pod",
		Kind:      GroupVersionKind{Version: "v1", Kind: "Pod"},
		Operation: "CREATE",
		Namespace: "alice-che",
		UserInfo:  authorizedUser,
		Object:    cleanRawPod,
	})
	if !podMut.Allowed {
		t.Fatalf("expected clean raw Pod admitted on /mutate, got %+v", podMut.Status)
	}
	var podOps []JSONPatchOp
	_ = json.Unmarshal(podMut.Patch, &podOps)
	patchedPodRaw := applyRFC6902Patch(t, cleanRawPod, podOps)
	if !strings.Contains(string(patchedPodRaw), `"app":"che-workspace"`) || !strings.Contains(string(patchedPodRaw), `"automountServiceAccountToken":false`) {
		t.Fatalf("expected app=che-workspace and automountServiceAccountToken=false on mutated Pod, got %s", string(patchedPodRaw))
	}
}

// applyRFC6902Patch applies add/replace JSON Patch operations to verify RFC 6902 validity.
func applyRFC6902Patch(t *testing.T, doc []byte, ops []JSONPatchOp) []byte {
	t.Helper()
	var root any
	if err := json.Unmarshal(doc, &root); err != nil {
		t.Fatalf("unmarshal base doc: %v", err)
	}

	for _, op := range ops {
		if !strings.HasPrefix(op.Path, "/") {
			t.Fatalf("invalid json pointer %q", op.Path)
		}
		rawTokens := strings.Split(op.Path[1:], "/")
		tokens := make([]string, len(rawTokens))
		for i, tok := range rawTokens {
			tok = strings.ReplaceAll(tok, "~1", "/")
			tok = strings.ReplaceAll(tok, "~0", "~")
			tokens[i] = tok
		}

		// Round-trip Value through JSON so types match json.Unmarshal semantics.
		valBytes, err := json.Marshal(op.Value)
		if err != nil {
			t.Fatalf("marshal patch value for %s: %v", op.Path, err)
		}
		var val any
		if err := json.Unmarshal(valBytes, &val); err != nil {
			t.Fatalf("unmarshal patch value for %s: %v", op.Path, err)
		}

		cur := root
		for i := 0; i < len(tokens)-1; i++ {
			tok := tokens[i]
			switch node := cur.(type) {
			case map[string]any:
				next, exists := node[tok]
				if !exists {
					t.Fatalf("missing parent path segment %q while applying %s %s", tok, op.Op, op.Path)
				}
				cur = next
			case []any:
				idx, err := strconv.Atoi(tok)
				if err != nil || idx < 0 || idx >= len(node) {
					t.Fatalf("invalid array index %q while applying %s %s", tok, op.Op, op.Path)
				}
				cur = node[idx]
			default:
				t.Fatalf("unexpected non-container at %q while applying %s %s", tok, op.Op, op.Path)
			}
		}

		leaf := tokens[len(tokens)-1]
		switch parent := cur.(type) {
		case map[string]any:
			if op.Op == "replace" {
				if _, exists := parent[leaf]; !exists {
					t.Fatalf("RFC 6902 replace target %q does not exist", op.Path)
				}
			}
			parent[leaf] = val
		default:
			t.Fatalf("unsupported leaf parent type for %s %s", op.Op, op.Path)
		}
	}

	out, err := json.Marshal(root)
	if err != nil {
		t.Fatalf("marshal patched doc: %v", err)
	}
	return out
}
