// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
	"github.com/elazzi/che-microk8s-extensions/pkg/buildlog"
	"github.com/elazzi/che-microk8s-extensions/pkg/enterprise"
	"github.com/elazzi/che-microk8s-extensions/pkg/insights"
	"github.com/elazzi/che-microk8s-extensions/pkg/lifecycle"
	"github.com/elazzi/che-microk8s-extensions/pkg/mcpserver"
	"github.com/elazzi/che-microk8s-extensions/pkg/portshare"
	"github.com/elazzi/che-microk8s-extensions/pkg/prebuild"
	"github.com/elazzi/che-microk8s-extensions/pkg/quotas"
	"github.com/elazzi/che-microk8s-extensions/pkg/scim"
	"github.com/elazzi/che-microk8s-extensions/pkg/templates"
)

func TestLifecycleAuthMiddleware_EnforcesInternalTokenHeartbeatTokenAndServiceAccountRBAC(t *testing.T) {
	entStore := enterprise.NewStore()
	auditorSA, auditorTok, err := entStore.CreateServiceAccount("siem-reader", "auditor", 30)
	if err != nil {
		t.Fatalf("create auditor SA: %v", err)
	}
	_, adminSATok, err := entStore.CreateServiceAccount("ci-root", "platform-admin", 30)
	if err != nil {
		t.Fatalf("create admin SA: %v", err)
	}

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"path":  r.URL.Path,
			"email": r.Header.Get("X-Forwarded-Email"),
			"role":  r.Header.Get("X-Che-Role"),
		})
	})

	guarded := newLifecycleAuthMiddleware("master-internal-secret-123", "pod-heartbeat-only-456", entStore, upstream)
	srv := httptest.NewServer(guarded)
	defer srv.Close()

	// 1. /healthz and /readyz remain public without tokens.
	for _, pub := range []string{"/healthz", "/readyz"} {
		resp, err := http.Get(srv.URL + pub)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("expected public %s -> 200, got %v %v", pub, err, resp)
		}
		resp.Body.Close()
	}

	// 2. Unauthenticated control-plane routes must fail closed with 401!
	for _, path := range []string{"/v1/ws", "/v1/audit", "/v1/service-accounts", "/v1/ssh-endpoints", "/v1/ssh-relay/stats", "/mcp"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected unauthenticated %s -> 401, got %v %v", path, err, resp)
		}
		resp.Body.Close()
	}

	// 3. Valid X-Che-Internal-Token grants internal control-plane access.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/ws", nil)
	req.Header.Set("X-Che-Internal-Token", "master-internal-secret-123")
	req.Header.Set("X-Forwarded-Email", "alice@corp.internal")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected valid X-Che-Internal-Token -> 200, got %v %v", err, resp)
	}
	resp.Body.Close()

	// 4. Least-privilege agent heartbeat token works ONLY on POST /v1/activity (and strips spoofed headers),
	//    and is REJECTED on all other control-plane routes!
	hbReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/activity", bytes.NewBufferString(`{}`))
	hbReq.Header.Set("X-Che-Agent-Token", "pod-heartbeat-only-456")
	hbReq.Header.Set("X-Forwarded-Email", "spoofed-admin@corp.internal")
	hbReq.Header.Set("X-Che-Role", "admin")
	hbResp, err := http.DefaultClient.Do(hbReq)
	if err != nil || hbResp.StatusCode != http.StatusOK {
		t.Fatalf("expected agent heartbeat token on POST /v1/activity -> 200, got %v %v", err, hbResp)
	}
	var hbEcho map[string]string
	_ = json.NewDecoder(hbResp.Body).Decode(&hbEcho)
	hbResp.Body.Close()
	if hbEcho["email"] != "" || hbEcho["role"] != "" {
		t.Fatalf("expected spoofed X-Forwarded-Email/X-Che-Role stripped on heartbeat request, got %+v", hbEcho)
	}

	hbAbuseReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/audit", nil)
	hbAbuseReq.Header.Set("X-Che-Internal-Token", "pod-heartbeat-only-456")
	hbAbuseResp, err := http.DefaultClient.Do(hbAbuseReq)
	if err != nil || hbAbuseResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected heartbeat token rejected (401) on /v1/audit, got %v %v", err, hbAbuseResp)
	}
	hbAbuseResp.Body.Close()

	// 5. Auditor Service Account token allows GET /v1/audit, strips spoofed X-Che-Role: admin,
	//    and blocks unauthorized endpoints (e.g. /v1/service-accounts or DELETE /v1/ws/victim) with 403!
	saAuditReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/audit", nil)
	saAuditReq.Header.Set("Authorization", "Bearer "+auditorTok)
	saAuditReq.Header.Set("X-Forwarded-Email", "spoofed@corp.internal")
	saAuditReq.Header.Set("X-Che-Role", "admin")
	saAuditResp, err := http.DefaultClient.Do(saAuditReq)
	if err != nil || saAuditResp.StatusCode != http.StatusOK {
		t.Fatalf("expected auditor SA allowed on GET /v1/audit, got %v %v", err, saAuditResp)
	}
	var saEcho map[string]string
	_ = json.NewDecoder(saAuditResp.Body).Decode(&saEcho)
	saAuditResp.Body.Close()
	if saEcho["email"] != "sa:siem-reader" || saEcho["role"] != "service-account" {
		t.Fatalf("expected spoofed headers stripped and replaced with SA identity, got %+v", saEcho)
	}

	saForbiddenReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/service-accounts", bytes.NewBufferString(`{}`))
	saForbiddenReq.Header.Set("Authorization", "Bearer "+auditorTok)
	saForbiddenResp, _ := http.DefaultClient.Do(saForbiddenReq)
	saForbiddenResp.Body.Close()
	if saForbiddenResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected auditor SA blocked (403) on POST /v1/service-accounts, got %d", saForbiddenResp.StatusCode)
	}

	// Platform-admin SA has "*" permission.
	admSAReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/service-accounts", nil)
	admSAReq.Header.Set("Authorization", "Bearer "+adminSATok)
	admSAResp, _ := http.DefaultClient.Do(admSAReq)
	admSAResp.Body.Close()
	if admSAResp.StatusCode != http.StatusOK {
		t.Fatalf("expected platform-admin SA allowed (200), got %d", admSAResp.StatusCode)
	}

	// Revoking the auditor SA immediately denies subsequent requests with 401.
	revReq := httptest.NewRequest(http.MethodDelete, "/v1/service-accounts?id="+auditorSA.ID, nil)
	revRec := httptest.NewRecorder()
	entStore.HTTPHandler().ServeHTTP(revRec, revReq)

	revokedCheckReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/audit", nil)
	revokedCheckReq.Header.Set("Authorization", "Bearer "+auditorTok)
	revokedCheckResp, _ := http.DefaultClient.Do(revokedCheckReq)
	revokedCheckResp.Body.Close()
	if revokedCheckResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected revoked SA token rejected with 401, got %d", revokedCheckResp.StatusCode)
	}
}

func TestEnsureExtAuthKey_AutoGenerates0600KeyFile(t *testing.T) {
	dir := t.TempDir()
	k1, err := ensureExtAuthKey(dir, "")
	if err != nil || len(k1) != 64 {
		t.Fatalf("expected 64-char hex random key, got len=%d err=%v", len(k1), err)
	}
	info, err := os.Stat(filepath.Join(dir, ".extauth.key"))
	if err != nil {
		t.Fatalf("stat .extauth.key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on .extauth.key, got %o", info.Mode().Perm())
	}
	k2, err := ensureExtAuthKey(dir, "")
	if err != nil || k2 != k1 {
		t.Fatalf("expected stable persisted .extauth.key across restarts")
	}
}

func TestMCPTools_AdminGatingAndWorkspaceOwnerScoping(t *testing.T) {
	auditLog, _ := audit.NewLogger(audit.Config{RingCapacity: 16})
	_ = auditLog.Record(audit.Event{Action: "secret.siem.event", Actor: "admin@corp.internal", Outcome: "allowed"})
	ctrl, _ := lifecycle.NewController(lifecycle.Config{Patcher: &lifecycle.DryRunPatcher{}, Audit: auditLog})
	_, _ = ctrl.RecordActivity(lifecycle.ActivityHeartbeat{Workspace: "ws-alice", Namespace: "alice-che", Actor: "alice@corp.internal"})
	_, _ = ctrl.RecordActivity(lifecycle.ActivityHeartbeat{Workspace: "ws-bob", Namespace: "bob-che", Actor: "bob@corp.internal"})

	buildLogs := buildlog.NewStore(50, nil)
	_, _ = buildLogs.Append(buildlog.Entry{Workspace: "ws-alice", Message: "ALICE_PRIVATE_BUILD_SECRET"})

	resolveWS := func(ws string) (string, string, bool) {
		switch ws {
		case "ws-alice":
			return "alice@corp.internal", "10.220.0.10", true
		case "ws-bob":
			return "bob@corp.internal", "10.220.0.11", true
		default:
			return "", "", false
		}
	}

	mcpSrv := mcpserver.NewServer("che-microk8s-mcp", "1.0.0")
	registerMCPTools(
		mcpSrv,
		ctrl,
		nil,
		resolveWS,
		templates.NewRegistry(nil),
		prebuild.NewPool(nil, nil),
		portshare.NewManager(nil, nil),
		buildLogs,
		quotas.NewManager(quotas.GroupQuota{}),
		insights.NewStore(nil),
		scim.NewStore("tok", nil),
		auditLog,
	)

	// 1. Non-admin Bob calling admin-only che_audit_recent must be denied!
	bobAuditReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"che_audit_recent","arguments":{}}}`))
	bobAuditReq.Header.Set("X-Forwarded-Email", "bob@corp.internal")
	bobAuditReq.Header.Set("X-Che-Role", "user")
	bobAuditRec := httptest.NewRecorder()
	mcpSrv.ServeHTTP(bobAuditRec, bobAuditReq)
	if !bytes.Contains(bobAuditRec.Body.Bytes(), []byte("requires admin role")) || bytes.Contains(bobAuditRec.Body.Bytes(), []byte("secret.siem.event")) {
		t.Fatalf("expected non-admin denied from che_audit_recent, got %s", bobAuditRec.Body.String())
	}

	// 2. Non-admin Bob calling che_workspace_status sees ONLY ws-bob (never ws-alice)!
	bobWSReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"che_workspace_status","arguments":{}}}`))
	bobWSReq.Header.Set("X-Forwarded-Email", "bob@corp.internal")
	bobWSReq.Header.Set("X-Che-Role", "user")
	bobWSRec := httptest.NewRecorder()
	mcpSrv.ServeHTTP(bobWSRec, bobWSReq)
	if bytes.Contains(bobWSRec.Body.Bytes(), []byte("ws-alice")) || !bytes.Contains(bobWSRec.Body.Bytes(), []byte("ws-bob")) {
		t.Fatalf("expected che_workspace_status scoped strictly to bob, got %s", bobWSRec.Body.String())
	}

	// 3. Non-admin Bob calling che_build_logs on ws-alice gets an authorization error!
	bobLogReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"che_build_logs","arguments":{"workspace":"ws-alice"}}}`))
	bobLogReq.Header.Set("X-Forwarded-Email", "bob@corp.internal")
	bobLogReq.Header.Set("X-Che-Role", "user")
	bobLogRec := httptest.NewRecorder()
	mcpSrv.ServeHTTP(bobLogRec, bobLogReq)
	if bytes.Contains(bobLogRec.Body.Bytes(), []byte("ALICE_PRIVATE_BUILD_SECRET")) || !bytes.Contains(bobLogRec.Body.Bytes(), []byte("forbidden")) {
		t.Fatalf("expected Bob blocked from Alice's build logs via MCP, got %s", bobLogRec.Body.String())
	}
}
