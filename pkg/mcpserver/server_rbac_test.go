// SPDX-License-Identifier: EPL-2.0

package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMCPServer_CallerRBACContextAndErrorBranches(t *testing.T) {
	if id := CallerFromContext(context.Background()); id.Email != "" || id.Role != "" {
		t.Fatalf("expected empty CallerIdentity on bare context, got %+v", id)
	}

	srv := NewServer("", "")
	srv.RegisterTool(ToolDefinition{
		Name:        "public_whoami",
		Description: "Echoes caller identity from context",
	}, func(ctx context.Context, _ map[string]any) (any, error) {
		return CallerFromContext(ctx), nil
	})
	srv.RegisterTool(ToolDefinition{
		Name:        "admin_audit",
		Description: "Admin-only audit tool",
		AdminOnly:   true,
	}, func(_ context.Context, args map[string]any) (any, error) {
		if args["fail"] == true {
			return nil, errors.New("audit backend unavailable")
		}
		return map[string]string{"status": "audit-ok"}, nil
	})

	// Non-POST rejected with 405
	getRec := httptest.NewRecorder()
	srv.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/mcp", nil))
	if getRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /mcp, got %d", getRec.Code)
	}

	doRPC := func(body string, headers map[string]string) map[string]any {
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(body))
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected HTTP 200 for JSON-RPC, got %d", rec.Code)
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode rpc response: %v", err)
		}
		return out
	}

	// Parse error (-32700)
	if res := doRPC("{invalid", nil); res["error"] == nil {
		t.Fatalf("expected JSON-RPC parse error, got %+v", res)
	}

	// Unknown method (-32601)
	if res := doRPC(`{"jsonrpc":"2.0","id":1,"method":"prompts/list"}`, nil); res["error"] == nil {
		t.Fatalf("expected method not found error, got %+v", res)
	}

	// Developer tools/list hides AdminOnly tools
	devHdrs := map[string]string{
		"X-Forwarded-User":   "dev@corp.internal",
		"X-Forwarded-Groups": "local-devs, local-copilot",
		"X-Che-Role":         "user",
	}
	devList := doRPC(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, devHdrs)
	devTools := devList["result"].(map[string]any)["tools"].([]any)
	if len(devTools) != 1 {
		t.Fatalf("expected 1 visible tool for developer, got %d", len(devTools))
	}

	// Developer calling AdminOnly tool -> -32003 forbidden
	forbidRes := doRPC(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"admin_audit"}}`, devHdrs)
	if forbidRes["error"] == nil || !strings.Contains(forbidRes["error"].(map[string]any)["message"].(string), "requires admin role") {
		t.Fatalf("expected admin role error, got %+v", forbidRes)
	}

	// Developer calling public_whoami verifies CallerFromContext propagation
	whoRes := doRPC(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"public_whoami"}}`, devHdrs)
	txt := whoRes["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(txt, "dev@corp.internal") || !strings.Contains(txt, "local-copilot") {
		t.Fatalf("expected caller identity in tool output, got %s", txt)
	}

	// Invalid tools/call params (-32602) & unknown tool (-32601)
	if res := doRPC(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":""}}`, devHdrs); res["error"] == nil {
		t.Fatalf("expected invalid params error, got %+v", res)
	}
	if res := doRPC(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"no_such_tool"}}`, devHdrs); res["error"] == nil {
		t.Fatalf("expected unknown tool error, got %+v", res)
	}

	// Admin tools/list sees both tools & handles tool execution error (isError: true) and success
	admHdrs := map[string]string{
		"X-Forwarded-Email": "admin@corp.internal",
		"X-Che-Role":        "admin",
	}
	admList := doRPC(`{"jsonrpc":"2.0","id":7,"method":"tools/list"}`, admHdrs)
	if got := len(admList["result"].(map[string]any)["tools"].([]any)); got != 2 {
		t.Fatalf("expected 2 tools for admin, got %d", got)
	}
	errCall := doRPC(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"admin_audit","arguments":{"fail":true}}}`, admHdrs)
	if errCall["result"].(map[string]any)["isError"] != true {
		t.Fatalf("expected isError=true when tool returns error, got %+v", errCall)
	}
	okCall := doRPC(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"admin_audit","arguments":{"fail":false}}}`, admHdrs)
	if !strings.Contains(okCall["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string), "audit-ok") {
		t.Fatalf("expected audit-ok output, got %+v", okCall)
	}
}
