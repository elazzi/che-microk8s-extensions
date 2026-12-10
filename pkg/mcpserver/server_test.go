// SPDX-License-Identifier: EPL-2.0

package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMCPServer_InitializeListAndCallTools(t *testing.T) {
	srv := NewServer("che-microk8s-mcp", "0.3.0")
	srv.RegisterTool(ToolDefinition{
		Name:        "che_workspace_status",
		Description: "Return status and routable IPv4 SSH details of a MicroK8s DevWorkspace",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"workspace": map[string]string{"type": "string"},
			},
			"required": []string{"workspace"},
		},
	}, func(_ context.Context, args map[string]any) (any, error) {
		return map[string]any{
			"workspace": args["workspace"],
			"phase":     "Running",
			"ssh_host":  "java-api.alice.ws.che.corp",
			"ssh_port":  2222,
		}, nil
	})

	call := func(payload string) map[string]any {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(payload)))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return out
	}

	initRes := call(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	if initRes["result"] == nil {
		t.Fatalf("expected initialize result, got %+v", initRes)
	}

	listRes := call(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	tools := listRes["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 1 {
		t.Fatalf("expected 1 MCP tool, got %d", len(tools))
	}

	callRes := call(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"che_workspace_status","arguments":{"workspace":"java-api"}}}`)
	content := callRes["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(content, "java-api.alice.ws.che.corp") {
		t.Fatalf("unexpected tool output: %s", content)
	}
}
