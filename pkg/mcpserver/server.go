// SPDX-License-Identifier: EPL-2.0

// Package mcpserver provides a clean-room JSON-RPC 2.0 Model Context Protocol (MCP)
// server so GitHub Copilot Enterprise Agent Mode inside Native Windows VS Code can
// inspect templates, workspace status, prebuild pools, and audit logs under Entra ID RBAC.
package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

const maxMCPBodyBytes = 256 << 10 // 256 KiB

type callerContextKey struct{}

// CallerIdentity carries verified HTTP caller headers into MCP tool handlers.
type CallerIdentity struct {
	Email  string
	Role   string
	Groups []string
}

// CallerFromContext extracts the authenticated HTTP caller identity from ctx.
func CallerFromContext(ctx context.Context) CallerIdentity {
	if v, ok := ctx.Value(callerContextKey{}).(CallerIdentity); ok {
		return v
	}
	return CallerIdentity{}
}

// ToolDefinition describes an MCP tool exposed via tools/list.
type ToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	// AdminOnly gates tools/call on X-Che-Role == "admin" and hides the tool from non-admin tools/list.
	AdminOnly bool `json:"-"`
}

// ToolHandler executes a named MCP tool call.
type ToolHandler func(ctx context.Context, args map[string]any) (any, error)

// Server implements Streamable HTTP JSON-RPC 2.0 MCP (initialize, tools/list, tools/call).
type Server struct {
	name     string
	version  string
	tools    []ToolDefinition
	defs     map[string]ToolDefinition
	handlers map[string]ToolHandler
}

// NewServer constructs an MCP Server.
func NewServer(name, version string) *Server {
	if name == "" {
		name = "che-microk8s-mcp"
	}
	if version == "" {
		version = "0.3.0"
	}
	return &Server{
		name:     name,
		version:  version,
		defs:     make(map[string]ToolDefinition),
		handlers: make(map[string]ToolHandler),
	}
}

// RegisterTool registers an MCP tool definition and its handler.
func (s *Server) RegisterTool(def ToolDefinition, h ToolHandler) {
	if def.InputSchema == nil {
		def.InputSchema = map[string]any{"type": "object", "properties": map[string]any{}}
	}
	s.tools = append(s.tools, def)
	s.defs[def.Name] = def
	s.handlers[def.Name] = h
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

func callerFromRequest(r *http.Request) CallerIdentity {
	email := strings.TrimSpace(r.Header.Get("X-Forwarded-Email"))
	if email == "" {
		email = strings.TrimSpace(r.Header.Get("X-Forwarded-User"))
	}
	role := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Che-Role")))
	var groups []string
	for _, g := range strings.Split(r.Header.Get("X-Forwarded-Groups"), ",") {
		if t := strings.TrimSpace(g); t != "" {
			groups = append(groups, t)
		}
	}
	return CallerIdentity{Email: email, Role: role, Groups: groups}
}

// ServeHTTP handles POST JSON-RPC 2.0 MCP requests with caller RBAC enforcement.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxMCPBodyBytes)
	var req rpcRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeRPC(w, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}})
		return
	}

	caller := callerFromRequest(r)
	ctx := context.WithValue(r.Context(), callerContextKey{}, caller)

	switch req.Method {
	case "initialize":
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2025-03-26",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]string{"name": s.name, "version": s.version},
			},
		})
	case "tools/list":
		visible := make([]ToolDefinition, 0, len(s.tools))
		for _, td := range s.tools {
			if td.AdminOnly && caller.Role != "admin" {
				continue
			}
			visible = append(visible, td)
		}
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": visible},
		})
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			writeRPC(w, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid tools/call params"}})
			return
		}
		def, ok := s.defs[params.Name]
		h, hOk := s.handlers[params.Name]
		if !ok || !hOk {
			writeRPC(w, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: fmt.Sprintf("unknown tool %q", params.Name)}})
			return
		}
		if def.AdminOnly && caller.Role != "admin" {
			writeRPC(w, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32003, Message: fmt.Sprintf("forbidden: MCP tool %q requires admin role", params.Name)},
			})
			return
		}
		out, err := h(ctx, params.Arguments)
		if err != nil {
			writeRPC(w, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"isError": true,
					"content": []map[string]string{{"type": "text", "text": err.Error()}},
				},
			})
			return
		}
		raw, _ := json.Marshal(out)
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]string{{"type": "text", "text": string(raw)}},
			},
		})
	default:
		writeRPC(w, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found"}})
	}
}

func writeRPC(w http.ResponseWriter, resp rpcResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}
