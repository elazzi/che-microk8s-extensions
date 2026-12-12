// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
	"errors"
	"strings"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
	"github.com/elazzi/che-microk8s-extensions/pkg/buildlog"
	"github.com/elazzi/che-microk8s-extensions/pkg/insights"
	"github.com/elazzi/che-microk8s-extensions/pkg/lifecycle"
	"github.com/elazzi/che-microk8s-extensions/pkg/mcpserver"
	"github.com/elazzi/che-microk8s-extensions/pkg/portshare"
	"github.com/elazzi/che-microk8s-extensions/pkg/prebuild"
	"github.com/elazzi/che-microk8s-extensions/pkg/quotas"
	"github.com/elazzi/che-microk8s-extensions/pkg/scim"
	"github.com/elazzi/che-microk8s-extensions/pkg/templates"
	"github.com/elazzi/che-microk8s-extensions/pkg/workspaces"
)

func hasGroupOverlap(allowed, caller []string) bool {
	if len(allowed) == 0 || len(caller) == 0 {
		return false
	}
	set := make(map[string]struct{}, len(caller))
	for _, g := range caller {
		if t := strings.TrimSpace(g); t != "" {
			set[t] = struct{}{}
		}
	}
	for _, a := range allowed {
		if _, ok := set[strings.TrimSpace(a)]; ok {
			return true
		}
	}
	return false
}

func registerMCPTools(
	srv *mcpserver.Server,
	ctrl *lifecycle.Controller,
	wsMgr *workspaces.Manager,
	resolveWS portshare.WorkspaceResolver,
	tplReg *templates.Registry,
	pool *prebuild.Pool,
	shares *portshare.Manager,
	buildLogs *buildlog.Store,
	quotaMgr *quotas.Manager,
	insightStore *insights.Store,
	scimStore *scim.Store,
	auditLog *audit.Logger,
) {
	srv.RegisterTool(mcpserver.ToolDefinition{
		Name:        "che_list_templates",
		Description: "List active DevWorkspace templates, Entra ID group ACLs, Copilot policy, and curated presets.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, func(ctx context.Context, _ map[string]any) (any, error) {
		caller := mcpserver.CallerFromContext(ctx)
		all := tplReg.ListTemplates()
		if caller.Role == "admin" {
			return all, nil
		}
		out := make([]templates.TemplateVersion, 0, len(all))
		for _, t := range all {
			if len(t.AllowedEntraGroups) == 0 || hasGroupOverlap(t.AllowedEntraGroups, caller.Groups) {
				out = append(out, t)
			}
		}
		return out, nil
	})

	srv.RegisterTool(mcpserver.ToolDefinition{
		Name:        "che_template_versions",
		Description: "List all immutable versions registered for a named DevWorkspace template.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"name": map[string]any{"type": "string", "description": "Template name"}},
			"required":   []string{"name"},
		},
	}, func(ctx context.Context, args map[string]any) (any, error) {
		caller := mcpserver.CallerFromContext(ctx)
		name, _ := args["name"].(string)
		vers := tplReg.ListVersions(name)
		if caller.Role == "admin" {
			return vers, nil
		}
		out := make([]templates.TemplateVersion, 0, len(vers))
		for _, v := range vers {
			if len(v.AllowedEntraGroups) == 0 || hasGroupOverlap(v.AllowedEntraGroups, caller.Groups) {
				out = append(out, v)
			}
		}
		return out, nil
	})

	srv.RegisterTool(mcpserver.ToolDefinition{
		Name:        "che_workspace_status",
		Description: "List tracked DevWorkspaces with owner, last activity, idle TTL, and hard compliance deadline.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, func(ctx context.Context, _ map[string]any) (any, error) {
		caller := mcpserver.CallerFromContext(ctx)
		all := ctrl.Workspaces()
		if caller.Role == "admin" {
			return all, nil
		}
		if caller.Email == "" {
			return []lifecycle.WorkspaceState{}, nil
		}
		out := make([]lifecycle.WorkspaceState, 0, len(all))
		for _, ws := range all {
			if strings.EqualFold(strings.TrimSpace(ws.Actor), caller.Email) {
				out = append(out, ws)
				continue
			}
			if wsMgr != nil {
				if mws, ok := wsMgr.Get(ws.Workspace); ok && mws != nil && strings.EqualFold(strings.TrimSpace(mws.OwnerUPN), caller.Email) {
					out = append(out, ws)
				}
			}
		}
		return out, nil
	})

	srv.RegisterTool(mcpserver.ToolDefinition{
		Name:        "che_prebuild_status",
		Description: "List available warm Dell PowerStore CSI VolumeSnapshot prebuilds ready for instant thin-clone.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		AdminOnly:   true,
	}, func(_ context.Context, _ map[string]any) (any, error) {
		return pool.Available(), nil
	})

	srv.RegisterTool(mcpserver.ToolDefinition{
		Name:        "che_list_shares",
		Description: "List active workspace port/app share grants and their Entra ID visibility ACLs (owner, group, authenticated).",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, func(ctx context.Context, _ map[string]any) (any, error) {
		caller := mcpserver.CallerFromContext(ctx)
		if caller.Role != "admin" && caller.Email == "" {
			return []portshare.ShareGrant{}, nil
		}
		return shares.ListForCaller(portshare.Identity{UPN: caller.Email, Groups: caller.Groups, Role: caller.Role}), nil
	})

	srv.RegisterTool(mcpserver.ToolDefinition{
		Name:        "che_build_logs",
		Description: "Fetch recent workspace build, PowerStore prebuild, and startup-script logs.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"workspace": map[string]any{"type": "string", "description": "Workspace name"}},
			"required":   []string{"workspace"},
		},
	}, func(ctx context.Context, args map[string]any) (any, error) {
		caller := mcpserver.CallerFromContext(ctx)
		ws, _ := args["workspace"].(string)
		if caller.Role != "admin" {
			if caller.Email == "" || resolveWS == nil {
				return nil, errors.New("forbidden: workspace build logs restricted to owner or admin")
			}
			owner, _, found := resolveWS(ws)
			if !found || !strings.EqualFold(strings.TrimSpace(owner), caller.Email) {
				return nil, errors.New("forbidden: caller does not own workspace")
			}
		}
		return buildLogs.List(ws, 0), nil
	})

	srv.RegisterTool(mcpserver.ToolDefinition{
		Name:        "che_quota_status",
		Description: "List configured Azure Entra ID group workspace/CPU/RAM/PowerStore PVC quota budgets.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		AdminOnly:   true,
	}, func(_ context.Context, _ map[string]any) (any, error) {
		return quotaMgr.ListQuotas(), nil
	})

	srv.RegisterTool(mcpserver.ToolDefinition{
		Name:        "che_usage_insights",
		Description: "Return deployment-wide FinOps analytics: active users, Windows VS Code vs browser sessions, Copilot Enterprise usage, and PowerStore prebuild hits.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		AdminOnly:   true,
	}, func(_ context.Context, _ map[string]any) (any, error) {
		return insightStore.Summarize(), nil
	})

	srv.RegisterTool(mcpserver.ToolDefinition{
		Name:        "che_scim_groups",
		Description: "List Azure Entra ID security groups synchronized via SCIM 2.0.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		AdminOnly:   true,
	}, func(_ context.Context, _ map[string]any) (any, error) {
		return scimStore.ListGroups(), nil
	})

	srv.RegisterTool(mcpserver.ToolDefinition{
		Name:        "che_audit_recent",
		Description: "Query recent structured SIEM audit events (SSH certs, template RBAC, Copilot egress, lifecycle).",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"limit":  map[string]any{"type": "number", "description": "Maximum number of events (default 20)"},
				"action": map[string]any{"type": "string", "description": "Optional action filter"},
			},
		},
		AdminOnly: true,
	}, func(_ context.Context, args map[string]any) (any, error) {
		limit := 20
		if v, ok := args["limit"].(float64); ok && v > 0 {
			limit = int(v)
		}
		action, _ := args["action"].(string)
		return auditLog.Recent(limit, audit.Filter{Action: action}), nil
	})
}
