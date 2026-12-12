// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
	"github.com/elazzi/che-microk8s-extensions/pkg/buildlog"
	"github.com/elazzi/che-microk8s-extensions/pkg/enterprise"
	"github.com/elazzi/che-microk8s-extensions/pkg/extauth"
	"github.com/elazzi/che-microk8s-extensions/pkg/groups"
	"github.com/elazzi/che-microk8s-extensions/pkg/insights"
	"github.com/elazzi/che-microk8s-extensions/pkg/lifecycle"
	"github.com/elazzi/che-microk8s-extensions/pkg/mcpserver"
	"github.com/elazzi/che-microk8s-extensions/pkg/notify"
	"github.com/elazzi/che-microk8s-extensions/pkg/portshare"
	"github.com/elazzi/che-microk8s-extensions/pkg/prebuild"
	"github.com/elazzi/che-microk8s-extensions/pkg/quotas"
	"github.com/elazzi/che-microk8s-extensions/pkg/scim"
	"github.com/elazzi/che-microk8s-extensions/pkg/sshrelay"
	"github.com/elazzi/che-microk8s-extensions/pkg/templates"
	"github.com/elazzi/che-microk8s-extensions/pkg/workspaces"
)

func main() {
	var (
		addr               = flag.String("addr", envFirstOrDefault([]string{"LIFECYCLE_ADDR", "LIFECYCLE_LISTEN_ADDR"}, ":8090"), "HTTP listen address for activity heartbeats and audit API")
		defaultIdleTTL     = flag.Duration("default-idle-ttl", envFirstDuration([]string{"LIFECYCLE_DEFAULT_IDLE_TTL", "LIFECYCLE_IDLE_TTL"}, lifecycle.DefaultIdleTTL), "Default inactivity timeout before autostopping workspaces")
		defaultMaxLifetime = flag.Duration("default-max-lifetime", envFirstDuration([]string{"LIFECYCLE_MAX_DEADLINE", "LIFECYCLE_MAX_LIFETIME"}, lifecycle.DefaultMaxLifetime), "Default hard compliance deadline for running workspaces")
		checkInterval      = flag.Duration("check-interval", envFirstDuration([]string{"LIFECYCLE_SWEEP_INTERVAL", "LIFECYCLE_CHECK_INTERVAL"}, lifecycle.DefaultCheckInterval), "Sweep interval for autostop and cron autostart evaluation")
		auditFile          = flag.String("audit-file", os.Getenv("AUDIT_LOG_FILE"), "Path to append-only JSONL SIEM audit log file")
		stateDir           = flag.String("state-dir", os.Getenv("LIFECYCLE_STATE_DIR"), "Optional directory for persistent templates.json, shares.json, and quotas.json across restarts")
		notifyWebhookURL   = flag.String("notify-webhook-url", os.Getenv("NOTIFY_WEBHOOK_URL"), "Optional webhook URL (Teams/Slack/generic) for lifecycle and security notifications")
		scimBearerToken    = flag.String("scim-token", os.Getenv("SCIM_BEARER_TOKEN"), "Optional bearer token protecting Azure Entra ID /scim/v2/* provisioning endpoints")
		relayAuthToken     = flag.String("relay-token", os.Getenv("CHE_SSH_RELAY_TOKEN"), "Optional bearer token (or active che_sa_* service account token) required at /v1/ssh-relay/<ws> HTTP Upgrade edge")
		tlsCert            = flag.String("tls-cert", os.Getenv("LIFECYCLE_TLS_CERT"), "Optional TLS 1.3 certificate PEM file")
		tlsKey             = flag.String("tls-key", os.Getenv("LIFECYCLE_TLS_KEY"), "Optional TLS 1.3 private key PEM file")
		workspacesRoot     = flag.String("workspaces-root", os.Getenv("CHE_WORKSPACES_ROOT"), "Optional directory where newly created workspaces store persistent /projects folders")
		agentBin           = flag.String("agent-bin", os.Getenv("CHE_AGENT_BIN"), "Optional che-agent binary path spawned per newly created workspace")
		caPubKeyFile       = flag.String("ca-pubkey-file", os.Getenv("CHE_SSH_CA_PUBKEY_FILE"), "Optional SSH CA public key passed to spawned che-agent instances")
		schedulesFile      = flag.String("schedules-file", os.Getenv("LIFECYCLE_SCHEDULES_FILE"), "Optional YAML file defining cron autostart schedules")
		kubeAPIURL         = flag.String("kube-api-url", os.Getenv("KUBE_API_URL"), "Optional explicit Kubernetes API server URL (defaults to in-cluster ServiceAccount config)")
		kubeBearerToken    = flag.String("kube-token", os.Getenv("KUBE_BEARER_TOKEN"), "Optional bearer token when --kube-api-url is specified")
		kubeInsecureTLS    = flag.Bool("kube-insecure-skip-tls-verify", envBool("KUBE_INSECURE_SKIP_TLS_VERIFY", false), "Skip TLS certificate hostname check for local loopback Kubernetes API (e.g. MicroK8s 127.0.0.1:16443)")
		kubeCAFile         = flag.String("kube-ca-file", os.Getenv("KUBE_CA_FILE"), "Optional Kubernetes CA certificate PEM file")
		wsStorageClass     = flag.String("workspace-storage-class", envFirstOrDefault([]string{"CHE_WORKSPACE_STORAGE_CLASS"}, "powerstore-ext4"), "Kubernetes StorageClass used for dedicated per-workspace ReadWriteOnce PVCs (e.g. powerstore-ext4 or microk8s-hostpath)")
		dryRun             = flag.Bool("dry-run", envBool("LIFECYCLE_DRY_RUN", false), "Log DevWorkspace stop/start actions without patching Kubernetes")
	)
	flag.Parse()

	auditLogger, err := audit.NewLogger(audit.Config{
		FilePath:     *auditFile,
		MirrorWriter: os.Stdout,
	})
	if err != nil {
		log.Fatalf("initialize audit logger: %v", err)
	}
	defer func() {
		if err := auditLogger.Close(); err != nil {
			log.Printf("close audit logger: %v", err)
		}
	}()

	var patcher lifecycle.WorkspacePatcher
	switch {
	case *dryRun:
		patcher = &lifecycle.DryRunPatcher{}
	case *kubeAPIURL != "":
		p, err := lifecycle.NewK8sWorkspacePatcher(*kubeAPIURL, *kubeBearerToken, nil)
		if err != nil {
			log.Fatalf("initialize explicit K8s patcher: %v", err)
		}
		patcher = p
	default:
		p, err := lifecycle.NewInClusterK8sPatcher()
		if err != nil {
			log.Fatalf("initialize in-cluster K8s patcher (use --dry-run or --kube-api-url outside MicroK8s): %v", err)
		}
		patcher = p
	}

	ctrl, err := lifecycle.NewController(lifecycle.Config{
		DefaultIdleTTL:     *defaultIdleTTL,
		DefaultMaxLifetime: *defaultMaxLifetime,
		DebounceFraction:   lifecycle.DefaultDebounceFraction,
		CheckInterval:      *checkInterval,
		Patcher:            patcher,
		Audit:              auditLogger,
	})
	if err != nil {
		log.Fatalf("initialize lifecycle controller: %v", err)
	}

	if *schedulesFile != "" {
		if err := ctrl.LoadSchedulesFile(*schedulesFile); err != nil {
			log.Fatalf("load schedules file %q: %v", *schedulesFile, err)
		}
	}

	prebuildPool := prebuild.NewPool(auditLogger, nil)
	templateReg := templates.NewRegistry(nil)
	shareMgr := portshare.NewManager(auditLogger, nil)
	buildLogs := buildlog.NewStore(500, nil)
	quotaMgr := quotas.NewManager(quotas.GroupQuota{})
	notifier := notify.NewDispatcher(*notifyWebhookURL, nil)
	insightStore := insights.NewStore(nil)
	scimStore := scim.NewStore(*scimBearerToken, func(userName string) {
		_ = auditLogger.Record(audit.Event{
			Action:  "scim.user.deprovisioned",
			Actor:   userName,
			Outcome: "allowed",
			Reason:  "Entra ID SCIM deactivated user",
		})
	})
	gitAuth := extauth.NewBroker(nil, true, nil)
	entStore := enterprise.NewStore()
	groupStore := groups.NewStore()
	sshRelay := sshrelay.NewRelay()
	if strings.TrimSpace(*relayAuthToken) != "" {
		expectedTok := strings.TrimSpace(*relayAuthToken)
		sshRelay.SetTokenValidator(func(tok string) bool {
			if subtle.ConstantTimeCompare([]byte(tok), []byte(expectedTok)) == 1 {
				return true
			}
			_, ok := entStore.VerifyServiceAccountToken(tok)
			return ok
		})
	}
	sshRelay.SetConnectionHook(func(workspace, ownerUPN, sourceIP string, startedAt time.Time, durationSec float64, bytesIn, bytesOut int64) {
		entStore.RecordConnection(enterprise.ConnectionRecord{
			Workspace:   workspace,
			UserUPN:     ownerUPN,
			Protocol:    "ssh-relay",
			SourceIP:    sourceIP,
			StartedAt:   startedAt,
			DurationSec: durationSec,
			BytesIn:     bytesIn,
			BytesOut:    bytesOut,
			Status:      "closed",
		})
	})
	var k8sStorage workspaces.K8sStorageProvisioner
	if strings.TrimSpace(*kubeAPIURL) != "" {
		prov, err := workspaces.NewHTTPK8sStorageProvisioner(*kubeAPIURL, *kubeBearerToken, *kubeInsecureTLS, *kubeCAFile)
		if err != nil {
			log.Fatalf("initialize K8s storage provisioner: %v", err)
		}
		k8sStorage = prov
	} else if host := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST")); host != "" && !*dryRun {
		port := envFirstOrDefault([]string{"KUBERNETES_SERVICE_PORT"}, "443")
		tokBytes, _ := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token")
		if prov, err := workspaces.NewHTTPK8sStorageProvisioner("https://"+host+":"+port, strings.TrimSpace(string(tokBytes)), false, "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"); err == nil {
			k8sStorage = prov
		}
	}

	wsMgr := workspaces.NewManager(workspaces.Config{
		WorkspacesRoot: *workspacesRoot,
		AgentBin:       *agentBin,
		CAPubKeyFile:   *caPubKeyFile,
		LifecycleURL:   "http://127.0.0.1:18090",
		StorageClass:   *wsStorageClass,
		K8sStorage:     k8sStorage,
		Templates:      templateReg,
		Quotas:         quotaMgr,
		Relay:          sshRelay,
		BuildLogs:      buildLogs,
		Audit:          auditLogger,
	})
	if *stateDir != "" {
		if err := templateReg.SetStateFile(filepath.Join(*stateDir, "templates.json")); err != nil {
			log.Fatalf("load template registry state: %v", err)
		}
		if err := shareMgr.SetStateFile(filepath.Join(*stateDir, "shares.json")); err != nil {
			log.Fatalf("load portshare state: %v", err)
		}
		if err := quotaMgr.SetStateFile(filepath.Join(*stateDir, "quotas.json")); err != nil {
			log.Fatalf("load quotas state: %v", err)
		}
		if err := insightStore.SetStateFile(filepath.Join(*stateDir, "insights.json")); err != nil {
			log.Fatalf("load insights state: %v", err)
		}
		if err := scimStore.SetStateFile(filepath.Join(*stateDir, "scim.json")); err != nil {
			log.Fatalf("load scim state: %v", err)
		}
		if err := sshRelay.SetStateFile(filepath.Join(*stateDir, "ssh_endpoints.json")); err != nil {
			log.Fatalf("load ssh relay state: %v", err)
		}
		if err := wsMgr.SetStateFile(filepath.Join(*stateDir, "workspaces.json")); err != nil {
			log.Fatalf("load workspaces state: %v", err)
		}
		if err := entStore.SetStateFile(filepath.Join(*stateDir, "enterprise.json")); err != nil {
			log.Fatalf("load enterprise state: %v", err)
		}
		if err := groupStore.SetStateFile(filepath.Join(*stateDir, "groups.json")); err != nil {
			log.Fatalf("load groups state: %v", err)
		}
		if err := buildLogs.SetStateFile(filepath.Join(*stateDir, "buildlogs.json")); err != nil {
			log.Fatalf("load buildlogs state: %v", err)
		}
		encPass := envFirstOrDefault([]string{"EXTAUTH_ENCRYPTION_KEY"}, "che-microk8s-default-aes256-key")
		if err := gitAuth.SetEncryptedStateFile(filepath.Join(*stateDir, "extauth.enc"), encPass); err != nil {
			log.Fatalf("load encrypted extauth state: %v", err)
		}
	}
	mcpSrv := mcpserver.NewServer("che-microk8s-mcp", "1.0.0")
	registerMCPTools(mcpSrv, ctrl, templateReg, prebuildPool, shareMgr, buildLogs, quotaMgr, insightStore, scimStore, auditLogger)

	rootMux := http.NewServeMux()
	rootMux.Handle("/v1/prebuilds", prebuildPool.HTTPHandler())
	rootMux.Handle("/v1/prebuilds/", prebuildPool.HTTPHandler())
	rootMux.Handle("/v1/templates", templateReg.HTTPHandler())
	rootMux.Handle("/v1/templates/", templateReg.HTTPHandler())
	rootMux.Handle("/v1/shares", shareMgr.HTTPHandler())
	rootMux.Handle("/share/", shareMgr.HTTPHandler())
	rootMux.Handle("/v1/builds/", buildLogs.HTTPHandler())
	rootMux.Handle("/v1/quotas", quotaMgr.HTTPHandler())
	rootMux.Handle("/v1/quotas/", quotaMgr.HTTPHandler())
	rootMux.Handle("/v1/notifications/", notifier.HTTPHandler())
	rootMux.Handle("/v1/insights/", insightStore.HTTPHandler())
	rootMux.Handle("/scim/v2/", scimStore.HTTPHandler())
	rootMux.Handle("/v1/scim/revoked", scimStore.RevokedHTTPHandler())
	rootMux.Handle("/v1/extauth/", gitAuth.HTTPHandler())
	rootMux.Handle("/v1/ssh-endpoints", sshRelay.HTTPHandler())
	rootMux.Handle("/v1/ssh-endpoints/", sshRelay.HTTPHandler())
	rootMux.Handle("/v1/ssh-relay/", sshRelay.HTTPHandler())
	rootMux.Handle("/v1/ws", wsMgr.HTTPHandler())
	rootMux.Handle("/v1/ws/", wsMgr.HTTPHandler())
	rootMux.Handle("/v1/roles", entStore.HTTPHandler())
	rootMux.Handle("/v1/role-assignments", entStore.HTTPHandler())
	rootMux.Handle("/v1/service-accounts", entStore.HTTPHandler())
	rootMux.Handle("/v1/connections", entStore.HTTPHandler())
	rootMux.Handle("/v1/appearance", entStore.HTTPHandler())
	rootMux.Handle("/v1/deployment-settings", entStore.HTTPHandler())
	rootMux.Handle("/v1/groups", groupStore.HTTPHandler())
	rootMux.Handle("/v1/groups/", groupStore.HTTPHandler())
	rootMux.Handle("/mcp", mcpSrv)
	rootMux.Handle("/", ctrl.HTTPHandler())

	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           rootMux,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go ctrl.Run(ctx)

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			log.Printf("shutdown lifecycle server: %v", err)
		}
	}()

	log.Printf("che-lifecycle-controller listening on %s (idleTTL=%s maxLifetime=%s checkInterval=%s dryRun=%v tls=%v)",
		*addr, *defaultIdleTTL, *defaultMaxLifetime, *checkInterval, *dryRun, *tlsCert != "")
	var serveErr error
	if *tlsCert != "" && *tlsKey != "" {
		serveErr = httpServer.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		serveErr = httpServer.ListenAndServe()
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		log.Fatalf("lifecycle server error: %v", serveErr)
	}
}

func registerMCPTools(
	srv *mcpserver.Server,
	ctrl *lifecycle.Controller,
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
	}, func(_ context.Context, _ map[string]any) (any, error) {
		return tplReg.ListTemplates(), nil
	})

	srv.RegisterTool(mcpserver.ToolDefinition{
		Name:        "che_template_versions",
		Description: "List all immutable versions registered for a named DevWorkspace template.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"name": map[string]any{"type": "string", "description": "Template name"}},
			"required":   []string{"name"},
		},
	}, func(_ context.Context, args map[string]any) (any, error) {
		name, _ := args["name"].(string)
		return tplReg.ListVersions(name), nil
	})

	srv.RegisterTool(mcpserver.ToolDefinition{
		Name:        "che_workspace_status",
		Description: "List tracked DevWorkspaces with owner, last activity, idle TTL, and hard compliance deadline.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, func(_ context.Context, _ map[string]any) (any, error) {
		return ctrl.Workspaces(), nil
	})

	srv.RegisterTool(mcpserver.ToolDefinition{
		Name:        "che_prebuild_status",
		Description: "List available warm Dell PowerStore CSI VolumeSnapshot prebuilds ready for instant thin-clone.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, func(_ context.Context, _ map[string]any) (any, error) {
		return pool.Available(), nil
	})

	srv.RegisterTool(mcpserver.ToolDefinition{
		Name:        "che_list_shares",
		Description: "List active workspace port/app share grants and their Entra ID visibility ACLs (owner, group, authenticated).",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, func(_ context.Context, _ map[string]any) (any, error) {
		return shares.List(), nil
	})

	srv.RegisterTool(mcpserver.ToolDefinition{
		Name:        "che_build_logs",
		Description: "Fetch recent workspace build, PowerStore prebuild, and startup-script logs.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"workspace": map[string]any{"type": "string", "description": "Workspace name"}},
			"required":   []string{"workspace"},
		},
	}, func(_ context.Context, args map[string]any) (any, error) {
		ws, _ := args["workspace"].(string)
		return buildLogs.List(ws, 0), nil
	})

	srv.RegisterTool(mcpserver.ToolDefinition{
		Name:        "che_quota_status",
		Description: "List configured Azure Entra ID group workspace/CPU/RAM/PowerStore PVC quota budgets.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, func(_ context.Context, _ map[string]any) (any, error) {
		return quotaMgr.ListQuotas(), nil
	})

	srv.RegisterTool(mcpserver.ToolDefinition{
		Name:        "che_usage_insights",
		Description: "Return deployment-wide FinOps analytics: active users, Windows VS Code vs browser sessions, Copilot Enterprise usage, and PowerStore prebuild hits.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, func(_ context.Context, _ map[string]any) (any, error) {
		return insightStore.Summarize(), nil
	})

	srv.RegisterTool(mcpserver.ToolDefinition{
		Name:        "che_scim_groups",
		Description: "List Azure Entra ID security groups synchronized via SCIM 2.0.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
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
	}, func(_ context.Context, args map[string]any) (any, error) {
		limit := 20
		if v, ok := args["limit"].(float64); ok && v > 0 {
			limit = int(v)
		}
		action, _ := args["action"].(string)
		return auditLog.Recent(limit, audit.Filter{Action: action}), nil
	})
}

func envFirstOrDefault(keys []string, fallback string) string {
	for _, key := range keys {
		if v := os.Getenv(key); v != "" {
			return v
		}
	}
	return fallback
}

func envFirstDuration(keys []string, fallback time.Duration) time.Duration {
	for _, key := range keys {
		if raw := os.Getenv(key); raw != "" {
			if d, err := time.ParseDuration(raw); err == nil {
				return d
			}
		}
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	switch os.Getenv(key) {
	case "true", "TRUE", "1":
		return true
	case "false", "FALSE", "0":
		return false
	default:
		return fallback
	}
}
