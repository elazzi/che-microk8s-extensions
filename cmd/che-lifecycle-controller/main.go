// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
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
	"github.com/elazzi/che-microk8s-extensions/pkg/store"
	"github.com/elazzi/che-microk8s-extensions/pkg/templates"
	"github.com/elazzi/che-microk8s-extensions/pkg/workspaces"
)

func main() {
	var (
		addr                 = flag.String("addr", envFirstOrDefault([]string{"LIFECYCLE_ADDR", "LIFECYCLE_LISTEN_ADDR"}, "127.0.0.1:8090"), "HTTP listen address for activity heartbeats and control-plane API")
		internalAPIToken     = flag.String("internal-api-token", os.Getenv("CHE_INTERNAL_API_TOKEN"), "Shared secret required in X-Che-Internal-Token for internal control-plane API calls")
		agentHeartbeatToken  = flag.String("agent-heartbeat-token", os.Getenv("CHE_AGENT_HEARTBEAT_TOKEN"), "Dedicated least-privilege token accepted only on POST /v1/activity heartbeats")
		extAuthKey           = flag.String("extauth-encryption-key", os.Getenv("EXTAUTH_ENCRYPTION_KEY"), "AES-256-GCM passphrase for extauth.enc (auto-generated as 0600 .extauth.key in --state-dir if omitted)")
		devAllowUnauthSCIM   = flag.Bool("dev-allow-unauthenticated-scim", envBool("CHE_DEV_ALLOW_UNAUTHENTICATED_SCIM", false), "Allow unauthenticated /scim/v2/* in isolated local dev when --scim-token is unset")
		defaultIdleTTL       = flag.Duration("default-idle-ttl", envFirstDuration([]string{"LIFECYCLE_DEFAULT_IDLE_TTL", "LIFECYCLE_IDLE_TTL"}, lifecycle.DefaultIdleTTL), "Default inactivity timeout before autostopping workspaces")
		defaultMaxLifetime   = flag.Duration("default-max-lifetime", envFirstDuration([]string{"LIFECYCLE_MAX_DEADLINE", "LIFECYCLE_MAX_LIFETIME"}, lifecycle.DefaultMaxLifetime), "Default hard compliance deadline for running workspaces")
		checkInterval        = flag.Duration("check-interval", envFirstDuration([]string{"LIFECYCLE_SWEEP_INTERVAL", "LIFECYCLE_CHECK_INTERVAL"}, lifecycle.DefaultCheckInterval), "Sweep interval for autostop and cron autostart evaluation")
		auditFile            = flag.String("audit-file", os.Getenv("AUDIT_LOG_FILE"), "Path to append-only JSONL SIEM audit log file")
		stateDir             = flag.String("state-dir", os.Getenv("LIFECYCLE_STATE_DIR"), "Optional directory for persistent templates.json, shares.json, and quotas.json across restarts")
		notifyWebhookURL     = flag.String("notify-webhook-url", os.Getenv("NOTIFY_WEBHOOK_URL"), "Optional webhook URL (Teams/Slack/generic) for lifecycle and security notifications")
		scimBearerToken      = flag.String("scim-token", os.Getenv("SCIM_BEARER_TOKEN"), "Bearer token protecting Azure Entra ID /scim/v2/* provisioning endpoints (fails closed if empty)")
		relayAuthToken       = flag.String("relay-token", os.Getenv("CHE_SSH_RELAY_TOKEN"), "Bearer token (or active che_sa_* service account token) required at /v1/ssh-relay/<ws> HTTP Upgrade edge")
		tlsCert              = flag.String("tls-cert", os.Getenv("LIFECYCLE_TLS_CERT"), "Optional TLS 1.3 certificate PEM file")
		tlsKey               = flag.String("tls-key", os.Getenv("LIFECYCLE_TLS_KEY"), "Optional TLS 1.3 private key PEM file")
		workspacesRoot       = flag.String("workspaces-root", os.Getenv("CHE_WORKSPACES_ROOT"), "Optional directory where newly created workspaces store persistent /projects folders")
		agentBin             = flag.String("agent-bin", os.Getenv("CHE_AGENT_BIN"), "Optional che-agent binary path spawned per newly created workspace")
		caPubKeyFile         = flag.String("ca-pubkey-file", os.Getenv("CHE_SSH_CA_PUBKEY_FILE"), "Optional SSH CA public key passed to spawned che-agent instances")
		schedulesFile        = flag.String("schedules-file", os.Getenv("LIFECYCLE_SCHEDULES_FILE"), "Optional YAML file defining cron autostart schedules")
		kubeAPIURL           = flag.String("kube-api-url", os.Getenv("KUBE_API_URL"), "Optional explicit Kubernetes API server URL (defaults to in-cluster ServiceAccount config)")
		kubeBearerToken      = flag.String("kube-token", os.Getenv("KUBE_BEARER_TOKEN"), "Optional bearer token when --kube-api-url is specified")
		kubeInsecureTLS      = flag.Bool("kube-insecure-skip-tls-verify", envBool("KUBE_INSECURE_SKIP_TLS_VERIFY", false), "Skip TLS certificate hostname check for local loopback Kubernetes API (e.g. MicroK8s 127.0.0.1:16443)")
		kubeCAFile           = flag.String("kube-ca-file", os.Getenv("KUBE_CA_FILE"), "Optional Kubernetes CA certificate PEM file")
		wsStorageClass       = flag.String("workspace-storage-class", envFirstOrDefault([]string{"CHE_WORKSPACE_STORAGE_CLASS"}, "powerstore-ext4"), "Kubernetes StorageClass used for dedicated per-workspace ReadWriteOnce PVCs (e.g. powerstore-ext4 or microk8s-hostpath)")
		labResourceCap       = flag.Bool("lab-resource-cap", envBool("CHE_LAB_RESOURCE_CAP", false), "Cap K8s workspace Pod container requests/limits to 500m/256Mi for single-node lab VMs (disable on multi-node 50M-LOC clusters)")
		agentExecMode        = flag.String("agent-execution-mode", envFirstOrDefault([]string{"CHE_AGENT_EXECUTION_MODE"}, "local-process"), "Workspace che-agent execution mode: in-pod (multi-node 300-user cluster) or local-process")
		databaseMode         = flag.String("database-mode", envFirstOrDefault([]string{"CHE_DATABASE_MODE"}, "file"), "Control-plane persistence mode: file (single-node default) or postgres (3+ replica HA)")
		databaseURL          = flag.String("database-url", os.Getenv("CHE_DATABASE_URL"), "PostgreSQL connection URL when --database-mode=postgres (fails closed if unreachable)")
		replicaID            = flag.String("replica-id", envFirstOrDefault([]string{"CHE_REPLICA_ID", "HOSTNAME"}, "che-lifecycle-0"), "Unique replica identifier used for distributed HA leader leases")
		dryRun               = flag.Bool("dry-run", envBool("LIFECYCLE_DRY_RUN", false), "Log DevWorkspace stop/start actions without patching Kubernetes")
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
	scimStore.SetAllowUnauthenticatedDev(*devAllowUnauthSCIM)

	gitAuth := extauth.NewBroker(nil, true, nil)
	entStore := enterprise.NewStore()
	groupStore := groups.NewStore()
	sshRelay := sshrelay.NewRelay()
	if strings.TrimSpace(*relayAuthToken) != "" {
		expectedTok := strings.TrimSpace(*relayAuthToken)
		sshRelay.SetTokenValidator(func(tok string) bool {
			if constTimeTokenMatch(tok, expectedTok) {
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

	haStore, err := store.Open(store.Config{
		Mode:     *databaseMode,
		StateDir: *stateDir,
		DSN:      *databaseURL,
	})
	if err != nil {
		log.Fatalf("initialize control-plane datastore (%s): %v", *databaseMode, err)
	}
	defer func() { _ = haStore.Close() }()
	eventHub := store.NewEventHub()

	quotaMgr.SetOnChange(func() {
		eventHub.Publish("quota.updated", nil)
	})
	if err := quotaMgr.SetPersister(haStore); err != nil {
		log.Fatalf("load quotas from datastore: %v", err)
	}

	groupStore.SetOnChange(func() {
		eventHub.Publish("group.updated", nil)
	})
	groupStore.SetPolicyHooks(
		func(g groups.GroupSummary, q *groups.QuotaPolicySpec, updateTemplates bool) {
			if q != nil && q.MaxWorkspaces > 0 && q.MaxCPU > 0 && q.MaxMemoryGiB > 0 && q.MaxStorageGiB > 0 {
				_ = quotaMgr.SetGroupQuota(quotas.GroupQuota{
					EntraGroup:    g.ID,
					MaxWorkspaces: q.MaxWorkspaces,
					MaxCPU:        q.MaxCPU,
					MaxMemoryGiB:  q.MaxMemoryGiB,
					MaxStorageGiB: q.MaxStorageGiB,
				})
				if !strings.EqualFold(g.Name, g.ID) {
					_ = quotaMgr.SetGroupQuota(quotas.GroupQuota{
						EntraGroup:    g.Name,
						MaxWorkspaces: q.MaxWorkspaces,
						MaxCPU:        q.MaxCPU,
						MaxMemoryGiB:  q.MaxMemoryGiB,
						MaxStorageGiB: q.MaxStorageGiB,
					})
				}
			}
			if updateTemplates {
				allowedSet := make(map[string]bool, len(g.AllowedTemplates))
				for _, tn := range g.AllowedTemplates {
					allowedSet[strings.ToLower(strings.TrimSpace(tn))] = true
				}
				for _, tv := range templateReg.ListTemplates() {
					tKey := strings.ToLower(tv.TemplateName)
					if len(tv.AllowedEntraGroups) == 0 && !allowedSet[tKey] {
						continue
					}
					nextGroups := make([]string, 0, len(tv.AllowedEntraGroups)+1)
					hasGroup := false
					for _, eg := range tv.AllowedEntraGroups {
						if strings.EqualFold(eg, g.ID) || strings.EqualFold(eg, g.Name) {
							hasGroup = true
							if allowedSet[tKey] {
								nextGroups = append(nextGroups, g.ID)
							}
						} else {
							nextGroups = append(nextGroups, eg)
						}
					}
					if allowedSet[tKey] && !hasGroup && len(tv.AllowedEntraGroups) > 0 {
						nextGroups = append(nextGroups, g.ID)
					}
					if hasGroup != allowedSet[tKey] && len(tv.AllowedEntraGroups) > 0 {
						tv.AllowedEntraGroups = nextGroups
						_, _ = templateReg.Publish(tv)
					}
				}
			}
		},
		func(groupName string) *groups.QuotaPolicySpec {
			for _, q := range quotaMgr.ListQuotas() {
				if strings.EqualFold(q.EntraGroup, groupName) {
					return &groups.QuotaPolicySpec{
						MaxWorkspaces: q.MaxWorkspaces,
						MaxCPU:        q.MaxCPU,
						MaxMemoryGiB:  q.MaxMemoryGiB,
						MaxStorageGiB: q.MaxStorageGiB,
					}
				}
			}
			return nil
		},
	)
	if err := groupStore.SetPersister(haStore); err != nil {
		log.Fatalf("load groups from datastore: %v", err)
	}

	wsMgr := workspaces.NewManager(workspaces.Config{
		WorkspacesRoot:     *workspacesRoot,
		AgentBin:           *agentBin,
		CAPubKeyFile:       *caPubKeyFile,
		LifecycleURL:       "http://127.0.0.1:18090",
		StorageClass:       *wsStorageClass,
		LabResourceCap:     *labResourceCap || *dryRun,
		AgentExecutionMode: *agentExecMode,
		K8sStorage:         k8sStorage,
		Prebuilds:          prebuildPool,
		Templates:          templateReg,
		Quotas:             quotaMgr,
		Relay:              sshRelay,
		BuildLogs:          buildLogs,
		Audit:              auditLogger,
		Persister:          haStore,
		IsTeamLeaderOf:     groupStore.IsLeaderOfUser,
		OnChange: func(ev string, ws *workspaces.Workspace) {
			eventHub.Publish(ev, ws)
		},
	})

	resolveWorkspace := func(wsName string) (ownerUPN, podIP string, found bool) {
		name := strings.TrimSpace(wsName)
		if name == "" {
			return "", "", false
		}
		if ws, ok := wsMgr.Get(name); ok && ws != nil {
			return ws.OwnerUPN, ws.PodIP, true
		}
		for _, hb := range ctrl.Workspaces() {
			if strings.EqualFold(hb.Workspace, name) {
				return hb.Actor, "", true
			}
		}
		return "", "", false
	}
	shareMgr.SetWorkspaceResolver(resolveWorkspace)
	buildLogs.SetAuthorizer(func(wsName, callerUPN, callerRole string) bool {
		if callerRole == "admin" {
			return true
		}
		if strings.TrimSpace(callerUPN) == "" {
			return false
		}
		owner, _, ok := resolveWorkspace(wsName)
		return ok && strings.EqualFold(strings.TrimSpace(owner), strings.TrimSpace(callerUPN))
	})

	if *stateDir != "" {
		if err := prebuildPool.SetStateFile(filepath.Join(*stateDir, "prebuilds.json")); err != nil {
			log.Fatalf("load prebuilds state: %v", err)
		}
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
		encPass, err := ensureExtAuthKey(*stateDir, *extAuthKey)
		if err != nil {
			log.Fatalf("initialize extauth encryption key: %v", err)
		}
		if err := gitAuth.SetEncryptedStateFile(filepath.Join(*stateDir, "extauth.enc"), encPass); err != nil {
			log.Fatalf("load encrypted extauth state: %v", err)
		}
	}
	mcpSrv := mcpserver.NewServer("che-microk8s-mcp", "1.0.0")
	registerMCPTools(mcpSrv, ctrl, wsMgr, resolveWorkspace, templateReg, prebuildPool, shareMgr, buildLogs, quotaMgr, insightStore, scimStore, auditLogger)

	var isLeader atomic.Bool
	leaseTTL := 2 * (*checkInterval)
	if leaseTTL < 6*time.Second {
		leaseTTL = 6 * time.Second
	}
	if ok, err := haStore.TryAcquireLease(context.Background(), "che-lifecycle-leader", *replicaID, leaseTTL); err == nil && ok {
		isLeader.Store(true)
	}

	buildHAStatus := func(ctx context.Context) map[string]any {
		status := map[string]any{
			"database_mode":     haStore.Mode(),
			"replica_id":        *replicaID,
			"is_leader":         isLeader.Load(),
			"leader_id":         "",
			"lease_active":      false,
			"lease_ttl_seconds": int(leaseTTL.Seconds()),
			"sse_subscribers":   eventHub.SubscriberCount(),
		}
		if isLeader.Load() {
			status["leader_id"] = *replicaID
			status["lease_active"] = true
		}
		if insp, ok := haStore.(store.LeaseInspector); ok {
			if lease, found, err := insp.GetLease(ctx, "che-lifecycle-leader"); err == nil && found {
				status["leader_id"] = lease.HolderID
				status["lease_active"] = lease.Active
				status["lease_expires_at"] = lease.ExpiresAt.UTC().Format(time.RFC3339)
				status["lease_updated_at"] = lease.UpdatedAt.UTC().Format(time.RFC3339)
			}
			if rev, found, err := insp.PeekRevision("workspaces"); err == nil && found {
				status["workspaces_revision"] = rev
			}
		}
		return status
	}

	rootMux := http.NewServeMux()
	rootMux.Handle("/v1/events/stream", eventHub)
	rootMux.HandleFunc("/v1/ha/status", func(w http.ResponseWriter, r *http.Request) {
		st := buildHAStatus(r.Context())
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("X-Che-Lifecycle-Replica", *replicaID)
		if lid, _ := st["leader_id"].(string); lid != "" {
			w.Header().Set("X-Che-Lifecycle-Leader", lid)
		}
		_ = json.NewEncoder(w).Encode(st)
	})
	rootMux.HandleFunc("/v1/bootstrap", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		actor := strings.TrimSpace(r.Header.Get("X-Forwarded-Email"))
		if actor == "" {
			actor = strings.TrimSpace(r.Header.Get("X-Forwarded-User"))
		}
		var callerGroups []string
		seenGrp := make(map[string]bool)
		for _, g := range strings.Split(r.Header.Get("X-Forwarded-Groups"), ",") {
			if t := strings.TrimSpace(g); t != "" {
				k := strings.ToLower(t)
				if !seenGrp[k] {
					seenGrp[k] = true
					callerGroups = append(callerGroups, t)
				}
			}
		}
		effGroups := groupStore.EffectiveForUser(actor)
		for _, g := range effGroups.Groups {
			k := strings.ToLower(strings.TrimSpace(g))
			if k != "" && !seenGrp[k] {
				seenGrp[k] = true
				callerGroups = append(callerGroups, g)
			}
		}
		role := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Che-Role")))
		if effGroups.IsPlatformAdm {
			role = "admin"
		}

		hbList := ctrl.Workspaces()
		managedList := wsMgr.List()
		tplList := templateReg.ListTemplates()
		sharesList := shareMgr.ListForCaller(portshare.Identity{UPN: actor, Groups: callerGroups, Role: role})

		if role != "admin" {
			filteredHB := make([]lifecycle.WorkspaceState, 0, len(hbList))
			for _, ws := range hbList {
				if actor != "" && (strings.EqualFold(strings.TrimSpace(ws.Actor), actor) || groupStore.IsLeaderOfUser(actor, ws.Actor)) {
					filteredHB = append(filteredHB, ws)
				}
			}
			hbList = filteredHB

			filteredManaged := make([]workspaces.Workspace, 0, len(managedList))
			for _, ws := range managedList {
				if actor != "" && (strings.EqualFold(strings.TrimSpace(ws.OwnerUPN), actor) || groupStore.IsLeaderOfUser(actor, ws.OwnerUPN)) {
					filteredManaged = append(filteredManaged, ws)
				}
			}
			managedList = filteredManaged

			filteredTpls := make([]templates.TemplateVersion, 0, len(tplList))
			for _, tpl := range tplList {
				if len(tpl.AllowedEntraGroups) == 0 || hasGroupOverlap(tpl.AllowedEntraGroups, callerGroups) {
					filteredTpls = append(filteredTpls, tpl)
				}
			}
			tplList = filteredTpls

			if actor == "" {
				sharesList = []portshare.ShareGrant{}
			}
		}

		haInfo := buildHAStatus(r.Context())
		payload := map[string]any{
			"workspaces":         map[string]any{"workspaces": hbList},
			"managed_workspaces": managedList,
			"templates":          tplList,
			"shares":             sharesList,
			"quota_usage":        quotaMgr.Usage(actor, callerGroups),
			"effective_groups":   effGroups,
			"groups":             groupStore.ListForCaller(actor, role == "admin"),
			"ha":                 haInfo,
		}
		if role == "admin" {
			payload["quotas"] = quotaMgr.ListQuotas()
			payload["user_quotas"] = quotaMgr.ListUserQuotas()
			payload["prebuilds"] = prebuildPool.Available()
			payload["relay_stats"] = sshRelay.Stats()
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("X-Che-Lifecycle-Replica", *replicaID)
		if lid, _ := haInfo["leader_id"].(string); lid != "" {
			w.Header().Set("X-Che-Lifecycle-Leader", lid)
		}
		_ = json.NewEncoder(w).Encode(payload)
	})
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

	guardedHandler := newLifecycleAuthMiddleware(
		strings.TrimSpace(*internalAPIToken),
		strings.TrimSpace(*agentHeartbeatToken),
		entStore,
		rootMux,
	)

	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           guardedHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Distributed HA leader-lease loop: across 3+ active-active replicas, only the current
	// leaseholder runs background idle-autostop and cron-autostart sweeps.
	go func() {
		leaseTTL := 2 * (*checkInterval)
		if leaseTTL < 6*time.Second {
			leaseTTL = 6 * time.Second
		}
		var sweepCancel context.CancelFunc
		tick := time.NewTicker(leaseTTL / 2)
		defer tick.Stop()
		step := func() {
			ok, err := haStore.TryAcquireLease(ctx, "che-lifecycle-leader", *replicaID, leaseTTL)
			if err == nil && ok {
				isLeader.Store(true)
				if sweepCancel == nil {
					var sctx context.Context
					sctx, sweepCancel = context.WithCancel(ctx)
					go ctrl.Run(sctx)
				}
			} else {
				isLeader.Store(false)
				if sweepCancel != nil {
					sweepCancel()
					sweepCancel = nil
				}
			}
		}
		step()
		for {
			select {
			case <-ctx.Done():
				if sweepCancel != nil {
					sweepCancel()
				}
				return
			case <-tick.C:
				step()
			}
		}
	}()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			log.Printf("shutdown lifecycle server: %v", err)
		}
	}()

	log.Printf("che-lifecycle-controller listening on %s (idleTTL=%s maxLifetime=%s checkInterval=%s internalAuth=%v dryRun=%v tls=%v)",
		*addr, *defaultIdleTTL, *defaultMaxLifetime, *checkInterval, strings.TrimSpace(*internalAPIToken) != "", *dryRun, *tlsCert != "")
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

// newLifecycleAuthMiddleware enforces X-Che-Internal-Token (constant-time) or verified
// che_sa_* service-account bearer tokens across all control-plane endpoints except
// /healthz, /readyz, /scim/v2/* (fail-closed SCIM bearer token), /v1/ssh-relay/<ws>
// (relay upgrade token), and POST /v1/activity (accepts internal token OR dedicated
// least-privilege agent heartbeat token).
func newLifecycleAuthMiddleware(internalToken, heartbeatToken string, entStore *enterprise.Store, next http.Handler) http.Handler {
	internalToken = strings.TrimSpace(internalToken)
	heartbeatToken = strings.TrimSpace(heartbeatToken)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "/healthz" || p == "/readyz" {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(p, "/scim/v2/") {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(p, "/v1/ssh-relay/") && p != "/v1/ssh-relay/stats" {
			next.ServeHTTP(w, r)
			return
		}

		gotInternal := strings.TrimSpace(r.Header.Get("X-Che-Internal-Token"))
		gotAgent := strings.TrimSpace(r.Header.Get("X-Che-Agent-Token"))
		gotBearer := extractBearer(r.Header.Get("Authorization"))

		if r.Method == http.MethodPost && p == "/v1/activity" {
			if heartbeatToken != "" && (constTimeTokenMatch(gotAgent, heartbeatToken) || constTimeTokenMatch(gotInternal, heartbeatToken) || constTimeTokenMatch(gotBearer, heartbeatToken)) {
				r2 := stripForwardedIdentityHeaders(r)
				next.ServeHTTP(w, r2)
				return
			}
			if internalToken != "" && (constTimeTokenMatch(gotInternal, internalToken) || constTimeTokenMatch(gotBearer, internalToken)) {
				next.ServeHTTP(w, r)
				return
			}
			if saTok := firstSAToken(gotBearer, gotInternal); saTok != "" && entStore != nil {
				if sa, ok := entStore.VerifyServiceAccountToken(saTok); ok {
					if allowed, _ := entStore.AuthorizeServiceAccountRequest(sa, r.Method, p); allowed {
						r2 := stripForwardedIdentityHeaders(r)
						r2.Header.Set("X-Forwarded-Email", "sa:"+sa.Name)
						next.ServeHTTP(w, r2)
						return
					}
					writeAuthError(w, http.StatusForbidden, "forbidden: service account lacks permission")
					return
				}
				writeAuthError(w, http.StatusUnauthorized, "unauthorized: invalid or revoked service account token")
				return
			}
			if internalToken == "" && heartbeatToken == "" {
				next.ServeHTTP(w, r)
				return
			}
			writeAuthError(w, http.StatusUnauthorized, "unauthorized: valid internal or agent heartbeat token required")
			return
		}

		// Service account bearer authentication (always strips client-supplied X-Forwarded-* and X-Che-Role!).
		if saTok := firstSAToken(gotBearer, gotInternal); saTok != "" {
			if entStore == nil {
				writeAuthError(w, http.StatusUnauthorized, "unauthorized: service accounts unavailable")
				return
			}
			sa, ok := entStore.VerifyServiceAccountToken(saTok)
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "unauthorized: invalid, expired, or revoked service account token")
				return
			}
			allowed, isAdmin := entStore.AuthorizeServiceAccountRequest(sa, r.Method, p)
			if !allowed {
				writeAuthError(w, http.StatusForbidden, fmt.Sprintf("forbidden: service account role %q cannot access %s %s", sa.Role, r.Method, p))
				return
			}
			r2 := stripForwardedIdentityHeaders(r)
			r2.Header.Set("X-Forwarded-Email", "sa:"+sa.Name)
			if isAdmin {
				r2.Header.Set("X-Che-Role", "admin")
			} else {
				r2.Header.Set("X-Che-Role", "service-account")
			}
			next.ServeHTTP(w, r2)
			return
		}

		if internalToken != "" {
			if !constTimeTokenMatch(gotInternal, internalToken) && !constTimeTokenMatch(gotBearer, internalToken) {
				writeAuthError(w, http.StatusUnauthorized, "unauthorized: X-Che-Internal-Token required")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func constTimeTokenMatch(got, expected string) bool {
	if expected == "" {
		return false
	}
	hGot := sha256.Sum256([]byte(got))
	hExp := sha256.Sum256([]byte(expected))
	hashEq := subtle.ConstantTimeCompare(hGot[:], hExp[:])
	lenEq := subtle.ConstantTimeEq(int32(len(got)), int32(len(expected)))
	return (hashEq & lenEq) == 1
}

func extractBearer(authHeader string) string {
	trimmed := strings.TrimSpace(authHeader)
	if len(trimmed) < 7 || !strings.EqualFold(trimmed[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(trimmed[7:])
}

func firstSAToken(candidates ...string) string {
	for _, c := range candidates {
		if strings.HasPrefix(c, "che_sa_") {
			return c
		}
	}
	return ""
}

func stripForwardedIdentityHeaders(r *http.Request) *http.Request {
	r2 := r.Clone(r.Context())
	r2.Header.Del("X-Forwarded-Email")
	r2.Header.Del("X-Forwarded-User")
	r2.Header.Del("X-Forwarded-Groups")
	r2.Header.Del("X-Che-Role")
	return r2
}

func writeAuthError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func ensureExtAuthKey(stateDir, explicitKey string) (string, error) {
	if k := strings.TrimSpace(explicitKey); k != "" {
		return k, nil
	}
	keyPath := filepath.Join(stateDir, ".extauth.key")
	if raw, err := os.ReadFile(keyPath); err == nil {
		if k := strings.TrimSpace(string(raw)); len(k) >= 32 {
			return k, nil
		}
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return "", err
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	hexKey := hex.EncodeToString(buf)
	tmp := keyPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(hexKey), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, keyPath); err != nil {
		return "", err
	}
	return hexKey, nil
}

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
