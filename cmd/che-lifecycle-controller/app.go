// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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

const leaderLeaseName = "che-lifecycle-leader"

// haSyncKeys lists every PostgreSQL/File store key whose revision advance on any replica is
// broadcast to local SSE subscribers (EventHub.AttachStore) so all replicas push live deltas.
var haSyncKeys = []string{
	"workspaces", "workspace_secrets", "quotas", "groups", "templates", "shares", "prebuilds",
	"enterprise", "scim", "insights", "buildlogs", "lifecycle_state", relayStatsKey,
}

// lifecycleConfig carries every runtime option of che-lifecycle-controller (flags + env).
type lifecycleConfig struct {
	Addr                string
	InternalAPIToken    string
	AgentHeartbeatToken string
	ExtAuthKey          string
	DevAllowUnauthSCIM  bool
	DefaultIdleTTL      time.Duration
	DefaultMaxLifetime  time.Duration
	CheckInterval       time.Duration
	LeaseTTL            time.Duration // optional override; defaults to max(2*CheckInterval, 6s)
	SettingsSyncEvery   time.Duration // optional override; defaults to 2s
	EventSyncEvery      time.Duration // optional override; defaults to 500ms
	AuditFile           string
	StateDir            string
	NotifyWebhookURL    string
	SCIMBearerToken     string
	RelayAuthToken      string
	TLSCert             string
	TLSKey              string
	AutoTLS             bool
	AutoTLSDir          string
	WorkspacesRoot      string
	AgentBin            string
	CAPubKeyFile        string
	SchedulesFile       string
	KubeAPIURL          string
	KubeBearerToken     string
	KubeInsecureTLS     bool
	KubeCAFile          string
	StorageClass        string
	LabResourceCap      bool
	AgentExecMode       string
	WorkspaceImage      string
	DatabaseMode        string
	DatabaseURL         string
	ReplicaID           string
	DryRun              bool
	DormancyEnabled     bool
	DormancyAfter       time.Duration
	DormancyGrace       time.Duration
}

// lifecycleDeps carries injectable infrastructure so the handler graph is unit-testable
// without a Kubernetes API server or PostgreSQL instance.
type lifecycleDeps struct {
	Patcher     lifecycle.WorkspacePatcher
	K8sStorage  workspaces.K8sStorageProvisioner
	Store       store.Store
	AuditMirror io.Writer
	Clock       func() time.Time
}

// lifecycleApp is the fully wired control-plane: 16 PostgreSQL-backed state domains,
// cross-domain hooks, the guarded HTTP handler, and the background runners.
type lifecycleApp struct {
	cfg  lifecycleConfig
	deps lifecycleDeps

	haStore      store.Store
	ownStore     bool
	auditLog     *audit.Logger
	ctrl         *lifecycle.Controller
	dormancy     *lifecycle.DormancyReconciler
	eventHub     *store.EventHub
	quotaMgr     *quotas.Manager
	groupStore   *groups.Store
	templateReg  *templates.Registry
	shareMgr     *portshare.Manager
	prebuildPool *prebuild.Pool
	entStore     *enterprise.Store
	scimStore    *scim.Store
	insightStore *insights.Store
	buildLogs    *buildlog.Store
	gitAuth      *extauth.Broker
	sshRelay     *sshrelay.Relay
	wsMgr        *workspaces.Manager
	notifier     *notify.Dispatcher
	mcpSrv       *mcpserver.Server

	handler http.Handler

	isLeader             atomic.Bool
	leaseTTL             time.Duration
	hbClient             *http.Client
	lastHBPollDurationMs atomic.Int64
	lastHBPollCount      atomic.Int64
	httpReqCounts        sync.Map
	httpDurBuckets       [10]atomic.Uint64
	httpDurMicrosSum     atomic.Uint64
	httpDurCount         atomic.Uint64

	settingsMu   sync.Mutex
	lastSettings enterprise.DeploymentSettings
	settingsSet  bool

	dormMu      sync.Mutex
	dormRecords map[string]*lifecycle.DormancyRecord
}

func (a *lifecycleApp) now() time.Time {
	if a.deps.Clock != nil {
		return a.deps.Clock()
	}
	return time.Now()
}

// ServeHTTP makes the app itself the guarded root http.Handler.
func (a *lifecycleApp) ServeHTTP(w http.ResponseWriter, r *http.Request) { a.handler.ServeHTTP(w, r) }

// Handler returns the authenticated root handler (internal token / che_sa_* middleware applied).
func (a *lifecycleApp) Handler() http.Handler { return a.handler }

// IsLeader reports whether this replica currently holds the distributed sweep lease.
func (a *lifecycleApp) IsLeader() bool { return a.isLeader.Load() }

// Close releases resources owned by the app (audit sink and, when opened here, the datastore).
func (a *lifecycleApp) Close() error {
	var firstErr error
	if a.auditLog != nil {
		if err := a.auditLog.Close(); err != nil {
			firstErr = err
		}
	}
	if a.ownStore && a.haStore != nil {
		if err := a.haStore.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func derefTTL(cfg lifecycleConfig) time.Duration {
	if cfg.LeaseTTL > 0 {
		return cfg.LeaseTTL
	}
	ttl := 2 * cfg.CheckInterval
	if ttl < 6*time.Second {
		ttl = 6 * time.Second
	}
	return ttl
}

// selfURL derives the loopback base URL spawned che-agent instances use to heartbeat.
func selfURL(addr string, tlsEnabled bool) string {
	scheme := "http"
	if tlsEnabled {
		scheme = "https"
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || port == "" {
		return scheme + "://127.0.0.1:8090"
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		host = "127.0.0.1"
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

// hasConfiguredSettings reports whether an admin ever saved Deployment Settings (any non-zero field).
func hasConfiguredSettings(ds enterprise.DeploymentSettings) bool {
	return ds != (enterprise.DeploymentSettings{})
}

func parseSettingDuration(raw string) time.Duration {
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil || d <= 0 {
		return 0
	}
	return d
}

// buildLifecycleHandler wires every control-plane domain to the HA datastore, installs the
// cross-domain hooks, and returns the guarded handler plus its background runners.
func buildLifecycleHandler(cfg lifecycleConfig, deps lifecycleDeps) (*lifecycleApp, error) {
	if cfg.CheckInterval <= 0 {
		cfg.CheckInterval = lifecycle.DefaultCheckInterval
	}
	if cfg.DefaultIdleTTL <= 0 {
		cfg.DefaultIdleTTL = lifecycle.DefaultIdleTTL
	}
	if cfg.DefaultMaxLifetime <= 0 {
		cfg.DefaultMaxLifetime = lifecycle.DefaultMaxLifetime
	}
	if cfg.ReplicaID == "" {
		cfg.ReplicaID = "che-lifecycle-0"
	}
	if cfg.AgentExecMode == "" {
		cfg.AgentExecMode = "local-process"
	}
	if cfg.DormancyAfter <= 0 {
		cfg.DormancyAfter = 14 * 24 * time.Hour
	}
	if cfg.DormancyGrace <= 0 {
		cfg.DormancyGrace = 7 * 24 * time.Hour
	}

	a := &lifecycleApp{
		cfg:         cfg,
		deps:        deps,
		leaseTTL:    derefTTL(cfg),
		dormRecords: make(map[string]*lifecycle.DormancyRecord),
	}

	// --- Datastore (PostgreSQL 16 HA or local file) ---------------------------------
	a.haStore = deps.Store
	if a.haStore == nil {
		st, err := store.Open(store.Config{Mode: cfg.DatabaseMode, StateDir: cfg.StateDir, DSN: cfg.DatabaseURL})
		if err != nil {
			return nil, fmt.Errorf("initialize control-plane datastore (%s): %w", cfg.DatabaseMode, err)
		}
		a.haStore = st
		a.ownStore = true
	}
	fail := func(err error) (*lifecycleApp, error) {
		_ = a.Close()
		return nil, err
	}

	// --- Audit (JSONL + shared PostgreSQL che_audit_events) -------------------------
	auditLogger, err := audit.NewLogger(audit.Config{FilePath: cfg.AuditFile, MirrorWriter: deps.AuditMirror})
	if err != nil {
		return fail(fmt.Errorf("initialize audit logger: %w", err))
	}
	a.auditLog = auditLogger
	auditLogger.SetAuditStore(a.haStore)

	// --- Lifecycle controller (heartbeats, schedules) -------------------------------
	patcher := deps.Patcher
	if patcher == nil {
		patcher = &lifecycle.DryRunPatcher{}
	}
	ctrl, err := lifecycle.NewController(lifecycle.Config{
		DefaultIdleTTL:     cfg.DefaultIdleTTL,
		DefaultMaxLifetime: cfg.DefaultMaxLifetime,
		DebounceFraction:   lifecycle.DefaultDebounceFraction,
		CheckInterval:      cfg.CheckInterval,
		Patcher:            patcher,
		Audit:              auditLogger,
	})
	if err != nil {
		return fail(fmt.Errorf("initialize lifecycle controller: %w", err))
	}
	a.ctrl = ctrl
	if cfg.SchedulesFile != "" {
		if err := ctrl.LoadSchedulesFile(cfg.SchedulesFile); err != nil {
			return fail(fmt.Errorf("load schedules file %q: %w", cfg.SchedulesFile, err))
		}
	}

	// --- Domain stores ---------------------------------------------------------------
	a.prebuildPool = prebuild.NewPool(auditLogger, nil)
	a.templateReg = templates.NewRegistry(nil)
	a.shareMgr = portshare.NewManager(auditLogger, nil)
	a.buildLogs = buildlog.NewStore(500, nil)
	a.quotaMgr = quotas.NewManager(quotas.GroupQuota{})
	a.notifier = notify.NewDispatcher(cfg.NotifyWebhookURL, nil)
	a.insightStore = insights.NewStore(nil)
	a.scimStore = scim.NewStore(cfg.SCIMBearerToken, func(userName string) {
		_ = auditLogger.Record(audit.Event{
			Action:  "scim.user.deprovisioned",
			Actor:   userName,
			Outcome: "allowed",
			Reason:  "Entra ID SCIM deactivated user",
		})
	})
	a.scimStore.SetAllowUnauthenticatedDev(cfg.DevAllowUnauthSCIM)
	a.gitAuth = extauth.NewBroker(nil, true, nil)
	a.entStore = enterprise.NewStore()
	a.groupStore = groups.NewStore()
	a.sshRelay = sshrelay.NewRelay()
	a.eventHub = store.NewEventHub()

	if tok := strings.TrimSpace(cfg.RelayAuthToken); tok != "" {
		entStore := a.entStore
		a.sshRelay.SetTokenValidator(func(candidate string) bool {
			if constTimeTokenMatch(candidate, tok) {
				return true
			}
			_, ok := entStore.VerifyServiceAccountToken(candidate)
			return ok
		})
	}
	a.sshRelay.SetConnectionHook(func(workspace, ownerUPN, sourceIP string, startedAt time.Time, durationSec float64, bytesIn, bytesOut int64) {
		a.entStore.RecordConnection(enterprise.ConnectionRecord{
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

	// --- Live SSE fan-out hooks ------------------------------------------------------
	a.quotaMgr.SetOnChange(func() { a.eventHub.Publish("quota.updated", nil) })
	a.groupStore.SetOnChange(func() { a.eventHub.Publish("group.updated", nil) })
	a.templateReg.SetOnChange(func() { a.eventHub.Publish("template.updated", nil) })
	a.shareMgr.SetOnChange(func() { a.eventHub.Publish("share.updated", nil) })
	a.prebuildPool.SetOnChange(func() { a.eventHub.Publish("prebuild.updated", nil) })
	a.entStore.SetOnChange(func() { a.eventHub.Publish("enterprise.updated", nil) })
	a.insightStore.SetOnChange(func() { a.eventHub.Publish("insights.updated", nil) })

	// --- Cross-domain policy hooks ---------------------------------------------------
	a.groupStore.SetPolicyHooks(a.groupPolicyHook, a.resolveGroupQuota)

	// --- Workspace manager ----------------------------------------------------------
	a.wsMgr = workspaces.NewManager(workspaces.Config{
		WorkspacesRoot:     cfg.WorkspacesRoot,
		AgentBin:           cfg.AgentBin,
		CAPubKeyFile:       cfg.CAPubKeyFile,
		LifecycleURL:       selfURL(cfg.Addr, cfg.TLSCert != ""),
		StorageClass:       cfg.StorageClass,
		LabResourceCap:     cfg.LabResourceCap || cfg.DryRun,
		AgentExecutionMode: cfg.AgentExecMode,
		WorkspaceImage:     cfg.WorkspaceImage,
		K8sStorage:         deps.K8sStorage,
		Prebuilds:          a.prebuildPool,
		Templates:          a.templateReg,
		Quotas:             a.quotaMgr,
		Relay:              a.sshRelay,
		BuildLogs:          a.buildLogs,
		Audit:                auditLogger,
		Persister:            a.haStore,
		SecretsEncryptionKey: cfg.InternalAPIToken,
		OnPodAlert: func(ws *workspaces.Workspace, h workspaces.PodHealth) {
			if a.notifier == nil || ws == nil {
				return
			}
			_ = a.notifier.Send(context.Background(), notify.Notification{
				Event:     "workspace.pod.health_alert",
				Severity:  "warning",
				Recipient: ws.OwnerUPN,
				Workspace: ws.Name,
				Title:     fmt.Sprintf("Workspace %s pod health alert (%s)", ws.Name, h.Reason),
				Message:   fmt.Sprintf("Pod %s phase=%s oom_killed=%v restarts=%d reason=%s", h.PodName, h.Phase, h.OOMKilled, h.RestartCount, h.Reason),
			})
		},
		IsTeamLeaderOf: a.groupStore.IsLeaderOfUser,
		OnChange: func(ev string, ws *workspaces.Workspace) {
			if ev == "workspace.deleted" && ws != nil {
				// Purge stale heartbeats so deleted workspaces never reappear as ghost EXTERNAL rows.
				a.ctrl.RemoveWorkspace(ws.Name)
			}
			a.eventHub.Publish(ev, ws)
		},
	})
	a.wsMgr.SetDynamicStorageConfig(func() (string, string) {
		ds := a.entStore.GetDeploymentSettings()
		return ds.PowerStoreStorageClass, ds.PowerStoreSnapClass
	})
	a.wsMgr.SetOnActivity(func(owner, workspace, template, ideType string, copilot, prebuildUsed bool, activeMinutes float64) {
		a.insightStore.Record(insights.UsageSample{
			UserUPN:        owner,
			TemplateName:   template,
			Workspace:      workspace,
			IDE:            ideType,
			CopilotEnabled: copilot,
			PrebuildUsed:   prebuildUsed,
			ActiveMinutes:  activeMinutes,
		})
	})
	a.quotaMgr.SetOnQuotaChanged(a.onQuotaChanged)

	// --- Shared resolvers -------------------------------------------------------------
	resolveWorkspace := func(wsName string) (ownerUPN, podIP string, found bool) {
		name := strings.TrimSpace(wsName)
		if name == "" {
			return "", "", false
		}
		if ws, ok := a.wsMgr.Get(name); ok && ws != nil {
			return ws.OwnerUPN, ws.PodIP, true
		}
		for _, hb := range a.ctrl.Workspaces() {
			if strings.EqualFold(hb.Workspace, name) {
				return hb.Actor, "", true
			}
		}
		return "", "", false
	}
	a.shareMgr.SetWorkspaceResolver(resolveWorkspace)
	a.buildLogs.SetAuthorizer(func(wsName, callerUPN, callerRole string) bool {
		if callerRole == "admin" {
			return true
		}
		if strings.TrimSpace(callerUPN) == "" {
			return false
		}
		owner, _, ok := resolveWorkspace(wsName)
		return ok && strings.EqualFold(strings.TrimSpace(owner), strings.TrimSpace(callerUPN))
	})

	// --- Attach all state domains to the HA datastore (PostgreSQL authoritative; local JSON
	//     auto-migrated into PostgreSQL only when the key is still absent) -----------------
	if err := a.attachPersistence(); err != nil {
		return fail(err)
	}

	// --- SCIM -> Groups sync & live Deployment Settings actuation --------------------------
	a.scimStore.SetOnGroupChange(a.syncSCIMGroup)
	a.scimStore.SetEnabledCheck(func() bool {
		ds := a.entStore.GetDeploymentSettings()
		return !hasConfiguredSettings(ds) || ds.SCIMEnabled
	})
	a.initDormancy()
	a.entStore.SetOnDeploymentSettingsChange(func(ds enterprise.DeploymentSettings) {
		a.applyDeploymentSettings(ds)
		a.eventHub.Publish("deployment.updated", nil)
	})
	a.applyDeploymentSettings(a.entStore.GetDeploymentSettings())

	// --- MCP + HTTP surface ----------------------------------------------------------------
	a.mcpSrv = mcpserver.NewServer("che-microk8s-mcp", "1.0.0")
	registerMCPTools(a.mcpSrv, a.ctrl, a.wsMgr, resolveWorkspace, a.templateReg, a.prebuildPool, a.shareMgr, a.buildLogs, a.quotaMgr, a.insightStore, a.scimStore, a.auditLog)
	a.handler = a.withHTTPMetrics(newLifecycleAuthMiddleware(
		strings.TrimSpace(cfg.InternalAPIToken),
		strings.TrimSpace(cfg.AgentHeartbeatToken),
		a.entStore,
		a.buildMux(),
	))
	return a, nil
}

// attachPersistence connects every state domain to the HA datastore (SetPersister) BEFORE its
// optional local state file so PostgreSQL stays authoritative and local JSON only seeds an empty key.
func (a *lifecycleApp) attachPersistence() error {
	st := a.haStore
	dir := strings.TrimSpace(a.cfg.StateDir)
	step := func(name string, persist func() error, file func(path string) error, fileName string) error {
		if err := persist(); err != nil {
			return fmt.Errorf("attach %s to datastore: %w", name, err)
		}
		if dir != "" && file != nil {
			if err := file(filepath.Join(dir, fileName)); err != nil {
				return fmt.Errorf("load %s state file: %w", name, err)
			}
		}
		return nil
	}

	steps := []struct {
		name     string
		persist  func() error
		file     func(string) error
		fileName string
	}{
		{"quotas", func() error { return a.quotaMgr.SetPersister(st) }, a.quotaMgr.SetStateFile, "quotas.json"},
		{"groups", func() error { return a.groupStore.SetPersister(st) }, a.groupStore.SetStateFile, "groups.json"},
		{"templates", func() error { return a.templateReg.SetPersister(st) }, a.templateReg.SetStateFile, "templates.json"},
		{"shares", func() error { return a.shareMgr.SetPersister(st) }, a.shareMgr.SetStateFile, "shares.json"},
		{"prebuilds", func() error { return a.prebuildPool.SetPersister(st) }, a.prebuildPool.SetStateFile, "prebuilds.json"},
		{"enterprise", func() error { return a.entStore.SetPersister(st) }, a.entStore.SetStateFile, "enterprise.json"},
		{"scim", func() error { return a.scimStore.SetPersister(st) }, a.scimStore.SetStateFile, "scim.json"},
		{"insights", func() error { return a.insightStore.SetPersister(st) }, a.insightStore.SetStateFile, "insights.json"},
		{"buildlogs", func() error { return a.buildLogs.SetPersister(st) }, a.buildLogs.SetStateFile, "buildlogs.json"},
		{"lifecycle heartbeats", func() error { return a.ctrl.SetPersister(st) }, nil, ""},
		{"workspaces", func() error { return nil }, a.wsMgr.SetStateFile, "workspaces.json"},
	}
	for _, s := range steps {
		if err := step(s.name, s.persist, s.file, s.fileName); err != nil {
			return err
		}
	}
	if dir != "" {
		if err := a.sshRelay.SetStateFile(filepath.Join(dir, "ssh_endpoints.json")); err != nil {
			return fmt.Errorf("load ssh relay state: %w", err)
		}
	}
	return a.attachExtAuth()
}

// attachExtAuth encrypts per-user Git credentials with a key shared by all replicas:
// SHA-256 of --extauth-encryption-key, else SHA-256 of the internal API token, else the
// per-node 0600 .extauth.key (single-replica / local mode).
func (a *lifecycleApp) attachExtAuth() error {
	dir := strings.TrimSpace(a.cfg.StateDir)
	var legacyPass string
	if dir != "" {
		p, err := ensureExtAuthKey(dir, a.cfg.ExtAuthKey)
		if err != nil {
			return fmt.Errorf("initialize extauth encryption key: %w", err)
		}
		legacyPass = p
	}
	pass := strings.TrimSpace(a.cfg.ExtAuthKey)
	if pass == "" {
		pass = strings.TrimSpace(a.cfg.InternalAPIToken)
	}
	if pass == "" {
		pass = legacyPass
	}
	if pass != "" {
		key := sha256Key(pass)
		if err := a.gitAuth.SetEncryptedPersister(a.haStore, key); err != nil {
			return fmt.Errorf("attach extauth to datastore: %w", err)
		}
	}
	if dir != "" {
		if err := a.gitAuth.SetEncryptedStateFile(filepath.Join(dir, "extauth.enc"), legacyPass); err != nil {
			return fmt.Errorf("load encrypted extauth state: %w", err)
		}
	}
	return nil
}

// groupPolicyHook actuates Group Modal edits: inline quotas (create/update/delete) and the
// "Allowed Restricted Templates" ACL (mutating the active template version in place).
func (a *lifecycleApp) groupPolicyHook(g groups.GroupSummary, q *groups.QuotaPolicySpec, updateTemplates bool) {
	switch {
	case q != nil && q.MaxWorkspaces > 0 && q.MaxCPU > 0 && q.MaxMemoryGiB > 0 && q.MaxStorageGiB > 0:
		_ = a.quotaMgr.SetGroupQuota(quotas.GroupQuota{
			EntraGroup:    g.ID,
			MaxWorkspaces: q.MaxWorkspaces,
			MaxCPU:        q.MaxCPU,
			MaxMemoryGiB:  q.MaxMemoryGiB,
			MaxStorageGiB: q.MaxStorageGiB,
		})
		if !strings.EqualFold(g.Name, g.ID) {
			_ = a.quotaMgr.SetGroupQuota(quotas.GroupQuota{
				EntraGroup:    g.Name,
				MaxWorkspaces: q.MaxWorkspaces,
				MaxCPU:        q.MaxCPU,
				MaxMemoryGiB:  q.MaxMemoryGiB,
				MaxStorageGiB: q.MaxStorageGiB,
			})
		}
	case q == nil:
		// Quota disabled (unchecked in the Group Modal / delete_quota) -> remove enforcement.
		a.quotaMgr.DeleteGroupQuota(g.ID)
		if !strings.EqualFold(g.Name, g.ID) {
			a.quotaMgr.DeleteGroupQuota(g.Name)
		}
	}
	if updateTemplates {
		a.syncTemplateACLs(g)
	}
}

// syncTemplateACLs grants/revokes group g on every RESTRICTED template according to the group's
// allowed_templates list using templates.Registry.UpdateAllowedGroups (in-place, persisted).
func (a *lifecycleApp) syncTemplateACLs(g groups.GroupSummary) {
	allowed := make(map[string]bool, len(g.AllowedTemplates))
	for _, tn := range g.AllowedTemplates {
		allowed[strings.ToLower(strings.TrimSpace(tn))] = true
	}
	isGroup := func(v string) bool {
		return strings.EqualFold(v, g.ID) || strings.EqualFold(v, g.Name)
	}
	for _, tv := range a.templateReg.ListTemplates() {
		if len(tv.AllowedEntraGroups) == 0 {
			continue // public templates are never narrowed by a group edit
		}
		want := allowed[strings.ToLower(tv.TemplateName)]
		has := false
		next := make([]string, 0, len(tv.AllowedEntraGroups)+1)
		for _, eg := range tv.AllowedEntraGroups {
			if isGroup(eg) {
				has = true
				if want {
					next = append(next, eg)
				}
				continue
			}
			next = append(next, eg)
		}
		if want == has {
			continue
		}
		if want && !has {
			next = append(next, g.ID)
		}
		if len(next) == 0 {
			// Never widen a restricted template to "public" by removing its last group.
			next = []string{"che-admins"}
		}
		if err := a.templateReg.UpdateAllowedGroups(tv.TemplateName, next); err != nil {
			log.Printf("group %s: update allowed groups for template %s: %v", g.ID, tv.TemplateName, err)
		}
	}
}

func (a *lifecycleApp) resolveGroupQuota(groupName string) *groups.QuotaPolicySpec {
	for _, q := range a.quotaMgr.ListQuotas() {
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
}

// onQuotaChanged reconciles Kubernetes ResourceQuota/user-storage-quota immediately for the
// edited user (or every member of the edited group) instead of waiting for the next Create/Start.
func (a *lifecycleApp) onQuotaChanged(target string, isUser bool) {
	owners := []string{target}
	if !isUser {
		owners = owners[:0]
		if g, ok := a.groupStore.Get(target); ok {
			for _, m := range g.Members {
				owners = append(owners, m.Email)
			}
		}
	}
	if len(owners) == 0 {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		for _, o := range owners {
			if err := a.wsMgr.SyncUserResourceQuota(ctx, o); err != nil {
				log.Printf("sync ResourceQuota for %s: %v", o, err)
			}
		}
	}()
}

// syncSCIMGroup mirrors SCIM-provisioned groups into the Users & Groups directory
// (source "scim"). Local/IdP groups that merely share a SCIM group's name only receive
// additive membership; the system che-admins group is never altered by SCIM.
func (a *lifecycleApp) syncSCIMGroup(name, displayName string, members []string) {
	name = strings.TrimSpace(name)
	if name == "" || strings.EqualFold(name, "che-admins") {
		return
	}
	existing, exists := a.groupStore.Get(name)
	if strings.TrimSpace(displayName) == "" {
		if exists && strings.EqualFold(existing.Source, "scim") {
			_ = a.groupStore.Delete(existing.ID)
		}
		return
	}
	in := groups.UpsertGroupInput{Name: displayName}
	for _, m := range members {
		if em := strings.TrimSpace(m); em != "" {
			in.Members = append(in.Members, groups.Member{Email: em, Role: groups.RoleMember, Source: "scim"})
		}
	}
	switch {
	case !exists:
		in.Source = "scim"
		in.ReplaceMembers = true
	case strings.EqualFold(existing.Source, "scim"):
		in.Source = "scim"
		in.ReplaceMembers = true
	default:
		// Non-SCIM group of the same name: keep its source/members, only add SCIM members.
	}
	if _, err := a.groupStore.UpsertGroup("", in); err != nil {
		log.Printf("sync SCIM group %q: %v", displayName, err)
	}
}

// --- Deployment Settings actuation -------------------------------------------------------

// applyDeploymentSettings pushes the persisted Deployment Settings into running subsystems:
// idle/hard-max autostop policy and the dormancy PowerStore pre-delete snapshot toggle.
// (Storage/Snapshot classes, SCIM enablement and AI governance are read live per request.)
func (a *lifecycleApp) applyDeploymentSettings(ds enterprise.DeploymentSettings) {
	a.settingsMu.Lock()
	defer a.settingsMu.Unlock()
	idle := parseSettingDuration(ds.DefaultIdleTTL)
	maxLife := time.Duration(-1)
	if d := parseSettingDuration(ds.HardMaxDeadline); d > 0 {
		maxLife = d
	}
	a.ctrl.SetDefaults(idle, maxLife)
	if a.dormancy != nil {
		dcfg := a.dormancy.Config()
		if ds.DormancyInactivityDays > 0 {
			dcfg.TimeTilDormant = time.Duration(ds.DormancyInactivityDays) * 24 * time.Hour
		}
		if ds.DormancyGraceDays > 0 {
			dcfg.DeleteGracePeriod = time.Duration(ds.DormancyGraceDays) * 24 * time.Hour
		}
		dcfg.SnapshotBeforeDelete = ds.DormancyPreDeleteSnap
		a.dormancy.SetConfig(dcfg)
	}
	if a.notifier != nil {
		a.notifier.SetWebhookURL(ds.NotifyWebhookURL)
	}
	if a.prebuildPool != nil && ds.MaxPrebuildClones > 0 {
		a.prebuildPool.SetDefaultMaxClones(ds.MaxPrebuildClones)
	}
	if a.wsMgr != nil {
		if ds.DefaultStorageGiB > 0 {
			a.wsMgr.SetDefaultStorageGiB(ds.DefaultStorageGiB)
		}
		a.wsMgr.SetLabResourceCap(ds.LabResourceCap)
		a.wsMgr.SetEnforceNetworkPolicy(ds.EnforceNetworkPolicy)
		a.wsMgr.SetAllowedImageRegistries(ds.AllowedImageRegistries)
	}
	if a.templateReg != nil {
		a.templateReg.SetAllowedImageRegistries(ds.AllowedImageRegistries)
	}
	if a.shareMgr != nil {
		a.shareMgr.SetMaxVisibility(portshare.Visibility(ds.MaxPortShareLevel))
	}
	if a.sshRelay != nil {
		if setter, ok := any(a.sshRelay).(interface{ SetAllowedTargetCIDR(string) error }); ok {
			if err := setter.SetAllowedTargetCIDR(ds.RoutableIPv4CIDR); err != nil {
				log.Printf("apply routable_ipv4_cidr %q to embedded ssh relay: %v", ds.RoutableIPv4CIDR, err)
			}
		}
	}
	a.lastSettings = ds
	a.settingsSet = true
}

// syncSettingsOnce re-applies Deployment Settings changed by a sibling replica.
func (a *lifecycleApp) syncSettingsOnce() bool {
	ds := a.entStore.GetDeploymentSettings()
	a.settingsMu.Lock()
	same := a.settingsSet && a.lastSettings == ds
	a.settingsMu.Unlock()
	if same {
		return false
	}
	a.applyDeploymentSettings(ds)
	return true
}

// --- Dormancy -----------------------------------------------------------------------------

type dormancyActions struct{ app *lifecycleApp }

func (d dormancyActions) MarkDormant(_ context.Context, namespace, name string, deletingAt time.Time) error {
	return d.app.auditLog.Record(audit.Event{
		Action:    "workspace.dormant",
		Workspace: name,
		Outcome:   "recorded",
		Reason:    fmt.Sprintf("namespace=%s deleting_at=%s", namespace, deletingAt.UTC().Format(time.RFC3339)),
	})
}

func (d dormancyActions) CreatePowerStoreSnapshot(_ context.Context, namespace, name, snapshotName string) error {
	return d.app.auditLog.Record(audit.Event{
		Action:    "workspace.dormancy.snapshot",
		Workspace: name,
		Outcome:   "recorded",
		Reason:    fmt.Sprintf("namespace=%s snapshot=%s (PowerStore pre-delete backup requested)", namespace, snapshotName),
	})
}

func (d dormancyActions) DeleteWorkspace(_ context.Context, _, name string) error {
	ws, ok := d.app.wsMgr.Get(name)
	if !ok || ws == nil {
		return nil
	}
	return d.app.wsMgr.Delete(name, ws.OwnerUPN)
}

func (a *lifecycleApp) initDormancy() {
	rec, err := lifecycle.NewDormancyReconciler(lifecycle.DormancyConfig{
		TimeTilDormant:       a.cfg.DormancyAfter,
		DeleteGracePeriod:    a.cfg.DormancyGrace,
		SnapshotBeforeDelete: a.entStore.GetDeploymentSettings().DormancyPreDeleteSnap,
	}, dormancyActions{app: a}, a.auditLog, a.deps.Clock)
	if err != nil {
		log.Printf("dormancy reconciler disabled: %v", err)
		return
	}
	a.dormancy = rec
}

// dormancySweep evaluates every tracked workspace through the two-stage dormancy state machine.
func (a *lifecycleApp) dormancySweep(ctx context.Context) {
	if a.dormancy == nil {
		return
	}
	a.dormMu.Lock()
	defer a.dormMu.Unlock()
	live := make(map[string]struct{})
	for _, st := range a.ctrl.Workspaces() {
		key := st.Namespace + "/" + st.Workspace
		live[key] = struct{}{}
		rec := a.dormRecords[key]
		if rec == nil {
			rec = &lifecycle.DormancyRecord{Workspace: st.Workspace, Namespace: st.Namespace, Owner: st.Actor}
			a.dormRecords[key] = rec
		}
		rec.LastActivityAt = st.LastActivityAt
		if err := a.dormancy.Evaluate(ctx, rec); err != nil {
			log.Printf("dormancy evaluate %s: %v", key, err)
		}
	}
	for k := range a.dormRecords {
		if _, ok := live[k]; !ok {
			delete(a.dormRecords, k)
		}
	}
}

// --- HA status ----------------------------------------------------------------------------

func (a *lifecycleApp) buildHAStatus(ctx context.Context) map[string]any {
	status := map[string]any{
		"database_mode":     a.haStore.Mode(),
		"replica_id":        a.cfg.ReplicaID,
		"is_leader":         a.isLeader.Load(),
		"leader_id":         "",
		"lease_active":      false,
		"lease_ttl_seconds": int(a.leaseTTL.Seconds()),
		"sse_subscribers":   a.eventHub.SubscriberCount(),
	}
	if a.isLeader.Load() {
		status["leader_id"] = a.cfg.ReplicaID
		status["lease_active"] = true
	}
	if insp, ok := a.haStore.(store.LeaseInspector); ok {
		if lease, found, err := insp.GetLease(ctx, leaderLeaseName); err == nil && found {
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

func (a *lifecycleApp) handleHAStatus(w http.ResponseWriter, r *http.Request) {
	st := a.buildHAStatus(r.Context())
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Che-Lifecycle-Replica", a.cfg.ReplicaID)
	if lid, _ := st["leader_id"].(string); lid != "" {
		w.Header().Set("X-Che-Lifecycle-Leader", lid)
	}
	_ = json.NewEncoder(w).Encode(st)
}

// --- Bootstrap ----------------------------------------------------------------------------

func (a *lifecycleApp) handleBootstrap(w http.ResponseWriter, r *http.Request) {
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
	effGroups := a.groupStore.EffectiveForUser(actor)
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

	hbList := a.ctrl.Workspaces()
	managedList := a.wsMgr.List()
	tplList := a.templateReg.ListTemplates()
	sharesList := a.shareMgr.ListForCaller(portshare.Identity{UPN: actor, Groups: callerGroups, Role: role})

	if role != "admin" {
		filteredHB := make([]lifecycle.WorkspaceState, 0, len(hbList))
		for _, ws := range hbList {
			if actor != "" && (strings.EqualFold(strings.TrimSpace(ws.Actor), actor) || a.groupStore.IsLeaderOfUser(actor, ws.Actor)) {
				filteredHB = append(filteredHB, ws)
			}
		}
		hbList = filteredHB

		filteredManaged := make([]workspaces.Workspace, 0, len(managedList))
		for _, ws := range managedList {
			if actor != "" && (strings.EqualFold(strings.TrimSpace(ws.OwnerUPN), actor) || a.groupStore.IsLeaderOfUser(actor, ws.OwnerUPN)) {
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

	ds := a.entStore.GetDeploymentSettings()
	haInfo := a.buildHAStatus(r.Context())
	payload := map[string]any{
		"workspaces":         map[string]any{"workspaces": hbList},
		"managed_workspaces": managedList,
		"templates":          tplList,
		"shares":             sharesList,
		"quota_usage":          a.quotaMgr.Usage(actor, callerGroups),
		"effective_groups":     effGroups,
		"agent_execution_mode": a.cfg.AgentExecMode,
		"groups":             a.groupStore.ListForCaller(actor, role == "admin"),
		"ha":                 haInfo,
		"ssh_relay_default":  ds.SSHRelayDefault,
	}
	if role == "admin" {
		payload["quotas"] = a.quotaMgr.ListQuotas()
		payload["user_quotas"] = a.quotaMgr.ListUserQuotas()
		payload["prebuilds"] = a.prebuildPool.Available()
		payload["relay_stats"] = a.aggregateRelayStats()
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Che-Lifecycle-Replica", a.cfg.ReplicaID)
	if lid, _ := haInfo["leader_id"].(string); lid != "" {
		w.Header().Set("X-Che-Lifecycle-Leader", lid)
	}
	_ = json.NewEncoder(w).Encode(payload)
}

// buildMux assembles every control-plane route (the auth middleware wraps this mux).
func (a *lifecycleApp) buildMux() *http.ServeMux {
	m := http.NewServeMux()
	m.Handle("/v1/events/stream", a.eventHub)
	m.HandleFunc("/v1/ha/status", a.handleHAStatus)
	m.HandleFunc("/metrics", a.handleMetrics)
	m.HandleFunc("/v1/bootstrap", a.handleBootstrap)

	// Internal-token-only control-plane endpoints.
	m.HandleFunc("/v1/internal/console-state/", a.handleConsoleState)
	m.HandleFunc("/v1/internal/runtime-policy", a.handleRuntimePolicy)
	m.HandleFunc("/v1/ssh-relay/report", a.handleRelayReport)
	m.HandleFunc("/v1/ssh-relay/stats", a.handleRelayStats)

	m.Handle("/v1/prebuilds", a.prebuildPool.HTTPHandler())
	m.Handle("/v1/prebuilds/", a.prebuildPool.HTTPHandler())
	m.Handle("/v1/templates", a.templateReg.HTTPHandler())
	m.Handle("/v1/templates/", a.templateReg.HTTPHandler())
	m.Handle("/v1/shares", a.shareMgr.HTTPHandler())
	m.Handle("/share/", a.shareMgr.HTTPHandler())
	m.Handle("/v1/builds/", a.buildLogs.HTTPHandler())
	m.Handle("/v1/quotas", a.quotaMgr.HTTPHandler())
	m.Handle("/v1/quotas/", a.quotaMgr.HTTPHandler())
	m.Handle("/v1/notifications/", a.notifier.HTTPHandler())
	m.Handle("/v1/insights/", a.insightStore.HTTPHandler())
	m.Handle("/scim/v2/", a.scimStore.HTTPHandler())
	m.Handle("/v1/scim/revoked", a.scimStore.RevokedHTTPHandler())
	m.Handle("/v1/extauth/", a.gitAuth.HTTPHandler())
	m.Handle("/v1/ssh-endpoints", a.sshRelay.HTTPHandler())
	m.Handle("/v1/ssh-endpoints/", a.sshRelay.HTTPHandler())
	m.Handle("/v1/ssh-relay/", a.sshRelay.HTTPHandler())
	m.Handle("/v1/ws", a.wsMgr.HTTPHandler())
	m.Handle("/v1/ws/", a.wsMgr.HTTPHandler())
	for _, p := range []string{"/v1/roles", "/v1/role-assignments", "/v1/service-accounts", "/v1/connections", "/v1/appearance", "/v1/deployment-settings"} {
		m.Handle(p, a.entStore.HTTPHandler())
	}
	m.Handle("/v1/groups", a.groupStore.HTTPHandler())
	m.Handle("/v1/groups/", a.groupStore.HTTPHandler())
	m.Handle("/mcp", a.mcpSrv)
	m.Handle("/", a.ctrl.HTTPHandler())
	return m
}

// --- Background runners -------------------------------------------------------------------

// leaderStep acquires/renews the distributed lease and starts or stops the leader-only sweep.
func (a *lifecycleApp) leaderStep(ctx context.Context, sweepCancel *context.CancelFunc) {
	ok, err := a.haStore.TryAcquireLease(ctx, leaderLeaseName, a.cfg.ReplicaID, a.leaseTTL)
	if err == nil && ok {
		a.isLeader.Store(true)
		if *sweepCancel == nil {
			sctx, cancel := context.WithCancel(ctx)
			*sweepCancel = cancel
			go a.ctrl.Run(sctx)
			go a.inPodHeartbeatLoop(sctx)
			if a.cfg.DormancyEnabled {
				go a.dormancyLoop(sctx)
			}
		}
		return
	}
	a.isLeader.Store(false)
	if *sweepCancel != nil {
		(*sweepCancel)()
		*sweepCancel = nil
	}
}

func (a *lifecycleApp) inPodHeartbeatLoop(ctx context.Context) {
	every := a.cfg.CheckInterval
	if every <= 0 || every > 15*time.Second {
		every = 15 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	a.pollInPodHeartbeats(ctx)
	if a.wsMgr != nil {
		a.wsMgr.CheckPodHealthAndAlert(ctx)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.pollInPodHeartbeats(ctx)
			if a.wsMgr != nil {
				a.wsMgr.CheckPodHealthAndAlert(ctx)
			}
		}
	}
}

var httpLatencyBounds = []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 1.5, 2.5, 5.0}

type metricStatusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (r *metricStatusRecorder) WriteHeader(code int) {
	if !r.wroteHeader {
		r.status = code
		r.wroteHeader = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *metricStatusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *metricStatusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := r.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, errors.New("hijack not supported")
}

func (r *metricStatusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func normalizeMetricPath(p string) string {
	switch {
	case p == "/v1/ws", p == "/healthz", p == "/metrics", p == "/v1/bootstrap",
		p == "/v1/activity", p == "/v1/shares", p == "/v1/quotas", p == "/v1/templates",
		p == "/v1/groups", p == "/v1/mcp", p == "/mcp", p == "/v1/deployment-settings",
		p == "/v1/service-accounts", p == "/v1/ha/status", p == "/v1/internal/runtime-policy":
		return p
	case strings.HasPrefix(p, "/v1/ws/"):
		return "/v1/ws/*"
	case strings.HasPrefix(p, "/v1/templates/"):
		return "/v1/templates/*"
	case strings.HasPrefix(p, "/v1/groups/"):
		return "/v1/groups/*"
	case strings.HasPrefix(p, "/v1/quotas/"):
		return "/v1/quotas/*"
	case strings.HasPrefix(p, "/share/"):
		return "/share/*"
	case strings.HasPrefix(p, "/v1/ssh-relay/"):
		return "/v1/ssh-relay/*"
	case strings.HasPrefix(p, "/scim/v2/"):
		return "/scim/v2/*"
	case strings.HasPrefix(p, "/v1/events/"):
		return "/v1/events/*"
	case strings.HasPrefix(p, "/v1/builds/"):
		return "/v1/builds/*"
	default:
		return "/other"
	}
}

func (a *lifecycleApp) withHTTPMetrics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		normPath := normalizeMetricPath(r.URL.Path)
		if normPath == "/metrics" {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		rec := &metricStatusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		dur := time.Since(start)
		key := r.Method + "|" + normPath + "|" + strconv.Itoa(rec.status)
		val, _ := a.httpReqCounts.LoadOrStore(key, &atomic.Uint64{})
		val.(*atomic.Uint64).Add(1)
		if normPath != "/v1/events/*" && normPath != "/v1/builds/*" && normPath != "/v1/ssh-relay/*" {
			sec := dur.Seconds()
			for i, b := range httpLatencyBounds {
				if sec <= b {
					a.httpDurBuckets[i].Add(1)
				}
			}
			a.httpDurBuckets[len(httpLatencyBounds)].Add(1)
			a.httpDurMicrosSum.Add(uint64(dur.Microseconds()))
			a.httpDurCount.Add(1)
		}
	})
}

func (a *lifecycleApp) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	allWS := a.wsMgr.List()
	runningWS := 0
	for _, ws := range allWS {
		if strings.EqualFold(ws.Status, "running") {
			runningWS++
		}
	}
	sharesCount := 0
	if a.shareMgr != nil {
		sharesCount = len(a.shareMgr.List())
	}
	leaderVal := 0
	if a.isLeader.Load() {
		leaderVal = 1
	}
	relayTunnels := a.aggregateRelayStats().ActiveSessions
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, "# HELP che_workspaces_total Total managed workspaces\n# TYPE che_workspaces_total gauge\nche_workspaces_total %d\n", len(allWS))
	fmt.Fprintf(w, "# HELP che_workspaces_running Currently running workspaces\n# TYPE che_workspaces_running gauge\nche_workspaces_running %d\n", runningWS)
	fmt.Fprintf(w, "# HELP che_portshares_active Active port-share grants\n# TYPE che_portshares_active gauge\nche_portshares_active %d\n", sharesCount)
	fmt.Fprintf(w, "# HELP che_ssh_relay_active_tunnels Active multiplexed SSH relay tunnels\n# TYPE che_ssh_relay_active_tunnels gauge\nche_ssh_relay_active_tunnels %d\n", relayTunnels)
	fmt.Fprintf(w, "# HELP che_ha_is_leader Whether this replica holds the HA leader lease (1=leader, 0=standby)\n# TYPE che_ha_is_leader gauge\nche_ha_is_leader %d\n", leaderVal)
	fmt.Fprintf(w, "# HELP che_heartbeat_poll_duration_seconds Duration of the last concurrent in-pod heartbeat poll cycle\n# TYPE che_heartbeat_poll_duration_seconds gauge\nche_heartbeat_poll_duration_seconds %.6f\n", float64(a.lastHBPollDurationMs.Load())/1000.0)
	fmt.Fprintf(w, "# HELP che_heartbeat_polled_pods Number of in-pod workspaces polled in the last cycle\n# TYPE che_heartbeat_polled_pods gauge\nche_heartbeat_polled_pods %d\n", a.lastHBPollCount.Load())

	var reqKeys []string
	a.httpReqCounts.Range(func(k, _ any) bool {
		reqKeys = append(reqKeys, k.(string))
		return true
	})
	sort.Strings(reqKeys)
	fmt.Fprintf(w, "# HELP che_http_requests_total Total control-plane HTTP requests partitioned by method, path, and status\n# TYPE che_http_requests_total counter\n")
	for _, key := range reqKeys {
		parts := strings.SplitN(key, "|", 3)
		if len(parts) != 3 {
			continue
		}
		if v, ok := a.httpReqCounts.Load(key); ok {
			fmt.Fprintf(w, "che_http_requests_total{method=%q,path=%q,status=%q} %d\n", parts[0], parts[1], parts[2], v.(*atomic.Uint64).Load())
		}
	}
	fmt.Fprintf(w, "# HELP che_http_request_duration_seconds Control-plane HTTP request latency histogram\n# TYPE che_http_request_duration_seconds histogram\n")
	for i, b := range httpLatencyBounds {
		fmt.Fprintf(w, "che_http_request_duration_seconds_bucket{le=\"%g\"} %d\n", b, a.httpDurBuckets[i].Load())
	}
	fmt.Fprintf(w, "che_http_request_duration_seconds_bucket{le=\"+Inf\"} %d\n", a.httpDurBuckets[len(httpLatencyBounds)].Load())
	fmt.Fprintf(w, "che_http_request_duration_seconds_sum %.6f\n", float64(a.httpDurMicrosSum.Load())/1e6)
	fmt.Fprintf(w, "che_http_request_duration_seconds_count %d\n", a.httpDurCount.Load())
}

func (a *lifecycleApp) pollInPodHeartbeats(ctx context.Context) {
	if a.wsMgr == nil || a.ctrl == nil {
		return
	}
	start := time.Now()
	var targets []workspaces.Workspace
	for _, ws := range a.wsMgr.List() {
		if !strings.EqualFold(ws.Status, "running") || ws.AgentMode != "in-pod" || strings.TrimSpace(ws.PodIP) == "" {
			continue
		}
		targets = append(targets, ws)
	}
	if len(targets) == 0 {
		a.lastHBPollCount.Store(0)
		a.lastHBPollDurationMs.Store(time.Since(start).Milliseconds())
		return
	}
	client := a.hbClient
	if client == nil {
		client = &http.Client{
			Timeout: 2 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        256,
				MaxIdleConnsPerHost: 64,
				IdleConnTimeout:     90 * time.Second,
			},
		}
		a.hbClient = client
	}

	const maxWorkers = 32
	workers := len(targets)
	if workers > maxWorkers {
		workers = maxWorkers
	}
	jobs := make(chan workspaces.Workspace, len(targets))
	for _, ws := range targets {
		jobs <- ws
	}
	close(jobs)

	var mu sync.Mutex
	batch := make([]lifecycle.ActivityHeartbeat, 0, len(targets))
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for ws := range jobs {
				probeURL := fmt.Sprintf("http://%s:13333/telemetry", strings.TrimSpace(ws.PodIP))
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
				if err != nil {
					continue
				}
				resp, err := client.Do(req)
				if err != nil {
					continue
				}
				var snap struct {
					ActiveConnections int               `json:"active_connections"`
					TotalEvents       uint64            `json:"total_events"`
					LastActivity      time.Time         `json:"last_activity"`
					SourceCounts      map[string]uint64 `json:"source_counts"`
				}
				if resp.StatusCode == http.StatusOK {
					_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&snap)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					continue
				}
				now := time.Now().UTC()
				lastAct := snap.LastActivity
				if lastAct.IsZero() {
					lastAct = now
				}
				mu.Lock()
				batch = append(batch, lifecycle.ActivityHeartbeat{
					Workspace:         ws.Name,
					Namespace:         ws.Namespace,
					Actor:             ws.OwnerUPN,
					Owner:             ws.OwnerUPN,
					Source:            "in-pod-agent",
					LastActivity:      lastAct,
					ActiveConnections: snap.ActiveConnections,
					TotalEvents:       snap.TotalEvents,
					SourceCounts:      snap.SourceCounts,
					Timestamp:         now,
				})
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(batch) > 0 {
		a.ctrl.RecordActivityBatch(batch)
	}
	a.lastHBPollCount.Store(int64(len(batch)))
	a.lastHBPollDurationMs.Store(time.Since(start).Milliseconds())
}

func (a *lifecycleApp) dormancyLoop(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	a.dormancySweep(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.dormancySweep(ctx)
		}
	}
}

// Run starts all background goroutines (leader election, SSE HA fan-out, settings sync)
// and blocks until ctx is cancelled.
func (a *lifecycleApp) Run(ctx context.Context) {
	every := a.cfg.EventSyncEvery
	if every <= 0 {
		every = 500 * time.Millisecond
	}
	a.eventHub.AttachStore(ctx, a.haStore, haSyncKeys, every)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		var sweepCancel context.CancelFunc
		tick := time.NewTicker(a.leaseTTL / 2)
		defer tick.Stop()
		a.leaderStep(ctx, &sweepCancel)
		for {
			select {
			case <-ctx.Done():
				if sweepCancel != nil {
					sweepCancel()
				}
				return
			case <-tick.C:
				a.leaderStep(ctx, &sweepCancel)
			}
		}
	}()
	go func() {
		defer wg.Done()
		every := a.cfg.SettingsSyncEvery
		if every <= 0 {
			every = 2 * time.Second
		}
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				a.syncSettingsOnce()
			}
		}
	}()
	<-ctx.Done()
	wg.Wait()
}

func sha256Key(pass string) []byte { return sumSHA256([]byte(pass)) }
