// SPDX-License-Identifier: EPL-2.0

// Package workspaces provides clean-room DevWorkspace lifecycle provisioning (Create,
// Start, Stop, Delete) enforcing Entra ID group template ACLs, owner/admin object-level
// authorization, per-group & per-user quotas, dedicated per-workspace Kubernetes PVCs
// (with Dell PowerStore CSI thin-clone prebuild support), unique per-workspace UIDs,
// confined WorkDir + O_NOFOLLOW file seeding, sshrelay registration, and SIEM audit events.
package workspaces

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/agent"
	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
	"github.com/elazzi/che-microk8s-extensions/pkg/buildlog"
	"github.com/elazzi/che-microk8s-extensions/pkg/prebuild"
	"github.com/elazzi/che-microk8s-extensions/pkg/quotas"
	"github.com/elazzi/che-microk8s-extensions/pkg/sshrelay"
	"github.com/elazzi/che-microk8s-extensions/pkg/templates"
)

var (
	validNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,50}[a-z0-9]$`)
	userSlugRe  = regexp.MustCompile(`[^a-z0-9]+`)

	// ErrNotFound indicates the requested workspace does not exist.
	ErrNotFound = errors.New("workspace not found")
	// ErrForbidden indicates the caller is neither the workspace owner nor a platform admin.
	ErrForbidden = errors.New("access denied: workspace belongs to another user")
	// ErrRateLimited indicates the caller exceeded the per-user workspace creation rate limit.
	ErrRateLimited = errors.New("workspace creation rate limit exceeded; retry after 60 seconds")
)

// Workspace represents a provisioned developer workspace.
type Workspace struct {
	Name              string    `json:"name"`
	Namespace         string    `json:"namespace"`
	OwnerUPN          string    `json:"owner_upn"`
	TemplateName      string    `json:"template_name"`
	TemplateVersion   string    `json:"template_version"`
	ContainerImage    string    `json:"container_image,omitempty"`
	DotfilesRepo      string            `json:"dotfiles_repo,omitempty"`
	PostStartScript   string            `json:"post_start_script,omitempty"`
	EnvSecretKeys     []string          `json:"env_secret_keys,omitempty"`
	EncryptedEnv      map[string]string `json:"-"`
	Preset            string            `json:"preset,omitempty"`
	CopilotPolicy     string    `json:"copilot_policy"`
	CPU               int       `json:"cpu"`
	MemoryGiB         int       `json:"memory_gib"`
	StorageGiB        int       `json:"storage_gib"`
	UID               int64     `json:"uid,omitempty"`
	PVCName           string    `json:"pvc_name,omitempty"`
	StorageClass      string    `json:"storage_class,omitempty"`
	VolumeBackend     string    `json:"volume_backend,omitempty"`      // k8s-pvc | local-dir
	ThinCloneSnapshot string    `json:"thin_clone_snapshot,omitempty"` // PowerStore VolumeSnapshot ID/name
	AgentMode         string    `json:"agent_mode,omitempty"`          // in-pod | local-process
	PodIP             string    `json:"pod_ip,omitempty"`
	IDEPort           int       `json:"ide_port,omitempty"`
	WorkDir           string    `json:"work_dir"`
	SSHPort           int       `json:"ssh_port"`
	Status            string    `json:"status"` // running | stopped
	CreatedAt         time.Time `json:"created_at"`
}

// CreateRequest is the payload for POST /v1/ws.
type CreateRequest struct {
	Name           string            `json:"name"`
	TemplateName   string            `json:"template_name"`
	Preset         string            `json:"preset,omitempty"`
	DotfilesRepo   string            `json:"dotfiles_repo,omitempty"`
	CPU            int               `json:"cpu,omitempty"`
	MemoryGiB      int               `json:"memory_gib,omitempty"`
	StorageGiB     int               `json:"storage_gib,omitempty"`
	SourcePVCName  string            `json:"-"`
	InitialSecrets map[string]string `json:"-"`
}

// ValidateDotfilesRepoURL rejects shell metacharacters and non-HTTPS/SSH Git URLs.
func ValidateDotfilesRepoURL(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if len(s) > 512 {
		return errors.New("dotfiles_repo exceeds 512 characters")
	}
	if !(strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "git@")) {
		return errors.New("dotfiles_repo must start with https:// or git@")
	}
	if strings.ContainsAny(s, " \t\r\n;|&$`()<>'\"\\") {
		return errors.New("dotfiles_repo contains disallowed characters")
	}
	return nil
}

// KeyValuePersister abstracts pluggable persistence (FileStore or PostgresStore).
type KeyValuePersister interface {
	LoadJSON(key string, dst any) (bool, error)
	SaveJSON(key string, val any) error
}

// versionedKeyValuePersister enables lightweight cross-replica revision checks across
// active-active che-lifecycle-controller replicas backed by PostgreSQL.
type versionedKeyValuePersister interface {
	PeekRevision(key string) (uint64, bool, error)
	LoadVersionedJSON(key string, dst any) (uint64, bool, error)
}

// casKeyValuePersister enables optimistic compare-and-swap writes so concurrent active-active
// HA replicas reload, merge, and retry rather than silently overwriting each other.
type casKeyValuePersister interface {
	versionedKeyValuePersister
	CompareAndSwapJSON(key string, expectedRev uint64, val any) (uint64, error)
}

// Config wires the workspace Manager to sibling control-plane stores, dedicated K8s PVC provisioning,
// PowerStore thin-clone prebuild pool, and in-pod or local-process che-agent execution.
type Config struct {
	WorkspacesRoot     string
	AgentBin           string
	CAPubKeyFile       string
	LifecycleURL       string
	DefaultSSHPort     int
	StorageClass       string
	LabResourceCap     bool
	AgentExecutionMode string // "in-pod" | "local-process"
	WorkspaceImage     string
	K8sStorage         K8sStorageProvisioner
	Prebuilds          *prebuild.Pool
	Templates          *templates.Registry
	Quotas             *quotas.Manager
	Relay              *sshrelay.Relay
	BuildLogs          *buildlog.Store
	Audit              audit.Recorder
	Persister             KeyValuePersister
	CreateRateLimitPerMin int
	SecretsEncryptionKey  string
	OnPodAlert            func(ws *Workspace, health PodHealth)
	IsTeamLeaderOf        func(leaderUPN, memberUPN string) bool
	OnChange              func(event string, ws *Workspace)
}

// Manager orchestrates workspace Create/Start/Stop/Delete operations.
type Manager struct {
	cfg                  Config
	mu                   sync.RWMutex
	items                map[string]*Workspace
	procs                map[string]*exec.Cmd
	alertedPods          map[string]bool
	stateFile            string
	lastRev              uint64
	lastSync             time.Time
	secretsCache         map[string]map[string]string
	secretsRev           uint64
	secretsLastSync      time.Time
	fallbackAESKey       []byte
	defaultStorageGiB    int
	labResourceCap       bool
	enforceNetworkPolicy bool
	allowedRegistries    []string
	createRateMu         sync.Mutex
	createRateLimit      int
	createWindow         map[string][]time.Time
	dynamicStorageFn     func() (storageClass, snapshotClass string)
	onActivity           func(owner, workspace, template, ideType string, copilot, prebuild bool, activeMinutes float64)
}

// SetCreateRateLimit sets the maximum number of workspace creations allowed per UPN per minute.
// Passing a value <= 0 disables per-user creation rate limiting.
func (m *Manager) SetCreateRateLimit(maxPerMinute int) {
	m.createRateMu.Lock()
	m.createRateLimit = maxPerMinute
	m.createRateMu.Unlock()
}

func (m *Manager) allowWorkspaceCreate(actor string) bool {
	m.createRateMu.Lock()
	defer m.createRateMu.Unlock()
	limit := m.createRateLimit
	if limit == 0 {
		limit = 12
	}
	if limit < 0 {
		return true
	}
	key := strings.ToLower(strings.TrimSpace(actor))
	if key == "" {
		key = "_anonymous"
	}
	if m.createWindow == nil {
		m.createWindow = make(map[string][]time.Time)
	}
	now := time.Now()
	cutoff := now.Add(-time.Minute)
	prev := m.createWindow[key]
	recent := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			recent = append(recent, ts)
		}
	}
	if len(recent) >= limit {
		m.createWindow[key] = recent
		return false
	}
	m.createWindow[key] = append(recent, now)
	return true
}

// SetDefaultStorageGiB dynamically updates the default per-workspace PVC size (GiB) used when a request omits storage_gib.
func (m *Manager) SetDefaultStorageGiB(gib int) {
	if gib < 1 {
		return
	}
	m.mu.Lock()
	m.defaultStorageGiB = gib
	m.mu.Unlock()
}

// SetLabResourceCap dynamically toggles K8s lab resource capping for newly started workspace pods.
func (m *Manager) SetLabResourceCap(enabled bool) {
	m.mu.Lock()
	m.labResourceCap = enabled
	m.mu.Unlock()
}

func (m *Manager) effectiveDefaultStorageGiB() int {
	m.mu.RLock()
	v := m.defaultStorageGiB
	m.mu.RUnlock()
	if v > 0 {
		return v
	}
	return 30
}

func (m *Manager) effectiveLabResourceCap() bool {
	m.mu.RLock()
	v := m.labResourceCap
	m.mu.RUnlock()
	return v || m.cfg.LabResourceCap
}

// SetEnforceNetworkPolicy toggles automatic Zero-Trust Kubernetes NetworkPolicy reconciliation in <user>-<hash8>-che namespaces.
func (m *Manager) SetEnforceNetworkPolicy(enabled bool) {
	m.mu.Lock()
	m.enforceNetworkPolicy = enabled
	m.mu.Unlock()
}

func (m *Manager) effectiveEnforceNetworkPolicy() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.enforceNetworkPolicy
}

// SetAllowedImageRegistries configures comma-separated approved OCI image prefixes enforced on workspace creation.
func (m *Manager) SetAllowedImageRegistries(raw string) {
	var list []string
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			list = append(list, strings.ToLower(p))
		}
	}
	m.mu.Lock()
	m.allowedRegistries = list
	m.mu.Unlock()
}

func (m *Manager) checkImageAllowed(img string) error {
	img = strings.TrimSpace(img)
	m.mu.RLock()
	allowed := m.allowedRegistries
	m.mu.RUnlock()
	if img == "" || len(allowed) == 0 {
		return nil
	}
	lower := strings.ToLower(img)
	for _, prefix := range allowed {
		if strings.HasPrefix(lower, prefix) {
			return nil
		}
	}
	return fmt.Errorf("container image %q is blocked by cluster allowed_image_registries policy %v", img, allowed)
}

// StopByOwner immediately stops all running workspaces owned by ownerUPN (used on user suspension/offboarding).
func (m *Manager) StopByOwner(ownerUPN, actor string) int {
	owner := strings.TrimSpace(ownerUPN)
	if owner == "" {
		return 0
	}
	all := m.List()
	stopped := 0
	for _, w := range all {
		if strings.EqualFold(w.OwnerUPN, owner) && w.Status != "stopped" {
			if _, err := m.stopWithRole(w.Name, actor, true); err == nil {
				stopped++
			}
		}
	}
	return stopped
}

// SetDynamicStorageConfig registers a callback returning live Deployment Settings storage/snapshot
// classes so non-empty runtime classes dynamically govern new workspace PVCs and VolumeSnapshot clones.
func (m *Manager) SetDynamicStorageConfig(fn func() (storageClass, snapshotClass string)) {
	m.mu.Lock()
	m.dynamicStorageFn = fn
	m.mu.Unlock()
}

// SetOnActivity registers a callback invoked on workspace Create and Start so deployment insights
// record live workspace usage samples automatically.
func (m *Manager) SetOnActivity(fn func(owner, workspace, template, ideType string, copilot, prebuild bool, activeMinutes float64)) {
	m.mu.Lock()
	m.onActivity = fn
	m.mu.Unlock()
}

func (m *Manager) effectiveStorageConfig() (storageClass, snapshotClass string) {
	sc := strings.TrimSpace(m.cfg.StorageClass)
	snap := ""
	m.mu.RLock()
	fn := m.dynamicStorageFn
	m.mu.RUnlock()
	if fn != nil {
		dynSC, dynSnap := fn()
		if trimmedSC := strings.TrimSpace(dynSC); trimmedSC != "" {
			sc = trimmedSC
		}
		if trimmedSnap := strings.TrimSpace(dynSnap); trimmedSnap != "" {
			snap = trimmedSnap
		}
	}
	return sc, snap
}

func (m *Manager) fireActivity(ws *Workspace) {
	if ws == nil {
		return
	}
	m.mu.RLock()
	fn := m.onActivity
	m.mu.RUnlock()
	if fn != nil {
		copilot := !strings.EqualFold(strings.TrimSpace(ws.CopilotPolicy), "denied")
		prebuildUsed := strings.TrimSpace(ws.ThinCloneSnapshot) != ""
		fn(ws.OwnerUPN, ws.Name, ws.TemplateName, "windows-vscode-ssh", copilot, prebuildUsed, 1.0)
	}
}

// SyncUserResourceQuota looks up the owner's effective quota and immediately reconciles
// ResourceQuota/user-storage-quota in <user>-<hash8>-che when K8s storage is configured
// (returning nil in local-process mode when K8s client is nil or if the namespace does not exist yet).
func (m *Manager) SyncUserResourceQuota(ctx context.Context, owner string) error {
	owner = strings.TrimSpace(owner)
	if owner == "" || m.cfg.K8sStorage == nil {
		return nil
	}
	syncer, ok := m.cfg.K8sStorage.(K8sQuotaSynchronizer)
	if !ok {
		return nil
	}
	effQuota := quotas.GroupQuota{MaxWorkspaces: 3, MaxCPU: 16, MaxMemoryGiB: 32, MaxStorageGiB: 100}
	if m.cfg.Quotas != nil {
		effQuota = m.cfg.Quotas.EffectiveQuotaForUser(owner, nil)
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
	}
	return syncer.SyncNamespaceResourceQuota(ctx, UserNamespaceForUPN(owner), owner, effQuota)
}

// isConfinedWorkDir verifies that workDir resolves strictly inside root (with no symlink traversal).
func isConfinedWorkDir(workDir, root string) bool {
	if strings.TrimSpace(root) == "" || strings.TrimSpace(workDir) == "" {
		return false
	}
	cleanRoot := filepath.Clean(root)
	cleanTarget := filepath.Clean(workDir)
	prefix := cleanRoot + string(os.PathSeparator)
	if !strings.HasPrefix(cleanTarget, prefix) {
		return false
	}
	rel, err := filepath.Rel(cleanRoot, cleanTarget)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return false
	}
	cur := cleanRoot
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		if fi, lerr := os.Lstat(cur); lerr == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return false
			}
		}
	}
	return true
}

func (m *Manager) sanitizeLoadedMap(loaded map[string]*Workspace) map[string]*Workspace {
	out := make(map[string]*Workspace, len(loaded))
	for rawKey, ws := range loaded {
		if ws == nil {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(ws.Name))
		if name == "" {
			name = strings.ToLower(strings.TrimSpace(rawKey))
		}
		if !validNameRe.MatchString(name) {
			continue
		}
		ws.Name = name
		if ws.WorkDir != "" && ws.WorkDir != "/projects" {
			if m.cfg.WorkspacesRoot == "" {
				ws.WorkDir = "/projects"
			} else {
				expected := filepath.Join(filepath.Clean(m.cfg.WorkspacesRoot), name, "projects")
				if !isConfinedWorkDir(ws.WorkDir, m.cfg.WorkspacesRoot) {
					ws.WorkDir = expected
				} else {
					ws.WorkDir = filepath.Clean(ws.WorkDir)
				}
			}
		}
		out[name] = ws
	}
	return out
}

// NewManager creates a workspace Manager.
func NewManager(cfg Config) *Manager {
	if cfg.DefaultSSHPort <= 0 {
		cfg.DefaultSSHPort = 2222
	}
	if strings.TrimSpace(cfg.AgentExecutionMode) == "" {
		if cfg.K8sStorage != nil && strings.TrimSpace(cfg.WorkspacesRoot) == "" {
			cfg.AgentExecutionMode = "in-pod"
		} else {
			cfg.AgentExecutionMode = "local-process"
		}
	}
	m := &Manager{
		cfg:             cfg,
		items:           make(map[string]*Workspace),
		procs:           make(map[string]*exec.Cmd),
		createRateLimit: cfg.CreateRateLimitPerMin,
	}
	if cfg.Persister != nil {
		var loaded map[string]*Workspace
		if ok, err := cfg.Persister.LoadJSON("workspaces", &loaded); err == nil && ok && loaded != nil {
			m.items = m.sanitizeLoadedMap(loaded)
			for _, ws := range m.items {
				if ws.Status == "running" {
					m.ensureAgentLocked(ws)
				}
			}
		}
		m.loadSecretsLocked()
	}
	return m
}

func (m *Manager) notifyChange(event string, ws *Workspace) {
	if m.cfg.OnChange != nil {
		var cp *Workspace
		if ws != nil {
			v := *ws
			cp = &v
		}
		m.cfg.OnChange(event, cp)
	}
}

// SetStateFile loads persisted workspaces and writes future changes atomically.
func (m *Manager) SetStateFile(path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stateFile = strings.TrimSpace(path)
	if m.stateFile == "" {
		return nil
	}
	if m.cfg.Persister != nil {
		var loaded map[string]*Workspace
		if ok, err := m.cfg.Persister.LoadJSON("workspaces", &loaded); err == nil && ok && loaded != nil {
			m.items = m.sanitizeLoadedMap(loaded)
			m.loadSecretsLocked()
			for _, ws := range m.items {
				if ws.Status == "running" {
					m.ensureAgentLocked(ws)
				}
			}
			return nil
		}
	}
	m.loadSecretsLocked()
	raw, err := os.ReadFile(m.stateFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var loaded map[string]*Workspace
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return err
	}
	if loaded != nil {
		m.items = m.sanitizeLoadedMap(loaded)
	}
	m.rehydrateSecretsLocked()
	for _, ws := range m.items {
		if ws.Status == "running" {
			m.ensureAgentLocked(ws)
		}
	}
	m.persistLocked()
	return nil
}

// ensureAgentLocked guarantees a running workspace has a live SSH endpoint registered with
// sshrelay (either its Kubernetes PodIP:2222 in "in-pod" mode or a confined local che-agent process).
func (m *Manager) ensureAgentLocked(ws *Workspace) {
	if ws == nil || !validNameRe.MatchString(ws.Name) {
		return
	}
	if ws.UID == 0 {
		ws.UID = WorkspaceUID(ws.OwnerUPN, ws.Name)
	}
	if ws.AgentMode == "in-pod" || strings.EqualFold(m.cfg.AgentExecutionMode, "in-pod") {
		ws.AgentMode = "in-pod"
		if ws.SSHPort <= 0 {
			ws.SSHPort = 2222
		}
		if ws.IDEPort <= 0 {
			ws.IDEPort = 3100
		}
		if m.cfg.K8sStorage != nil && ws.PodIP == "" {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			if ip, _, err := m.cfg.K8sStorage.GetWorkspacePodEndpoint(ctx, ws.Namespace, ws.Name); err == nil && ip != "" {
				ws.PodIP = ip
			}
			cancel()
		}
		if m.cfg.Relay != nil && ws.PodIP != "" {
			_ = m.cfg.Relay.Register(sshrelay.Endpoint{
				Workspace: ws.Name,
				Host:      ws.PodIP,
				Port:      ws.SSHPort,
				OwnerUPN:  ws.OwnerUPN,
			})
		}
		return
	}

	ws.AgentMode = "local-process"
	if ws.SSHPort > 0 {
		if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", ws.SSHPort), 150*time.Millisecond); err == nil {
			_ = c.Close()
			if m.cfg.Relay != nil {
				_ = m.cfg.Relay.Register(sshrelay.Endpoint{
					Workspace: ws.Name,
					Host:      "127.0.0.1",
					Port:      ws.SSHPort,
					OwnerUPN:  ws.OwnerUPN,
				})
			}
			return
		}
	}
	confinedDir := ws.WorkDir != "" && ws.WorkDir != "/projects" && isConfinedWorkDir(ws.WorkDir, m.cfg.WorkspacesRoot)
	if m.cfg.AgentBin != "" && m.cfg.CAPubKeyFile != "" && (ws.WorkDir == "/projects" || confinedDir) {
		sshPort := ws.SSHPort
		if sshPort <= 0 || sshPort == m.cfg.DefaultSSHPort {
			if p, err := pickFreePort(); err == nil {
				sshPort = p
			}
		} else if ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", sshPort)); err == nil {
			_ = ln.Close()
		} else if p, err := pickFreePort(); err == nil {
			sshPort = p
		}
		httpPort, _ := pickFreePort()
		args := []string{
			"--ssh-addr", fmt.Sprintf("127.0.0.1:%d", sshPort),
			"--http-addr", fmt.Sprintf("127.0.0.1:%d", httpPort),
			"--ca-pubkey-file", m.cfg.CAPubKeyFile,
			"--owner-upn", ws.OwnerUPN,
			"--workspace", ws.Name,
			"--namespace", ws.Namespace,
			"--workdir", ws.WorkDir,
			"--lifecycle-url", m.cfg.LifecycleURL,
		}
		if confinedDir {
			args = append(args, "--host-key-file", filepath.Join(filepath.Dir(ws.WorkDir), "ssh_host_ed25519_key"))
		}
		cmd := exec.Command(m.cfg.AgentBin, args...)
		if err := cmd.Start(); err == nil {
			ws.SSHPort = sshPort
			m.procs[ws.Name] = cmd
		}
	}
	if m.cfg.Relay != nil && ws.SSHPort > 0 {
		_ = m.cfg.Relay.Register(sshrelay.Endpoint{
			Workspace: ws.Name,
			Host:      "127.0.0.1",
			Port:      ws.SSHPort,
			OwnerUPN:  ws.OwnerUPN,
		})
	}
}

func (m *Manager) persistLocked() {
	m.persistMutationLocked(nil)
}

func (m *Manager) persistMutationLocked(apply func(items map[string]*Workspace)) {
	if apply != nil {
		apply(m.items)
	}
	if m.cfg.Persister != nil {
		if cp, ok := m.cfg.Persister.(casKeyValuePersister); ok && apply != nil {
			const maxCASAttempts = 5
			saved := false
			for attempt := 0; attempt < maxCASAttempts; attempt++ {
				newRev, err := cp.CompareAndSwapJSON("workspaces", m.lastRev, m.items)
				if err == nil {
					m.lastRev = newRev
					m.lastSync = time.Now()
					saved = true
					break
				}
				var fresh map[string]*Workspace
				rev, found, loadErr := cp.LoadVersionedJSON("workspaces", &fresh)
				if loadErr != nil {
					break
				}
				if found && fresh != nil {
					m.items = m.sanitizeLoadedMap(fresh)
				} else {
					m.items = make(map[string]*Workspace)
				}
				m.rehydrateSecretsLocked()
				m.lastRev = rev
				apply(m.items)
			}
			if !saved {
				_ = m.cfg.Persister.SaveJSON("workspaces", m.items)
				if rev, found, err := cp.PeekRevision("workspaces"); err == nil && found {
					m.lastRev = rev
					m.lastSync = time.Now()
				}
			}
		} else {
			_ = m.cfg.Persister.SaveJSON("workspaces", m.items)
			if vp, ok := m.cfg.Persister.(versionedKeyValuePersister); ok {
				if rev, found, err := vp.PeekRevision("workspaces"); err == nil && found {
					m.lastRev = rev
					m.lastSync = time.Now()
				}
			}
		}
	}
	if m.stateFile == "" {
		return
	}
	if dir := filepath.Dir(m.stateFile); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	raw, err := json.MarshalIndent(m.items, "", "  ")
	if err != nil {
		return
	}
	tmp := m.stateFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, m.stateFile)
	}
}

// syncFromPersister refreshes m.items when another HA replica advances the shared
// datastore revision in PostgreSQL (or disk-backed FileStore).
func (m *Manager) syncFromPersister(force bool) {
	vp, ok := m.cfg.Persister.(versionedKeyValuePersister)
	if !ok {
		return
	}
	m.mu.RLock()
	lastRev := m.lastRev
	recent := !force && !m.lastSync.IsZero() && time.Since(m.lastSync) < 120*time.Millisecond
	m.mu.RUnlock()
	if recent {
		return
	}
	rev, found, err := vp.PeekRevision("workspaces")
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastSync = time.Now()
	if !found {
		return
	}
	if rev == m.lastRev && rev == lastRev {
		return
	}
	var loaded map[string]*Workspace
	loadedRev, okLoad, lerr := vp.LoadVersionedJSON("workspaces", &loaded)
	if lerr != nil || !okLoad || loaded == nil {
		return
	}
	m.items = m.sanitizeLoadedMap(loaded)
	m.lastRev = loadedRev
	m.rehydrateSecretsLocked()
	if m.cfg.Relay != nil {
		for _, ws := range m.items {
			if ws.Status == "running" && ws.SSHPort > 0 {
				host := "127.0.0.1"
				if ws.AgentMode == "in-pod" && ws.PodIP != "" {
					host = ws.PodIP
				}
				_ = m.cfg.Relay.Register(sshrelay.Endpoint{
					Workspace: ws.Name,
					Host:      host,
					Port:      ws.SSHPort,
					OwnerUPN:  ws.OwnerUPN,
				})
			}
		}
	}
}

// Get performs an O(1) lookup for a single workspace by name.
func (m *Manager) Get(name string) (*Workspace, bool) {
	m.syncFromPersister(false)
	key := strings.ToLower(strings.TrimSpace(name))
	m.mu.RLock()
	defer m.mu.RUnlock()
	w, ok := m.items[key]
	if !ok || w == nil {
		return nil, false
	}
	cp := *w
	return &cp, true
}

// List returns all provisioned workspaces sorted by name.
func (m *Manager) List() []Workspace {
	m.syncFromPersister(false)
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Workspace, 0, len(m.items))
	for _, w := range m.items {
		out = append(out, *w)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func paginateWorkspaces(all []Workspace, cursor string, limit int) ([]Workspace, string) {
	if limit <= 0 {
		return all, ""
	}
	cur := strings.ToLower(strings.TrimSpace(cursor))
	start := 0
	if cur != "" {
		start = sort.Search(len(all), func(i int) bool { return all[i].Name > cur })
	}
	if start >= len(all) {
		return []Workspace{}, ""
	}
	end := start + limit
	next := ""
	if end < len(all) {
		next = all[end-1].Name
	} else {
		end = len(all)
	}
	return all[start:end], next
}

// ListPaginated returns up to limit workspaces strictly after cursor (sorted by name), plus nextCursor.
func (m *Manager) ListPaginated(cursor string, limit int) ([]Workspace, string) {
	return paginateWorkspaces(m.List(), cursor, limit)
}

func (m *Manager) listForOwner(ownerUPN string) []Workspace {
	owner := strings.TrimSpace(ownerUPN)
	if owner == "" {
		return []Workspace{}
	}
	all := m.List()
	filtered := make([]Workspace, 0, len(all))
	for _, w := range all {
		if strings.EqualFold(w.OwnerUPN, owner) || (m.cfg.IsTeamLeaderOf != nil && m.cfg.IsTeamLeaderOf(owner, w.OwnerUPN)) {
			filtered = append(filtered, w)
		}
	}
	return filtered
}

func canAccessWorkspace(actor, ownerUPN string, isAdmin bool) bool {
	if isAdmin {
		return true
	}
	a := strings.TrimSpace(actor)
	o := strings.TrimSpace(ownerUPN)
	return a != "" && o != "" && strings.EqualFold(a, o)
}

func (m *Manager) canManageTeamWorkspace(actor, ownerUPN string, isAdmin bool) bool {
	if canAccessWorkspace(actor, ownerUPN, isAdmin) {
		return true
	}
	if m.cfg.IsTeamLeaderOf != nil {
		return m.cfg.IsTeamLeaderOf(actor, ownerUPN)
	}
	return false
}

// Create validates Entra group template ACL + quota, claims an optional Dell PowerStore
// VolumeSnapshot thin-clone prebuild, provisions the per-user K8s Namespace/RoleBinding/ResourceQuota/PVC/Pod
// with a unique UID, safely seeds 50M-LOC Git/VSCode watcher settings, and registers sshrelay.
// CanonicalWorkspaceName enforces the mandatory "<username>-<uid>-<customtext>"
// naming convention server-side from the authenticated actor UPN so users cannot
// spoof another user's prefix or collide with another user's workspace name.
func CanonicalWorkspaceName(actor, rawCustom string) (string, int64, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "ubuntu@corp.internal"
	}
	localPart := actor
	if at := strings.IndexByte(localPart, '@'); at > 0 {
		localPart = localPart[:at]
	}
	userSlug := strings.Trim(userSlugRe.ReplaceAllString(strings.ToLower(localPart), "-"), "-")
	if userSlug == "" {
		userSlug = "user"
	}
	if len(userSlug) > 16 {
		userSlug = strings.TrimRight(userSlug[:16], "-")
	}

	custom := strings.ToLower(strings.TrimSpace(rawCustom))
	if !validNameRe.MatchString(custom) {
		return "", 0, fmt.Errorf("invalid workspace name %q (lowercase alphanumeric and hyphens, 3-52 chars)", rawCustom)
	}
	// If the caller already included their own "<userSlug>-<6digits>-" prefix, strip it
	// so we never double-prefix while still rejecting any other user's prefix spoofing.
	ownPrefix := userSlug + "-"
	if strings.HasPrefix(custom, ownPrefix) {
		rest := custom[len(ownPrefix):]
		if idx := strings.IndexByte(rest, '-'); idx == 6 {
			if parsedUID, err := strconv.ParseInt(rest[:6], 10, 64); err == nil && parsedUID >= 100000 && parsedUID <= 599999 && len(rest[7:]) >= 1 {
				custom = rest[7:]
			}
		}
	}
	custom = strings.Trim(userSlugRe.ReplaceAllString(custom, "-"), "-")
	if custom == "" {
		return "", 0, fmt.Errorf("invalid workspace custom text %q", rawCustom)
	}

	uid := WorkspaceUID(actor, custom)
	prefix := fmt.Sprintf("%s-%d-", userSlug, uid)
	maxCustom := 48 - len(prefix)
	if maxCustom < 3 {
		maxCustom = 3
	}
	if len(custom) > maxCustom {
		custom = strings.TrimRight(custom[:maxCustom], "-")
	}
	canonical := prefix + custom
	if !validNameRe.MatchString(canonical) {
		return "", 0, fmt.Errorf("invalid canonical workspace name %q", canonical)
	}
	return canonical, uid, nil
}

func (m *Manager) Create(req CreateRequest, actor string, groups []string) (*Workspace, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "ubuntu@corp.internal"
	}
	name, uid, err := CanonicalWorkspaceName(actor, req.Name)
	if err != nil {
		return nil, err
	}

	m.syncFromPersister(true)
	m.mu.RLock()
	_, exists := m.items[name]
	m.mu.RUnlock()
	if exists {
		return nil, fmt.Errorf("workspace %q already exists", name)
	}

	if err := ValidateDotfilesRepoURL(req.DotfilesRepo); err != nil {
		return nil, err
	}
	dotfilesRepo := strings.TrimSpace(req.DotfilesRepo)

	tplName := strings.TrimSpace(req.TemplateName)
	tplVer := "v1.0.0"
	tplImage := strings.TrimSpace(m.cfg.WorkspaceImage)
	tplPostStart := ""
	copilotPol := "group-required"
	if m.cfg.Templates != nil && tplName != "" {
		tv, ok := m.cfg.Templates.Active(tplName)
		if !ok {
			return nil, fmt.Errorf("template %q not found", tplName)
		}
		if len(tv.AllowedEntraGroups) > 0 && !intersects(groups, tv.AllowedEntraGroups) {
			m.recordAudit("workspace.create.denied", actor, name, "denied", fmt.Sprintf("not in allowed Entra groups for template %s", tplName))
			return nil, fmt.Errorf("access denied: user %q is not in allowed Entra groups %v for template %q", actor, tv.AllowedEntraGroups, tplName)
		}
		tplVer = tv.Version
		if strings.TrimSpace(tv.ContainerImage) != "" {
			tplImage = strings.TrimSpace(tv.ContainerImage)
		}
		tplPostStart = strings.TrimSpace(tv.PostStartScript)
		copilotPol = tv.CopilotPolicy
	}
	if err := m.checkImageAllowed(tplImage); err != nil {
		m.recordAudit("security.image_registry.denied", actor, name, "denied", err.Error())
		return nil, err
	}

	cpu := req.CPU
	mem := req.MemoryGiB
	stor := req.StorageGiB
	if m.cfg.Templates != nil && tplName != "" {
		if resolved, err := m.cfg.Templates.ResolvePresetParams(tplName, tplVer, req.Preset, nil); err == nil {
			if cpu <= 0 {
				if v, err := strconv.Atoi(strings.TrimSpace(resolved["CPU"])); err == nil && v > 0 {
					cpu = v
				}
			}
			if mem <= 0 {
				rawRam := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(resolved["RAM"]), "Gi"), "GiB")
				if v, err := strconv.Atoi(rawRam); err == nil && v > 0 {
					mem = v
				}
			}
			if stor <= 0 {
				rawStor := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(resolved["STORAGE"]), "Gi"), "GiB")
				if v, err := strconv.Atoi(rawStor); err == nil && v > 0 {
					stor = v
				}
			}
		}
	}
	if cpu <= 0 {
		cpu = 4
	}
	if mem <= 0 {
		mem = 8
	}
	if stor <= 0 {
		stor = m.effectiveDefaultStorageGiB()
	}

	if m.cfg.Quotas != nil {
		if _, err := m.cfg.Quotas.CheckAndAllocate(quotas.Allocation{
			Workspace:  name,
			OwnerUPN:   actor,
			CPU:        cpu,
			MemoryGiB:  mem,
			StorageGiB: stor,
		}, groups); err != nil {
			m.recordAudit("workspace.quota.denied", actor, name, "denied", err.Error())
			return nil, err
		}
	}

	userNS := UserNamespaceForUPN(actor)
	pvcName := "ws-" + name + "-pvc"
	inPod := strings.EqualFold(m.cfg.AgentExecutionMode, "in-pod")

	workDir := "/projects"
	if !inPod && m.cfg.WorkspacesRoot != "" {
		candidate := filepath.Join(filepath.Clean(m.cfg.WorkspacesRoot), name, "projects")
		if !isConfinedWorkDir(candidate, m.cfg.WorkspacesRoot) {
			if m.cfg.Quotas != nil {
				m.cfg.Quotas.Release(actor, name)
			}
			return nil, fmt.Errorf("workspace workDir %q escapes WorkspacesRoot", candidate)
		}
		workDir = candidate
		if err := os.MkdirAll(workDir, 0o750); err != nil {
			if m.cfg.Quotas != nil {
				m.cfg.Quotas.Release(actor, name)
			}
			return nil, fmt.Errorf("create workspace dir: %w", err)
		}
		if !isConfinedWorkDir(workDir, m.cfg.WorkspacesRoot) {
			if m.cfg.Quotas != nil {
				m.cfg.Quotas.Release(actor, name)
			}
			return nil, fmt.Errorf("workspace workDir %q contains symlink escaping WorkspacesRoot", workDir)
		}
		starter := filepath.Join(workDir, "hello.py")
		starterBody := []byte(fmt.Sprintf("import platform, sys\nprint('WORKSPACE_%s_OK', sys.version.split()[0], platform.node())\n", strings.ToUpper(strings.ReplaceAll(name, "-", "_"))))
		if err := agent.WriteNewFileNoFollow(starter, starterBody, 0o644); err != nil {
			if m.cfg.Quotas != nil {
				m.cfg.Quotas.Release(actor, name)
			}
			return nil, fmt.Errorf("seed workspace starter file: %w", err)
		}
		if err := agent.BootstrapMonorepoWorkspace(workDir, agent.MonorepoProfile{}); err != nil {
			if m.cfg.Quotas != nil {
				m.cfg.Quotas.Release(actor, name)
			}
			return nil, fmt.Errorf("bootstrap workspace settings: %w", err)
		}
	}

	var claimedSnap *prebuild.GoldenSnapshot
	if m.cfg.Prebuilds != nil && tplName != "" {
		if claimRes, err := m.cfg.Prebuilds.Claim(context.Background(), prebuild.ClaimRequest{
			TemplateName:    tplName,
			TargetNamespace: userNS,
			TargetPVCName:   pvcName,
			Actor:           actor,
		}); err == nil && claimRes != nil {
			claimedSnap = &claimRes.Snapshot
		}
	}

	volBackend := "local-dir"
	var podIP string
	storageClass, snapshotClass := m.effectiveStorageConfig()
	effQuota := quotas.GroupQuota{MaxWorkspaces: 3, MaxCPU: 16, MaxMemoryGiB: 32, MaxStorageGiB: 100}
	if m.cfg.Quotas != nil {
		effQuota = m.cfg.Quotas.EffectiveQuotaForUser(actor, groups)
	}
	if m.cfg.K8sStorage != nil {
		caPubPEM := ""
		if inPod && strings.TrimSpace(m.cfg.CAPubKeyFile) != "" {
			if raw, rerr := os.ReadFile(m.cfg.CAPubKeyFile); rerr == nil {
				caPubPEM = strings.TrimSpace(string(raw))
			}
		}
		var initialEnv map[string]string
		if len(req.InitialSecrets) > 0 {
			initialEnv = req.InitialSecrets
		}
		volSpec := K8sVolumeSpec{
			Namespace:            userNS,
			OwnerUPN:             actor,
			Workspace:            name,
			PVCName:              pvcName,
			StorageClass:         storageClass,
			StorageGiB:           stor,
			CPU:                  cpu,
			MemoryGiB:            mem,
			UID:                  uid,
			LabResourceCap:       m.effectiveLabResourceCap(),
			InPodAgent:           inPod,
			EnforceNetworkPolicy: m.effectiveEnforceNetworkPolicy(),
			CAPubKeyPEM:          caPubPEM,
			ContainerImage:       tplImage,
			DotfilesRepo:         dotfilesRepo,
			PostStartScript:      tplPostStart,
			ExtraEnv:             initialEnv,
			EffectiveQuota:       effQuota,
		}
		if req.SourcePVCName != "" && (strings.Contains(strings.ToLower(storageClass), "nfs-ext4") || strings.Contains(strings.ToLower(storageClass), "powerstore")) {
			volSpec.DataSourcePVC = req.SourcePVCName
		} else if claimedSnap != nil && !strings.EqualFold(storageClass, "microk8s-hostpath") {
			volSpec.SnapshotName = claimedSnap.SnapshotName
			volSpec.SnapshotClass = claimedSnap.SnapshotClass
			if snapshotClass != "" {
				volSpec.SnapshotClass = snapshotClass
			}
			volSpec.SnapshotContentHandle = claimedSnap.SnapshotContentHandle
		}
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		err := m.cfg.K8sStorage.EnsureWorkspaceVolumeAndPod(ctx, volSpec)
		if err == nil && inPod {
			for i := 0; i < 30; i++ {
				if ip, _, gerr := m.cfg.K8sStorage.GetWorkspacePodEndpoint(ctx, userNS, name); gerr == nil && ip != "" {
					podIP = ip
					break
				}
				time.Sleep(500 * time.Millisecond)
			}
		}
		cancel()
		if err != nil {
			if claimedSnap != nil && m.cfg.Prebuilds != nil {
				m.cfg.Prebuilds.ReleaseClone(claimedSnap.ID)
			}
			if m.cfg.Quotas != nil {
				m.cfg.Quotas.Release(actor, name)
			}
			return nil, fmt.Errorf("provision dedicated Kubernetes PVC %s/%s: %w", userNS, pvcName, err)
		}
		volBackend = "k8s-pvc"
	}

	sshPort := m.cfg.DefaultSSHPort
	idePort := 0
	agentMode := "local-process"
	var spawned *exec.Cmd

	if inPod {
		agentMode = "in-pod"
		sshPort = 2222
		idePort = 3100
	} else if m.cfg.AgentBin != "" && m.cfg.CAPubKeyFile != "" && (workDir == "/projects" || isConfinedWorkDir(workDir, m.cfg.WorkspacesRoot)) {
		if p, err := pickFreePort(); err == nil {
			sshPort = p
			httpPort, _ := pickFreePort()
			args := []string{
				"--ssh-addr", fmt.Sprintf("127.0.0.1:%d", sshPort),
				"--http-addr", fmt.Sprintf("127.0.0.1:%d", httpPort),
				"--ca-pubkey-file", m.cfg.CAPubKeyFile,
				"--owner-upn", actor,
				"--workspace", name,
				"--namespace", userNS,
				"--workdir", workDir,
				"--lifecycle-url", m.cfg.LifecycleURL,
			}
			if workDir != "" && workDir != "/projects" {
				args = append(args, "--host-key-file", filepath.Join(filepath.Dir(workDir), "ssh_host_ed25519_key"))
			}
			cmd := exec.Command(m.cfg.AgentBin, args...)
			if err := cmd.Start(); err == nil {
				spawned = cmd
			}
		}
	}

	thinCloneID := ""
	if claimedSnap != nil {
		thinCloneID = claimedSnap.ID
		if thinCloneID == "" {
			thinCloneID = claimedSnap.SnapshotName
		}
	}

	ws := &Workspace{
		Name:              name,
		Namespace:         userNS,
		OwnerUPN:          actor,
		TemplateName:      tplName,
		TemplateVersion:   tplVer,
		ContainerImage:    tplImage,
		DotfilesRepo:      dotfilesRepo,
		PostStartScript:   tplPostStart,
		Preset:            req.Preset,
		CopilotPolicy:     copilotPol,
		CPU:               cpu,
		MemoryGiB:         mem,
		StorageGiB:        stor,
		UID:               uid,
		PVCName:           pvcName,
		StorageClass:      storageClass,
		VolumeBackend:     volBackend,
		ThinCloneSnapshot: thinCloneID,
		AgentMode:         agentMode,
		PodIP:             podIP,
		IDEPort:           idePort,
		WorkDir:           workDir,
		SSHPort:           sshPort,
		Status:            "running",
		CreatedAt:         time.Now().UTC(),
	}

	m.mu.Lock()
	if spawned != nil {
		m.procs[name] = spawned
	}
	m.persistMutationLocked(func(items map[string]*Workspace) {
		items[name] = ws
	})
	m.mu.Unlock()
	if len(req.InitialSecrets) > 0 {
		if keys, err := m.SetEnvSecrets(name, req.InitialSecrets, actor, true); err == nil {
			ws.EnvSecretKeys = keys
		}
	}

	if m.cfg.Relay != nil {
		relayHost := "127.0.0.1"
		if inPod && podIP != "" {
			relayHost = podIP
		}
		if !inPod || podIP != "" {
			_ = m.cfg.Relay.Register(sshrelay.Endpoint{
				Workspace: name,
				Host:      relayHost,
				Port:      sshPort,
				OwnerUPN:  actor,
			})
		}
	}
	if m.cfg.BuildLogs != nil {
		m.cfg.BuildLogs.Append(buildlog.Entry{Workspace: name, Namespace: userNS, Stage: "provision", Level: "info", Message: fmt.Sprintf("Provisioned workspace %q from template %s@%s (%d vCPU, %d GiB RAM, %d GiB dedicated PVC %s/%s, uid=%d)", name, tplName, tplVer, cpu, mem, stor, userNS, pvcName, uid)})
		if claimedSnap != nil {
			m.cfg.BuildLogs.Append(buildlog.Entry{Workspace: name, Namespace: userNS, Stage: "prebuild", Level: "info", Message: fmt.Sprintf("Zero-copy thin-cloned PowerStore VolumeSnapshot %q (%d/%d active clones)", claimedSnap.SnapshotName, claimedSnap.ActiveClones, claimedSnap.MaxClones)})
		}
		m.cfg.BuildLogs.Append(buildlog.Entry{Workspace: name, Namespace: userNS, Stage: "ready", Level: "info", Message: fmt.Sprintf("SSH relay registered: che.%s -> %s:%d (owner %s)", name, func() string {
			if inPod && podIP != "" {
				return podIP
			}
			return "127.0.0.1"
		}(), sshPort, actor)})
	}
	m.recordAudit("workspace.created", actor, name, "allowed", fmt.Sprintf("template=%s@%s cpu=%d mem=%dGi storage=%dGi pvc=%s/%s uid=%d snap=%s", tplName, tplVer, cpu, mem, stor, userNS, pvcName, uid, thinCloneID))
	m.fireActivity(ws)
	m.notifyChange("workspace.created", ws)
	return ws, nil
}

// Stop halts a workspace's che-agent + K8s Pod and suspends compute quota while retaining its dedicated PVC.
func (m *Manager) Stop(name, actor string) (*Workspace, error) {
	return m.stopWithRole(name, actor, false)
}

func (m *Manager) stopWithRole(rawName, actor string, isAdmin bool) (*Workspace, error) {
	m.syncFromPersister(true)
	name := strings.ToLower(strings.TrimSpace(rawName))
	m.mu.Lock()
	ws, ok := m.items[name]
	if !ok || ws == nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	if !m.canManageTeamWorkspace(actor, ws.OwnerUPN, isAdmin) {
		owner := ws.OwnerUPN
		m.mu.Unlock()
		m.recordAudit("workspace.stop.denied", actor, name, "denied", fmt.Sprintf("actor %q is not owner or team leader of %q", actor, owner))
		return nil, ErrForbidden
	}
	if cmd, running := m.procs[name]; running && cmd.Process != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		delete(m.procs, name)
	}
	m.persistMutationLocked(func(items map[string]*Workspace) {
		if cur, exists := items[name]; exists && cur != nil {
			cur.Status = "stopped"
			cur.PodIP = ""
		}
	})
	var cp Workspace
	if cur, exists := m.items[name]; exists && cur != nil {
		cp = *cur
	} else {
		cp = *ws
		cp.Status = "stopped"
		cp.PodIP = ""
	}
	m.mu.Unlock()

	if m.cfg.K8sStorage != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = m.cfg.K8sStorage.StopWorkspacePodKeepPVC(ctx, cp.Namespace, name)
		cancel()
	}
	if m.cfg.Quotas != nil {
		m.cfg.Quotas.SuspendCompute(cp.OwnerUPN, name)
	}
	m.recordAudit("workspace.stopped", actor, name, "allowed", "stopped via Console UI (dedicated PVC retained)")
	m.notifyChange("workspace.stopped", &cp)
	return &cp, nil
}

// Start marks a stopped workspace running again (re-checking quota, re-attaching its dedicated PVC Pod, and respawning/re-binding che-agent).
func (m *Manager) Start(name, actor string, groups []string) (*Workspace, error) {
	return m.startWithRole(name, actor, groups, false)
}

func (m *Manager) startWithRole(rawName, actor string, groups []string, isAdmin bool) (*Workspace, error) {
	m.syncFromPersister(true)
	name := strings.ToLower(strings.TrimSpace(rawName))
	m.mu.RLock()
	wsCheck, ok := m.items[name]
	if !ok || wsCheck == nil {
		m.mu.RUnlock()
		return nil, fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	cp := *wsCheck
	m.mu.RUnlock()

	if !m.canManageTeamWorkspace(actor, cp.OwnerUPN, isAdmin) {
		m.recordAudit("workspace.start.denied", actor, name, "denied", fmt.Sprintf("actor %q is not owner or team leader of %q", actor, cp.OwnerUPN))
		return nil, ErrForbidden
	}

	effQuota := quotas.GroupQuota{MaxWorkspaces: 3, MaxCPU: 16, MaxMemoryGiB: 32, MaxStorageGiB: 100}
	if m.cfg.Quotas != nil {
		effQuota = m.cfg.Quotas.EffectiveQuotaForUser(cp.OwnerUPN, groups)
		if _, err := m.cfg.Quotas.CheckAndAllocate(quotas.Allocation{
			Workspace:  cp.Name,
			OwnerUPN:   cp.OwnerUPN,
			CPU:        cp.CPU,
			MemoryGiB:  cp.MemoryGiB,
			StorageGiB: cp.StorageGiB,
		}, groups); err != nil {
			return nil, err
		}
	}
	inPod := cp.AgentMode == "in-pod" || strings.EqualFold(m.cfg.AgentExecutionMode, "in-pod")
	var podIP string
	if m.cfg.K8sStorage != nil {
		ns := cp.Namespace
		if ns == "" || ns == "local-che" {
			ns = UserNamespaceForUPN(cp.OwnerUPN)
		}
		pvc := cp.PVCName
		if pvc == "" {
			pvc = "ws-" + cp.Name + "-pvc"
		}
		uid := cp.UID
		if uid == 0 {
			uid = WorkspaceUID(cp.OwnerUPN, cp.Name)
		}
		sc := strings.TrimSpace(cp.StorageClass)
		if sc == "" {
			sc, _ = m.effectiveStorageConfig()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		caPubPEM := ""
		if inPod && strings.TrimSpace(m.cfg.CAPubKeyFile) != "" {
			if raw, rerr := os.ReadFile(m.cfg.CAPubKeyFile); rerr == nil {
				caPubPEM = strings.TrimSpace(string(raw))
			}
		}
		startImg := strings.TrimSpace(cp.ContainerImage)
		if startImg == "" {
			startImg = m.cfg.WorkspaceImage
		}
		err := m.cfg.K8sStorage.EnsureWorkspaceVolumeAndPod(ctx, K8sVolumeSpec{
			Namespace:      ns,
			OwnerUPN:       cp.OwnerUPN,
			Workspace:      cp.Name,
			PVCName:        pvc,
			StorageClass:   sc,
			StorageGiB:     cp.StorageGiB,
			CPU:            cp.CPU,
			MemoryGiB:      cp.MemoryGiB,
			UID:            uid,
			LabResourceCap: m.effectiveLabResourceCap(),
			InPodAgent:           inPod,
			EnforceNetworkPolicy: m.effectiveEnforceNetworkPolicy(),
			CAPubKeyPEM:          caPubPEM,
			ContainerImage:       startImg,
			DotfilesRepo:         cp.DotfilesRepo,
			PostStartScript:      cp.PostStartScript,
			ExtraEnv:             m.decryptedEnvForWorkspace(&cp),
			EffectiveQuota:       effQuota,
		})
		if err == nil && inPod {
			for i := 0; i < 30; i++ {
				if ip, _, gerr := m.cfg.K8sStorage.GetWorkspacePodEndpoint(ctx, ns, cp.Name); gerr == nil && ip != "" {
					podIP = ip
					break
				}
				time.Sleep(500 * time.Millisecond)
			}
		}
		cancel()
		if err != nil {
			return nil, fmt.Errorf("re-attach dedicated PVC %s/%s: %w", ns, pvc, err)
		}
	}

	m.mu.Lock()
	ws, exists := m.items[name]
	if !exists || ws == nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	m.persistMutationLocked(func(items map[string]*Workspace) {
		if cur, exists := items[name]; exists && cur != nil {
			cur.Status = "running"
			if podIP != "" {
				cur.PodIP = podIP
			}
			if m.cfg.K8sStorage != nil {
				cur.VolumeBackend = "k8s-pvc"
				if cur.PVCName == "" {
					cur.PVCName = "ws-" + cur.Name + "-pvc"
				}
			}
		}
	})
	var out Workspace
	if cur, exists := m.items[name]; exists && cur != nil {
		m.ensureAgentLocked(cur)
		out = *cur
	} else {
		m.ensureAgentLocked(ws)
		out = *ws
	}
	m.mu.Unlock()
	m.recordAudit("workspace.started", actor, name, "allowed", "started via Console UI")
	m.fireActivity(&out)
	m.notifyChange("workspace.started", &out)
	return &out, nil
}

// Delete removes a workspace record, terminates its agent process + K8s Pod + dedicated PVC, releases prebuild clone slot, and frees all quota.
func (m *Manager) Delete(name, actor string) error {
	return m.deleteWithRole(name, actor, false)
}

func (m *Manager) deleteWithRole(rawName, actor string, isAdmin bool) error {
	m.syncFromPersister(true)
	name := strings.ToLower(strings.TrimSpace(rawName))
	m.mu.Lock()
	ws, ok := m.items[name]
	if !ok || ws == nil {
		m.mu.Unlock()
		return fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	if !canAccessWorkspace(actor, ws.OwnerUPN, isAdmin) {
		owner := ws.OwnerUPN
		m.mu.Unlock()
		m.recordAudit("workspace.delete.denied", actor, name, "denied", fmt.Sprintf("actor %q is not owner %q", actor, owner))
		return ErrForbidden
	}
	if cmd, running := m.procs[name]; running && cmd.Process != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		delete(m.procs, name)
	}
	owner := ws.OwnerUPN
	ns := ws.Namespace
	pvc := ws.PVCName
	snap := ws.ThinCloneSnapshot
	cp := *ws
	m.persistMutationLocked(func(items map[string]*Workspace) {
		delete(items, name)
	})
	m.deleteWorkspaceSecretsLocked(name)
	m.mu.Unlock()

	if m.cfg.K8sStorage != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = m.cfg.K8sStorage.DeleteWorkspacePodAndPVC(ctx, ns, name, pvc)
		cancel()
	}
	if snap != "" && m.cfg.Prebuilds != nil {
		m.cfg.Prebuilds.ReleaseClone(snap)
	}
	if m.cfg.Quotas != nil {
		m.cfg.Quotas.Release(owner, name)
	}
	m.recordAudit("workspace.deleted", actor, name, "allowed", "deleted via Console UI (Pod & dedicated PVC deleted)")
	m.notifyChange("workspace.deleted", &cp)
	return nil
}

func httpStatusForWorkspaceErr(err error, defaultCode int) int {
	if errors.Is(err, ErrForbidden) {
		return http.StatusForbidden
	}
	if errors.Is(err, ErrNotFound) {
		return http.StatusNotFound
	}
	if errors.Is(err, ErrRateLimited) {
		return http.StatusTooManyRequests
	}
	return defaultCode
}

// PodHealth returns live Kubernetes Pod diagnostics (phase, restarts, OOMKilled, ImagePullBackOff,
// CrashLoopBackOff) for the workspace, enforcing owner / team-leader / admin authorization.
func (m *Manager) PodHealth(ctx context.Context, rawName, actor string, isAdmin bool) (PodHealth, error) {
	ws, ok := m.Get(rawName)
	if !ok || ws == nil {
		return PodHealth{}, fmt.Errorf("%w: %q", ErrNotFound, strings.ToLower(strings.TrimSpace(rawName)))
	}
	if !m.canManageTeamWorkspace(actor, ws.OwnerUPN, isAdmin) {
		return PodHealth{}, ErrForbidden
	}
	if m.cfg.K8sStorage != nil {
		if inspector, ok := m.cfg.K8sStorage.(K8sPodHealthInspector); ok {
			if ctx == nil {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
			}
			return inspector.GetWorkspacePodHealth(ctx, ws.Namespace, ws.Name)
		}
	}
	running := strings.EqualFold(ws.Status, "running")
	phase := "Stopped"
	if running {
		phase = "Running"
	}
	return PodHealth{
		Workspace: ws.Name,
		Namespace: ws.Namespace,
		PodName:   "ws-" + ws.Name,
		Phase:     phase,
		Ready:     running,
		Healthy:   true,
	}, nil
}

// ResizeStorage performs a grow-only PVC expansion for an existing workspace, enforcing
// owner/admin authorization, per-user storage quotas, K8s PVC patching, and CAS persistence.
func (m *Manager) ResizeStorage(ctx context.Context, rawName string, newStorageGiB int, actor string, groups []string, isAdmin bool) (*Workspace, error) {
	m.syncFromPersister(true)
	name := strings.ToLower(strings.TrimSpace(rawName))
	ws, ok := m.Get(name)
	if !ok || ws == nil {
		return nil, fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	if !canAccessWorkspace(actor, ws.OwnerUPN, isAdmin) {
		m.recordAudit("workspace.storage.resize.denied", actor, name, "denied", fmt.Sprintf("actor %q is not owner %q", actor, ws.OwnerUPN))
		return nil, ErrForbidden
	}
	if newStorageGiB <= ws.StorageGiB {
		return nil, fmt.Errorf("storage resize is grow-only: requested %d GiB must exceed current %d GiB", newStorageGiB, ws.StorageGiB)
	}
	if newStorageGiB > 2048 {
		return nil, fmt.Errorf("requested storage %d GiB exceeds 2048 GiB platform cap", newStorageGiB)
	}
	deltaGiB := newStorageGiB - ws.StorageGiB
	if m.cfg.Quotas != nil {
		eff := m.cfg.Quotas.EffectiveQuotaForUser(ws.OwnerUPN, groups)
		if eff.MaxStorageGiB > 0 {
			var totalStorage int
			for _, other := range m.listForOwner(ws.OwnerUPN) {
				totalStorage += other.StorageGiB
			}
			if totalStorage+deltaGiB > eff.MaxStorageGiB {
				return nil, fmt.Errorf("storage quota exceeded for %s: %d + %d GiB > %d GiB max", ws.OwnerUPN, totalStorage, deltaGiB, eff.MaxStorageGiB)
			}
		}
	}
	if m.cfg.K8sStorage != nil && ws.PVCName != "" {
		if resizer, ok := m.cfg.K8sStorage.(K8sPVCResizer); ok {
			if ctx == nil {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
			}
			if err := resizer.ResizeWorkspacePVC(ctx, ws.Namespace, ws.PVCName, newStorageGiB); err != nil {
				return nil, err
			}
		}
	}

	oldGiB := ws.StorageGiB
	m.mu.Lock()
	m.persistMutationLocked(func(items map[string]*Workspace) {
		if cur, exists := items[name]; exists && cur != nil {
			cur.StorageGiB = newStorageGiB
		}
	})
	var out Workspace
	if cur, exists := m.items[name]; exists && cur != nil {
		out = *cur
	} else {
		out = *ws
		out.StorageGiB = newStorageGiB
	}
	m.mu.Unlock()

	if m.cfg.BuildLogs != nil {
		m.cfg.BuildLogs.Append(buildlog.Entry{
			Workspace: name, Namespace: out.Namespace, Stage: "storage", Level: "info",
			Message: fmt.Sprintf("Expanded dedicated PVC %s from %d GiB to %d GiB", out.PVCName, oldGiB, newStorageGiB),
		})
	}
	m.recordAudit("workspace.storage.resized", actor, name, "allowed", fmt.Sprintf("storage_gib=%d->%d pvc=%s", oldGiB, newStorageGiB, out.PVCName))
	m.notifyChange("workspace.storage.resized", &out)
	return &out, nil
}

// HTTPHandler serves GET/POST /v1/ws (with owner/admin filtering and cursor pagination),
// GET/DELETE /v1/ws/<name>, POST /v1/ws/<name>/{start,stop}, and POST /v1/ws/batch.
func (m *Manager) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/ws", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		actor, groups, role := callerRoleFromHeaders(r)
		isAdmin := role == "admin"
		isInternalLookup := actor == "" && role == ""

		switch r.Method {
		case http.MethodGet:
			limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			cursor := r.URL.Query().Get("cursor")
			var visible []Workspace
			if isAdmin || isInternalLookup {
				visible = m.List()
			} else {
				visible = m.listForOwner(actor)
			}
			if limit > 0 {
				page, next := paginateWorkspaces(visible, cursor, limit)
				if next != "" {
					w.Header().Set("X-Next-Cursor", next)
				}
				_ = json.NewEncoder(w).Encode(page)
				return
			}
			_ = json.NewEncoder(w).Encode(visible)

		case http.MethodPost:
			if !m.allowWorkspaceCreate(actor) {
				m.recordAudit("workspace.create.rate_limited", actor, "", "denied", "per-user POST /v1/ws rate limit exceeded")
				w.Header().Set("Retry-After", "60")
				http.Error(w, ErrRateLimited.Error(), http.StatusTooManyRequests)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
			var req CreateRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			ws, err := m.Create(req, actor, groups)
			if err != nil {
				code := http.StatusBadRequest
				if errors.Is(err, ErrRateLimited) {
					w.Header().Set("Retry-After", "60")
					code = http.StatusTooManyRequests
				} else if strings.Contains(err.Error(), "denied") || strings.Contains(err.Error(), "quota") {
					code = http.StatusForbidden
				}
				http.Error(w, err.Error(), code)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(ws)

		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/v1/ws/stop-by-owner", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		actor, _, role := callerRoleFromHeaders(r)
		if !strings.EqualFold(role, "admin") {
			http.Error(w, `{"error":"admin role required"}`, http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		var req struct {
			OwnerUPN string `json:"owner_upn"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.OwnerUPN) == "" {
			http.Error(w, `{"error":"owner_upn is required"}`, http.StatusBadRequest)
			return
		}
		n := m.StopByOwner(req.OwnerUPN, actor)
		m.recordAudit("security.user.workspaces_stopped", actor, "", "allowed", fmt.Sprintf("owner=%s stopped=%d", strings.TrimSpace(req.OwnerUPN), n))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"owner_upn":     strings.TrimSpace(req.OwnerUPN),
			"stopped_count": n,
		})
	})

	mux.HandleFunc("/v1/ws/batch", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
		var req struct {
			Action string   `json:"action"` // start | stop | delete
			Names  []string `json:"names"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		actor, groups, role := callerRoleFromHeaders(r)
		isAdmin := role == "admin"
		if !isAdmin && actor == "" {
			http.Error(w, ErrForbidden.Error(), http.StatusForbidden)
			return
		}
		results := make(map[string]string, len(req.Names))
		deniedCount := 0
		for _, n := range req.Names {
			var err error
			switch req.Action {
			case "stop":
				_, err = m.stopWithRole(n, actor, isAdmin)
			case "start":
				_, err = m.startWithRole(n, actor, groups, isAdmin)
			case "delete":
				err = m.deleteWithRole(n, actor, isAdmin)
			default:
				err = fmt.Errorf("unsupported batch action %q", req.Action)
			}
			if err != nil {
				if errors.Is(err, ErrForbidden) {
					deniedCount++
				}
				results[n] = "error: " + err.Error()
			} else {
				results[n] = "ok"
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if len(req.Names) > 0 && deniedCount == len(req.Names) {
			w.WriteHeader(http.StatusForbidden)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"action": req.Action, "results": results})
	})

	mux.HandleFunc("/v1/ws/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		trimmed := strings.TrimPrefix(r.URL.Path, "/v1/ws/")
		name, action, _ := strings.Cut(trimmed, "/")
		actor, groups, role := callerRoleFromHeaders(r)
		isAdmin := role == "admin"
		isInternalLookup := actor == "" && role == ""

		switch {
		case r.Method == http.MethodGet && action == "":
			ws, ok := m.Get(name)
			if !ok {
				http.Error(w, "workspace not found", http.StatusNotFound)
				return
			}
			if !isInternalLookup && !canAccessWorkspace(actor, ws.OwnerUPN, isAdmin) {
				http.Error(w, ErrForbidden.Error(), http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(ws)

		case r.Method == http.MethodGet && action == "health":
			health, err := m.PodHealth(r.Context(), name, actor, isAdmin || isInternalLookup)
			if err != nil {
				http.Error(w, err.Error(), httpStatusForWorkspaceErr(err, http.StatusInternalServerError))
				return
			}
			_ = json.NewEncoder(w).Encode(health)

		case (r.Method == http.MethodPatch || r.Method == http.MethodPost) && action == "storage":
			r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
			var req struct {
				StorageGiB int `json:"storage_gib"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			ws, err := m.ResizeStorage(r.Context(), name, req.StorageGiB, actor, groups, isAdmin)
			if err != nil {
				code := httpStatusForWorkspaceErr(err, http.StatusBadRequest)
				if strings.Contains(err.Error(), "quota") {
					code = http.StatusForbidden
				}
				http.Error(w, err.Error(), code)
				return
			}
			_ = json.NewEncoder(w).Encode(ws)

		case r.Method == http.MethodPost && action == "upgrade":
			ws, err := m.UpgradeTemplate(r.Context(), name, actor, groups, isAdmin)
			if err != nil {
				http.Error(w, err.Error(), httpStatusForWorkspaceErr(err, http.StatusBadRequest))
				return
			}
			_ = json.NewEncoder(w).Encode(ws)

		case r.Method == http.MethodPost && action == "clone":
			if !m.allowWorkspaceCreate(actor) {
				m.recordAudit("workspace.create.rate_limited", actor, name, "denied", "per-user clone rate limit exceeded")
				w.Header().Set("Retry-After", "60")
				http.Error(w, ErrRateLimited.Error(), http.StatusTooManyRequests)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
			var req struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			ws, err := m.Clone(r.Context(), name, req.Name, actor, groups, isAdmin)
			if err != nil {
				code := httpStatusForWorkspaceErr(err, http.StatusBadRequest)
				if strings.Contains(err.Error(), "quota") {
					code = http.StatusForbidden
				}
				http.Error(w, err.Error(), code)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(ws)

		case action == "secrets":
			switch r.Method {
			case http.MethodGet:
				keys, err := m.ListEnvSecretKeys(name, actor, isAdmin)
				if err != nil {
					http.Error(w, err.Error(), httpStatusForWorkspaceErr(err, http.StatusBadRequest))
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"workspace": strings.ToLower(strings.TrimSpace(name)), "keys": keys})
			case http.MethodPut, http.MethodPost:
				r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
				var req struct {
					Env map[string]string `json:"env"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				keys, err := m.SetEnvSecrets(name, req.Env, actor, isAdmin)
				if err != nil {
					http.Error(w, err.Error(), httpStatusForWorkspaceErr(err, http.StatusBadRequest))
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"workspace": strings.ToLower(strings.TrimSpace(name)), "keys": keys})
			case http.MethodDelete:
				k := strings.TrimSpace(r.URL.Query().Get("key"))
				keys, err := m.DeleteEnvSecret(name, k, actor, isAdmin)
				if err != nil {
					http.Error(w, err.Error(), httpStatusForWorkspaceErr(err, http.StatusBadRequest))
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"workspace": strings.ToLower(strings.TrimSpace(name)), "keys": keys})
			default:
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			}

		case r.Method == http.MethodPost && action == "stop":
			ws, err := m.stopWithRole(name, actor, isAdmin)
			if err != nil {
				http.Error(w, err.Error(), httpStatusForWorkspaceErr(err, http.StatusNotFound))
				return
			}
			_ = json.NewEncoder(w).Encode(ws)

		case r.Method == http.MethodPost && action == "start":
			ws, err := m.startWithRole(name, actor, groups, isAdmin)
			if err != nil {
				http.Error(w, err.Error(), httpStatusForWorkspaceErr(err, http.StatusBadRequest))
				return
			}
			_ = json.NewEncoder(w).Encode(ws)

		case r.Method == http.MethodDelete && action == "":
			if err := m.deleteWithRole(name, actor, isAdmin); err != nil {
				http.Error(w, err.Error(), httpStatusForWorkspaceErr(err, http.StatusNotFound))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "deleted", "name": strings.ToLower(strings.TrimSpace(name))})

		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	})
	return mux
}

func (m *Manager) recordAudit(action, actor, ws, outcome, reason string) {
	if m.cfg.Audit != nil {
		_ = m.cfg.Audit.Record(audit.Event{
			Action: action, Actor: actor, Workspace: ws, Namespace: UserNamespaceForUPN(actor), Outcome: outcome, Reason: reason,
		})
	}
}

func callerRoleFromHeaders(r *http.Request) (string, []string, string) {
	actor := strings.TrimSpace(r.Header.Get("X-Forwarded-Email"))
	if actor == "" {
		actor = strings.TrimSpace(r.Header.Get("X-Forwarded-User"))
	}
	var groups []string
	for _, g := range strings.Split(r.Header.Get("X-Forwarded-Groups"), ",") {
		if t := strings.TrimSpace(g); t != "" {
			groups = append(groups, t)
		}
	}
	role := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Che-Role")))
	return actor, groups, role
}

func intersects(a, b []string) bool {
	set := make(map[string]struct{}, len(a))
	for _, x := range a {
		set[strings.TrimSpace(x)] = struct{}{}
	}
	for _, y := range b {
		if _, ok := set[strings.TrimSpace(y)]; ok {
			return true
		}
	}
	return false
}

func pickFreePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p, nil
}
