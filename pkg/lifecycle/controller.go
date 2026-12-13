// SPDX-License-Identifier: EPL-2.0

package lifecycle

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
	"github.com/elazzi/che-microk8s-extensions/pkg/metrics"
)

const (
	// DefaultIdleTTL is the default inactivity timeout before autostopping a workspace.
	DefaultIdleTTL = 30 * time.Minute
	// DefaultMaxLifetime is the default hard compliance deadline for a running workspace.
	DefaultMaxLifetime = 12 * time.Hour
	// DefaultDebounceFraction is the 5% TTL debounce fraction preventing excessive timestamp churn.
	DefaultDebounceFraction = 0.05
	// DefaultCheckInterval is the default sweep interval for autostop/autostart checks.
	DefaultCheckInterval = 15 * time.Second

	lifecycleStateKey = "lifecycle_state"
)

// KeyValuePersister abstracts pluggable HA state persistence (FileStore or PostgresStore).
type KeyValuePersister interface {
	LoadJSON(key string, dst any) (bool, error)
	SaveJSON(key string, val any) error
}

type versionedKeyValuePersister interface {
	PeekRevision(key string) (uint64, bool, error)
	LoadVersionedJSON(key string, dst any) (uint64, bool, error)
}

// ActivityHeartbeat represents a JSON activity report posted by che-agent
// (compatible with both SSH sessions/port-forwards and browser che-code /activity/tick).
type ActivityHeartbeat struct {
	Workspace          string            `json:"workspace"`
	Namespace          string            `json:"namespace"`
	Actor              string            `json:"actor,omitempty"`
	Owner              string            `json:"owner,omitempty"`
	Source             string            `json:"source,omitempty"`
	LastActivity       time.Time         `json:"last_activity,omitempty"`
	ActiveConnections  int               `json:"active_connections,omitempty"`
	TotalEvents        uint64            `json:"total_events,omitempty"`
	SourceCounts       map[string]uint64 `json:"source_counts,omitempty"`
	Timestamp          time.Time         `json:"timestamp,omitempty"`
	IdleTTLSeconds     int64             `json:"idle_ttl_seconds,omitempty"`
	MaxLifetimeSeconds int64             `json:"max_lifetime_seconds,omitempty"`
	MaxDeadline        *time.Time        `json:"max_deadline,omitempty"`
}

// WorkspaceState holds the server-side activity and lifecycle deadline state for a workspace.
type WorkspaceState struct {
	Workspace         string        `json:"workspace"`
	Namespace         string        `json:"namespace"`
	Actor             string        `json:"actor,omitempty"`
	StartedAt         time.Time     `json:"started_at"`
	LastActivityAt    time.Time     `json:"last_activity_at"`
	LastHeartbeatAt   time.Time     `json:"last_heartbeat_at"`
	LastSource        string        `json:"last_source,omitempty"`
	ActiveConnections int           `json:"active_connections"`
	IdleTTL           time.Duration `json:"idle_ttl_ns"`
	IdleTTLSeconds    int64         `json:"idle_ttl_seconds"`
	DebounceWindow    time.Duration `json:"debounce_window_ns"`
	MaxDeadline       time.Time     `json:"max_deadline,omitempty"`
	IdleDeadline      time.Time     `json:"idle_deadline,omitempty"`
	Stopped           bool          `json:"stopped"`
	StoppedAt         time.Time     `json:"stopped_at,omitempty"`
	StopReason        string        `json:"stop_reason,omitempty"`
	HeartbeatCount    uint64        `json:"heartbeat_count"`
	ActivityBumps     uint64        `json:"activity_bumps"`
}

// AutostartSchedule defines a cron-based workspace autostart rule.
type AutostartSchedule struct {
	Workspace       string    `yaml:"workspace" json:"workspace"`
	Namespace       string    `yaml:"namespace" json:"namespace"`
	Actor           string    `yaml:"actor,omitempty" json:"actor,omitempty"`
	CronExpr        string    `yaml:"cronExpr" json:"cron_expr"`
	Enabled         bool      `yaml:"enabled" json:"enabled"`
	LastTriggeredAt time.Time `yaml:"-" json:"last_triggered_at,omitempty"`

	parsed *CronSpec
}

// Config configures the server-side lifecycle Controller.
type Config struct {
	DefaultIdleTTL     time.Duration
	DefaultMaxLifetime time.Duration
	DebounceFraction   float64
	CheckInterval      time.Duration
	Patcher            WorkspacePatcher
	Audit              audit.Recorder
	Clock              func() time.Time
}

// Controller manages server-side activity-aware autostop, hard compliance deadlines,
// and cron autostart for Eclipse Che DevWorkspaces.
type Controller struct {
	defaultIdleTTL     time.Duration
	defaultMaxLifetime time.Duration
	debounceFraction   float64
	checkInterval      time.Duration
	patcher            WorkspacePatcher
	audit              audit.Recorder
	auditHandler       http.HandlerFunc
	clock              func() time.Time

	mu         sync.Mutex
	workspaces map[string]*WorkspaceState
	schedules  map[string]*AutostartSchedule
	persister  KeyValuePersister
	lastRev    uint64
	lastSync   time.Time
	onChange   func()
}

type lifecycleStateSnapshot struct {
	Workspaces map[string]*WorkspaceState    `json:"workspaces"`
	Schedules  map[string]*AutostartSchedule `json:"schedules"`
}

// SetPersister attaches an HA Store (e.g. PostgresStore) using key "lifecycle_state",
// loading existing workspace heartbeats and cron schedules across active-active replicas.
// If the HA store has no "lifecycle_state" record yet, any pre-loaded schedules/workspaces
// are auto-migrated into the persister.
func (c *Controller) SetPersister(p KeyValuePersister) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.persister = p
	if p == nil {
		return nil
	}
	var snap lifecycleStateSnapshot
	var found bool
	var err error
	if vp, ok := p.(versionedKeyValuePersister); ok {
		var rev uint64
		rev, found, err = vp.LoadVersionedJSON(lifecycleStateKey, &snap)
		if err != nil {
			return err
		}
		if found {
			c.lastRev = rev
			c.lastSync = time.Now()
		}
	} else {
		found, err = p.LoadJSON(lifecycleStateKey, &snap)
		if err != nil {
			return err
		}
	}
	if !found {
		if len(c.workspaces) > 0 || len(c.schedules) > 0 {
			c.persistLocked()
		}
		return nil
	}
	c.applySnapshotLocked(snap, true)
	return nil
}

// SetOnChange registers an optional callback invoked after persisted lifecycle state mutations.
func (c *Controller) SetOnChange(fn func()) {
	c.mu.Lock()
	c.onChange = fn
	c.mu.Unlock()
}

func (c *Controller) applySnapshotLocked(snap lifecycleStateSnapshot, preserveLocalSchedules bool) {
	if snap.Workspaces != nil {
		nextWS := make(map[string]*WorkspaceState, len(snap.Workspaces))
		for k, ws := range snap.Workspaces {
			if ws != nil {
				cp := *ws
				nextWS[k] = &cp
			}
		}
		c.workspaces = nextWS
	}
	if snap.Schedules != nil {
		nextSched := make(map[string]*AutostartSchedule, len(snap.Schedules))
		if preserveLocalSchedules {
			for k, existing := range c.schedules {
				if existing != nil {
					nextSched[k] = existing
				}
			}
		}
		for k, s := range snap.Schedules {
			if s == nil {
				continue
			}
			cp := *s
			if parsed, err := ParseCron(cp.CronExpr); err == nil {
				cp.parsed = parsed
			}
			nextSched[k] = &cp
		}
		c.schedules = nextSched
	}
}

func (c *Controller) persistLocked() {
	if c.persister != nil {
		_ = c.persister.SaveJSON(lifecycleStateKey, lifecycleStateSnapshot{
			Workspaces: c.workspaces,
			Schedules:  c.schedules,
		})
		if vp, ok := c.persister.(versionedKeyValuePersister); ok {
			if rev, found, err := vp.PeekRevision(lifecycleStateKey); err == nil && found {
				c.lastRev = rev
				c.lastSync = time.Now()
			}
		}
	}
	if c.onChange != nil {
		fn := c.onChange
		go fn()
	}
}

func (c *Controller) syncFromPersister(force bool) {
	c.mu.Lock()
	p := c.persister
	lastRev := c.lastRev
	recent := !force && !c.lastSync.IsZero() && time.Since(c.lastSync) < 120*time.Millisecond
	c.mu.Unlock()
	if p == nil || recent {
		return
	}
	vp, ok := p.(versionedKeyValuePersister)
	if !ok {
		return
	}
	rev, found, err := vp.PeekRevision(lifecycleStateKey)
	if err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastSync = time.Now()
	if !found || (rev == c.lastRev && rev == lastRev) {
		return
	}
	var snap lifecycleStateSnapshot
	loadedRev, okLoad, lerr := vp.LoadVersionedJSON(lifecycleStateKey, &snap)
	if lerr != nil || !okLoad {
		return
	}
	c.applySnapshotLocked(snap, false)
	c.lastRev = loadedRev
}

// RemoveWorkspace purges a deleted workspace (by "namespace/name" key or bare workspace name)
// from tracked lifecycle heartbeats so deleted workspaces never reappear as ghost EXTERNAL rows.
func (c *Controller) RemoveWorkspace(id string) {
	target := strings.TrimSpace(id)
	if target == "" {
		return
	}
	c.syncFromPersister(true)
	c.mu.Lock()
	removed := false
	for k, ws := range c.workspaces {
		if strings.EqualFold(k, target) || (ws != nil && strings.EqualFold(strings.TrimSpace(ws.Workspace), target)) {
			delete(c.workspaces, k)
			removed = true
		}
	}
	if removed {
		c.persistLocked()
	}
	c.mu.Unlock()
}

// SetDefaults dynamically updates default idle TTL and maximum session lifetime at runtime
// (actuated from Deployment Settings) and refreshes active workspaces using the previous defaults.
func (c *Controller) SetDefaults(idleTTL, maxLifetime time.Duration) {
	c.syncFromPersister(true)
	c.mu.Lock()
	prevIdle := c.defaultIdleTTL
	prevMax := c.defaultMaxLifetime
	changed := false
	if idleTTL > 0 && idleTTL != c.defaultIdleTTL {
		c.defaultIdleTTL = idleTTL
		changed = true
	}
	if maxLifetime >= 0 && maxLifetime != c.defaultMaxLifetime {
		c.defaultMaxLifetime = maxLifetime
		changed = true
	}
	if changed {
		for _, ws := range c.workspaces {
			if ws == nil || ws.Stopped {
				continue
			}
			if idleTTL > 0 && (ws.IdleTTL <= 0 || ws.IdleTTL == prevIdle) {
				ws.IdleTTL = c.defaultIdleTTL
				ws.IdleTTLSeconds = int64(c.defaultIdleTTL.Seconds())
				ws.DebounceWindow = time.Duration(float64(c.defaultIdleTTL) * c.debounceFraction)
				ws.IdleDeadline = ws.LastActivityAt.Add(ws.IdleTTL)
			}
			if maxLifetime >= 0 {
				if c.defaultMaxLifetime == 0 {
					if prevMax > 0 && ws.MaxDeadline.Equal(ws.StartedAt.Add(prevMax)) {
						ws.MaxDeadline = time.Time{}
					}
				} else {
					hardCap := ws.StartedAt.Add(c.defaultMaxLifetime)
					if ws.MaxDeadline.IsZero() || ws.MaxDeadline.After(hardCap) || (prevMax > 0 && ws.MaxDeadline.Equal(ws.StartedAt.Add(prevMax))) {
						ws.MaxDeadline = hardCap
					}
				}
			}
		}
		c.persistLocked()
	}
	c.mu.Unlock()
}

// Defaults returns the active default idle TTL and maximum session lifetime.
func (c *Controller) Defaults() (idleTTL, maxLifetime time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.defaultIdleTTL, c.defaultMaxLifetime
}

// NewController constructs a server-side lifecycle Controller.
func NewController(cfg Config) (*Controller, error) {
	if cfg.Patcher == nil {
		return nil, fmt.Errorf("workspace patcher must not be nil")
	}
	idleTTL := cfg.DefaultIdleTTL
	if idleTTL <= 0 {
		idleTTL = DefaultIdleTTL
	}
	maxLifetime := cfg.DefaultMaxLifetime
	if maxLifetime < 0 {
		maxLifetime = 0
	}
	debounce := cfg.DebounceFraction
	if debounce <= 0 || debounce >= 1 {
		debounce = DefaultDebounceFraction
	}
	interval := cfg.CheckInterval
	if interval <= 0 {
		interval = DefaultCheckInterval
	}
	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}

	var auditHandler http.HandlerFunc
	if l, ok := cfg.Audit.(*audit.Logger); ok && l != nil {
		auditHandler = l.HandleAudit
	}

	return &Controller{
		defaultIdleTTL:     idleTTL,
		defaultMaxLifetime: maxLifetime,
		debounceFraction:   debounce,
		checkInterval:      interval,
		patcher:            cfg.Patcher,
		audit:              cfg.Audit,
		auditHandler:       auditHandler,
		clock:              clock,
		workspaces:         make(map[string]*WorkspaceState),
		schedules:          make(map[string]*AutostartSchedule),
	}, nil
}

// RecordActivity ingests a workspace activity heartbeat, enforcing the 5% debounce window
// RecordActivity updates workspace activity state, applying the 5% TTL debounce
// on LastActivityAt bumps and preserving hard compliance MaxDeadline.
func (c *Controller) RecordActivity(hb ActivityHeartbeat) (WorkspaceState, error) {
	if strings.TrimSpace(hb.Workspace) == "" || strings.TrimSpace(hb.Namespace) == "" {
		return WorkspaceState{}, fmt.Errorf("workspace and namespace are required")
	}
	now := c.clock().UTC()
	c.syncFromPersister(true)

	c.mu.Lock()
	defer c.mu.Unlock()
	ws, err := c.recordActivityLocked(hb, now)
	if err != nil {
		return WorkspaceState{}, err
	}
	c.persistLocked()
	return ws, nil
}

// RecordActivityBatch records a slice of workspace heartbeats in a single HA
// sync + single persistence flush, avoiding O(N) full-blob DB write amplification
// when polling 400+ in-pod workspaces every sweep interval.
func (c *Controller) RecordActivityBatch(hbs []ActivityHeartbeat) int {
	if len(hbs) == 0 {
		return 0
	}
	now := c.clock().UTC()
	c.syncFromPersister(true)

	c.mu.Lock()
	defer c.mu.Unlock()
	recorded := 0
	for _, hb := range hbs {
		if _, err := c.recordActivityLocked(hb, now); err == nil {
			recorded++
		}
	}
	if recorded > 0 {
		c.persistLocked()
	}
	return recorded
}

func (c *Controller) recordActivityLocked(hb ActivityHeartbeat, now time.Time) (WorkspaceState, error) {
	wsName := strings.TrimSpace(hb.Workspace)
	ns := strings.TrimSpace(hb.Namespace)
	if wsName == "" || ns == "" {
		return WorkspaceState{}, fmt.Errorf("workspace and namespace are required")
	}

	actor := strings.TrimSpace(hb.Actor)
	if actor == "" {
		actor = strings.TrimSpace(hb.Owner)
	}

	activityTime := now
	if hb.ActiveConnections <= 0 && !hb.LastActivity.IsZero() {
		la := hb.LastActivity.UTC()
		if la.Before(now) {
			activityTime = la
		}
	}

	key := workspaceKey(ns, wsName)

	idleTTL := c.defaultIdleTTL
	if hb.IdleTTLSeconds > 0 {
		idleTTL = time.Duration(hb.IdleTTLSeconds) * time.Second
	}
	debounceWindow := time.Duration(float64(idleTTL) * c.debounceFraction)

	ws, exists := c.workspaces[key]
	if !exists {
		maxDeadline := c.resolveMaxDeadline(now, hb)
		ws = &WorkspaceState{
			Workspace:         wsName,
			Namespace:         ns,
			Actor:             actor,
			StartedAt:         now,
			LastActivityAt:    activityTime,
			LastHeartbeatAt:   now,
			LastSource:        hb.Source,
			ActiveConnections: hb.ActiveConnections,
			IdleTTL:           idleTTL,
			IdleTTLSeconds:    int64(idleTTL.Seconds()),
			DebounceWindow:    debounceWindow,
			MaxDeadline:       maxDeadline,
			IdleDeadline:      activityTime.Add(idleTTL),
			HeartbeatCount:    1,
			ActivityBumps:     1,
		}
		c.workspaces[key] = ws
		return *ws, nil
	}

	// If a previously stopped workspace starts reporting fresh activity after its stop time,
	// reset its session window cleanly.
	if ws.Stopped && activityTime.After(ws.StoppedAt) {
		ws.Stopped = false
		ws.StopReason = ""
		ws.StoppedAt = time.Time{}
		ws.StartedAt = now
		ws.LastActivityAt = activityTime
		ws.IdleTTL = idleTTL
		ws.IdleTTLSeconds = int64(idleTTL.Seconds())
		ws.DebounceWindow = debounceWindow
		ws.MaxDeadline = c.resolveMaxDeadline(now, hb)
		ws.ActivityBumps++
	} else {
		if actor != "" && ws.Actor == "" {
			ws.Actor = actor
		}
		if hb.IdleTTLSeconds > 0 {
			ws.IdleTTL = idleTTL
			ws.IdleTTLSeconds = int64(idleTTL.Seconds())
			ws.DebounceWindow = debounceWindow
		}
		// Never allow heartbeats to push MaxDeadline beyond StartedAt + defaultMaxLifetime
		// or overwrite an established compliance deadline with a later or forged past timestamp.
		if hb.MaxDeadline != nil && !hb.MaxDeadline.IsZero() {
			candidate := hb.MaxDeadline.UTC()
			if c.defaultMaxLifetime > 0 {
				hardCap := ws.StartedAt.Add(c.defaultMaxLifetime)
				if candidate.After(hardCap) {
					candidate = hardCap
				}
			}
			if ws.MaxDeadline.IsZero() || (candidate.After(now) && candidate.Before(ws.MaxDeadline)) {
				ws.MaxDeadline = candidate
			}
		}

		// 5% TTL debounce: only advance LastActivityAt once the elapsed gap meets or exceeds
		// DebounceWindow, preventing write storms while guaranteeing <=5% TTL skew.
		if activityTime.After(ws.LastActivityAt) && activityTime.Sub(ws.LastActivityAt) >= ws.DebounceWindow {
			ws.LastActivityAt = activityTime
			ws.ActivityBumps++
		}
	}

	ws.LastHeartbeatAt = now
	if hb.Source != "" {
		ws.LastSource = hb.Source
	}
	ws.ActiveConnections = hb.ActiveConnections
	ws.IdleDeadline = ws.LastActivityAt.Add(ws.IdleTTL)
	ws.HeartbeatCount++

	return *ws, nil
}

func (c *Controller) resolveMaxDeadline(now time.Time, hb ActivityHeartbeat) time.Time {
	var hardCap time.Time
	if c.defaultMaxLifetime > 0 {
		hardCap = now.Add(c.defaultMaxLifetime)
	}
	var candidate time.Time
	switch {
	case hb.MaxDeadline != nil && !hb.MaxDeadline.IsZero():
		candidate = hb.MaxDeadline.UTC()
	case hb.MaxLifetimeSeconds > 0:
		candidate = now.Add(time.Duration(hb.MaxLifetimeSeconds) * time.Second)
	default:
		candidate = hardCap
	}
	if !hardCap.IsZero() && (candidate.IsZero() || candidate.After(hardCap)) {
		candidate = hardCap
	}
	return candidate
}

// RegisterSchedule registers or updates a cron autostart schedule for a workspace.
func (c *Controller) RegisterSchedule(sched AutostartSchedule) error {
	sched.Workspace = strings.TrimSpace(sched.Workspace)
	sched.Namespace = strings.TrimSpace(sched.Namespace)
	if sched.Workspace == "" || sched.Namespace == "" {
		return fmt.Errorf("schedule requires non-empty workspace and namespace")
	}
	parsed, err := ParseCron(sched.CronExpr)
	if err != nil {
		return err
	}
	sched.parsed = parsed

	c.syncFromPersister(true)
	c.mu.Lock()
	c.schedules[workspaceKey(sched.Namespace, sched.Workspace)] = &sched
	c.persistLocked()
	c.mu.Unlock()
	return nil
}

// LoadSchedulesFile loads YAML autostart schedules from disk.
func (c *Controller) LoadSchedulesFile(filePath string) error {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("read schedules file %q: %w", filePath, err)
	}
	var doc struct {
		Schedules []AutostartSchedule `yaml:"schedules"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("parse schedules yaml %q: %w", filePath, err)
	}
	for _, s := range doc.Schedules {
		if err := c.RegisterSchedule(s); err != nil {
			return fmt.Errorf("invalid schedule for %s/%s: %w", s.Namespace, s.Workspace, err)
		}
	}
	return nil
}

// Workspaces returns a sorted snapshot of all tracked workspace states.
func (c *Controller) Workspaces() []WorkspaceState {
	c.syncFromPersister(false)
	c.mu.Lock()
	out := make([]WorkspaceState, 0, len(c.workspaces))
	for _, ws := range c.workspaces {
		out = append(out, *ws)
	}
	c.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].Workspace < out[j].Workspace
	})
	return out
}

// Schedules returns a sorted snapshot of all registered cron autostart schedules.
func (c *Controller) Schedules() []AutostartSchedule {
	c.syncFromPersister(false)
	c.mu.Lock()
	out := make([]AutostartSchedule, 0, len(c.schedules))
	for _, s := range c.schedules {
		out = append(out, *s)
	}
	c.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].Workspace < out[j].Workspace
	})
	return out
}

type stopAction struct {
	key       string
	namespace string
	workspace string
	actor     string
	reason    string
	idleFor   time.Duration
	startedAt time.Time
}

type startAction struct {
	key       string
	namespace string
	workspace string
	actor     string
	cronExpr  string
	minuteKey time.Time
}

// Sweep evaluates all tracked workspaces for idle TTL or hard compliance MaxDeadline
// expiration, and triggers any matching cron autostart schedules.
func (c *Controller) Sweep(ctx context.Context) error {
	c.syncFromPersister(true)
	now := c.clock().UTC()
	minuteKey := now.Truncate(time.Minute)

	var stops []stopAction
	var starts []startAction

	c.mu.Lock()
	for key, ws := range c.workspaces {
		if ws.Stopped {
			continue
		}
		// 1. Hard compliance MaxDeadline takes precedence regardless of active heartbeats.
		if !ws.MaxDeadline.IsZero() && !now.Before(ws.MaxDeadline) {
			stops = append(stops, stopAction{
				key:       key,
				namespace: ws.Namespace,
				workspace: ws.Workspace,
				actor:     ws.Actor,
				reason:    "max-deadline",
				idleFor:   now.Sub(ws.LastActivityAt),
				startedAt: ws.StartedAt,
			})
			continue
		}
		// 2. Idle TTL check (respecting active connections unless heartbeats themselves went stale).
		if ws.IdleTTL > 0 && now.Sub(ws.LastActivityAt) >= ws.IdleTTL {
			if ws.ActiveConnections <= 0 || now.Sub(ws.LastHeartbeatAt) >= ws.IdleTTL {
				stops = append(stops, stopAction{
					key:       key,
					namespace: ws.Namespace,
					workspace: ws.Workspace,
					actor:     ws.Actor,
					reason:    "inactivity",
					idleFor:   now.Sub(ws.LastActivityAt),
					startedAt: ws.StartedAt,
				})
			}
		}
	}

	for key, sched := range c.schedules {
		if !sched.Enabled || sched.parsed == nil {
			continue
		}
		if sched.LastTriggeredAt.Equal(minuteKey) {
			continue
		}
		if sched.parsed.Matches(now) {
			starts = append(starts, startAction{
				key:       key,
				namespace: sched.Namespace,
				workspace: sched.Workspace,
				actor:     sched.Actor,
				cronExpr:  sched.CronExpr,
				minuteKey: minuteKey,
			})
		}
	}
	c.mu.Unlock()

	var firstErr error
	for _, act := range stops {
		if err := c.patcher.StopWorkspace(ctx, act.namespace, act.workspace, act.reason); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			c.emitAudit(audit.Event{
				Action:    "workspace.autostop",
				Actor:     act.actor,
				Workspace: act.workspace,
				Namespace: act.namespace,
				Outcome:   "error",
				Reason:    err.Error(),
				Details: map[string]any{
					"stop_reason": act.reason,
				},
			})
			continue
		}

		c.mu.Lock()
		if ws, ok := c.workspaces[act.key]; ok {
			ws.Stopped = true
			ws.StoppedAt = now
			ws.StopReason = act.reason
			ws.ActiveConnections = 0
			c.persistLocked()
		}
		c.mu.Unlock()

		c.emitAudit(audit.Event{
			Action:    "workspace.autostop",
			Actor:     act.actor,
			Workspace: act.workspace,
			Namespace: act.namespace,
			Outcome:   "stopped",
			Reason:    act.reason,
			Details: map[string]any{
				"stopped_by":       act.reason,
				"idle_seconds":     int64(act.idleFor.Seconds()),
				"started_at":       act.startedAt.Format(time.RFC3339),
				"enforcement_time": now.Format(time.RFC3339),
			},
		})
	}

	for _, act := range starts {
		if err := c.patcher.StartWorkspace(ctx, act.namespace, act.workspace, "autostart-schedule"); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			c.emitAudit(audit.Event{
				Action:    "workspace.autostart",
				Actor:     act.actor,
				Workspace: act.workspace,
				Namespace: act.namespace,
				Outcome:   "error",
				Reason:    err.Error(),
				Details: map[string]any{
					"cron_expr": act.cronExpr,
				},
			})
			continue
		}

		c.mu.Lock()
		mutated := false
		if sched, ok := c.schedules[act.key]; ok {
			sched.LastTriggeredAt = act.minuteKey
			mutated = true
		}
		if ws, ok := c.workspaces[act.key]; ok && ws.Stopped {
			ws.Stopped = false
			ws.StopReason = ""
			ws.StoppedAt = time.Time{}
			ws.StartedAt = now
			ws.LastActivityAt = now
			ws.LastHeartbeatAt = now
			if c.defaultMaxLifetime > 0 {
				ws.MaxDeadline = now.Add(c.defaultMaxLifetime)
			}
			ws.IdleDeadline = now.Add(ws.IdleTTL)
			mutated = true
		}
		if mutated {
			c.persistLocked()
		}
		c.mu.Unlock()

		c.emitAudit(audit.Event{
			Action:    "workspace.autostart",
			Actor:     act.actor,
			Workspace: act.workspace,
			Namespace: act.namespace,
			Outcome:   "started",
			Reason:    "autostart-schedule",
			Details: map[string]any{
				"cron_expr": act.cronExpr,
			},
		})
	}

	return firstErr
}

// Run executes the periodic Sweep loop until ctx is canceled.
func (c *Controller) Run(ctx context.Context) {
	ticker := time.NewTicker(c.checkInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = c.Sweep(ctx)
		}
	}
}

// HTTPHandler returns an http.Handler serving /v1/activity, /v1/workspaces,
// /v1/schedules, /v1/audit, /healthz, and /readyz.
func (c *Controller) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/activity", c.handleActivity)
	mux.HandleFunc("/v1/workspaces", c.handleWorkspaces)
	mux.HandleFunc("/v1/schedules", c.handleSchedules)
	mux.HandleFunc("/healthz", c.handleHealth)
	mux.HandleFunc("/readyz", c.handleHealth)
	mux.HandleFunc("/metrics", c.handleMetrics)
	if c.auditHandler != nil {
		mux.HandleFunc("/v1/audit", c.auditHandler)
	}
	return mux
}

func (c *Controller) handleMetrics(w http.ResponseWriter, r *http.Request) {
	reg := metrics.NewRegistry()
	reg.RegisterHelp("che_lifecycle_workspaces_tracked", "gauge", "Number of DevWorkspaces currently tracked for activity-aware autostop.")
	reg.RegisterHelp("che_lifecycle_schedules_total", "gauge", "Number of registered cron autostart schedules.")
	reg.SetGauge("che_lifecycle_workspaces_tracked", nil, float64(len(c.Workspaces())))
	reg.SetGauge("che_lifecycle_schedules_total", nil, float64(len(c.Schedules())))
	reg.ServeHTTP(w, r)
}

func (c *Controller) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (c *Controller) handleActivity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeLifecycleJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	defer r.Body.Close()

	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeLifecycleJSONError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	var hb ActivityHeartbeat
	if err := json.Unmarshal(body, &hb); err != nil {
		writeLifecycleJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid json payload: %v", err))
		return
	}

	state, err := c.RecordActivity(hb)
	if err != nil {
		writeLifecycleJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(state)
}

func (c *Controller) handleWorkspaces(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeLifecycleJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	list := c.Workspaces()
	caller := strings.TrimSpace(r.Header.Get("X-Forwarded-Email"))
	if caller == "" {
		caller = strings.TrimSpace(r.Header.Get("X-Forwarded-User"))
	}
	role := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Che-Role")))
	if caller != "" && role != "admin" {
		filtered := make([]WorkspaceState, 0, len(list))
		for _, ws := range list {
			if strings.EqualFold(strings.TrimSpace(ws.Actor), caller) {
				filtered = append(filtered, ws)
			}
		}
		list = filtered
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"count":      len(list),
		"workspaces": list,
	})
}

func (c *Controller) handleSchedules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list := c.Schedules()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"count":     len(list),
			"schedules": list,
		})
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
		defer r.Body.Close()
		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeLifecycleJSONError(w, http.StatusBadRequest, "failed to read body")
			return
		}
		var sched AutostartSchedule
		if err := json.Unmarshal(body, &sched); err != nil {
			writeLifecycleJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid json: %v", err))
			return
		}
		if err := c.RegisterSchedule(sched); err != nil {
			writeLifecycleJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(sched)
	default:
		w.Header().Set("Allow", "GET, POST")
		writeLifecycleJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (c *Controller) emitAudit(evt audit.Event) {
	if c.audit == nil {
		return
	}
	_ = c.audit.Record(evt)
}

func workspaceKey(namespace, name string) string {
	return namespace + "/" + name
}

func writeLifecycleJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
