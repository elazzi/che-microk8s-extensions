// SPDX-License-Identifier: EPL-2.0

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// ActivitySource identifies what generated workspace activity.
type ActivitySource string

const (
	SourceStartup        ActivitySource = "startup"
	SourceSSHAuth        ActivitySource = "ssh_auth"
	SourceSSHExec        ActivitySource = "ssh_exec"
	SourceSSHShell       ActivitySource = "ssh_shell"
	SourceSSHPortForward ActivitySource = "ssh_port_forward"
	SourceCheCodeTick    ActivitySource = "che_code_tick"
)

// ActivitySnapshot is the JSON heartbeat payload pushed to che-lifecycle-controller
// and exposed on the local /activity/status endpoint.
type ActivitySnapshot struct {
	Workspace         string            `json:"workspace"`
	Namespace         string            `json:"namespace"`
	Owner             string            `json:"owner"`
	Source            ActivitySource    `json:"source"`
	LastActivity      time.Time         `json:"last_activity"`
	ActiveConnections int               `json:"active_connections"`
	TotalEvents       uint64            `json:"total_events"`
	SourceCounts      map[string]uint64 `json:"source_counts"`
	Timestamp         time.Time         `json:"timestamp"`
}

// ActivityTracker records unified workspace activity across SSH sessions,
// port forwards, and Eclipse Che che-code /activity/tick callbacks.
type ActivityTracker struct {
	mu                sync.Mutex
	workspace         string
	namespace         string
	owner             string
	now               func() time.Time
	lastActivity      time.Time
	lastSource        ActivitySource
	activeConnections int
	totalEvents       uint64
	sourceCounts      map[string]uint64
}

// NewActivityTracker initializes a thread-safe ActivityTracker.
func NewActivityTracker(workspace, namespace, owner string) *ActivityTracker {
	return NewActivityTrackerWithClock(workspace, namespace, owner, time.Now)
}

// NewActivityTrackerWithClock initializes an ActivityTracker with a custom clock (for tests).
func NewActivityTrackerWithClock(workspace, namespace, owner string, now func() time.Time) *ActivityTracker {
	if now == nil {
		now = time.Now
	}
	t := now().UTC()
	return &ActivityTracker{
		workspace:    strings.TrimSpace(workspace),
		namespace:    strings.TrimSpace(namespace),
		owner:        strings.TrimSpace(owner),
		now:          now,
		lastActivity: t,
		lastSource:   SourceStartup,
		sourceCounts: make(map[string]uint64),
	}
}

// Record marks fresh workspace activity from the given source.
func (a *ActivityTracker) Record(source ActivitySource) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastActivity = a.now().UTC()
	a.lastSource = source
	a.totalEvents++
	a.sourceCounts[string(source)]++
}

// ConnectionOpened increments the active connection counter and records activity.
func (a *ActivityTracker) ConnectionOpened(source ActivitySource) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.activeConnections++
	a.lastActivity = a.now().UTC()
	a.lastSource = source
	a.totalEvents++
	a.sourceCounts[string(source)]++
}

// ConnectionClosed decrements the active connection counter.
func (a *ActivityTracker) ConnectionClosed() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.activeConnections > 0 {
		a.activeConnections--
	}
}

// Snapshot returns an immutable point-in-time snapshot of tracked workspace activity.
func (a *ActivityTracker) Snapshot() ActivitySnapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	counts := make(map[string]uint64, len(a.sourceCounts))
	for k, v := range a.sourceCounts {
		counts[k] = v
	}
	lastAct := a.lastActivity
	if a.activeConnections > 0 {
		lastAct = a.now().UTC()
	}
	return ActivitySnapshot{
		Workspace:         a.workspace,
		Namespace:         a.namespace,
		Owner:             a.owner,
		Source:            a.lastSource,
		LastActivity:      lastAct,
		ActiveConnections: a.activeConnections,
		TotalEvents:       a.totalEvents,
		SourceCounts:      counts,
		Timestamp:         a.now().UTC(),
	}
}

// HeartbeatConfig configures periodic heartbeat pushes to che-lifecycle-controller.
type HeartbeatConfig struct {
	LifecycleURL string
	Interval     time.Duration
	HTTPClient   *http.Client
	Logger       *log.Logger
}

// SendHeartbeat sends a single JSON activity heartbeat to POST <lifecycleURL>/v1/activity.
func (a *ActivityTracker) SendHeartbeat(ctx context.Context, lifecycleURL string, client *http.Client) error {
	baseURL := strings.TrimRight(strings.TrimSpace(lifecycleURL), "/")
	if baseURL == "" {
		return nil
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}

	snap := a.Snapshot()
	payload, err := json.Marshal(snap)
	if err != nil {
		return fmt.Errorf("marshal activity snapshot: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/activity", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build heartbeat request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if hbTok := strings.TrimSpace(os.Getenv("CHE_AGENT_HEARTBEAT_TOKEN")); hbTok != "" {
		req.Header.Set("Authorization", "Bearer "+hbTok)
		req.Header.Set("X-Che-Agent-Token", hbTok)
	} else if intTok := strings.TrimSpace(os.Getenv("CHE_INTERNAL_API_TOKEN")); intTok != "" {
		req.Header.Set("X-Che-Internal-Token", intTok)
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("send activity heartbeat: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("lifecycle controller returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// StartHeartbeatLoop runs a background ticker pushing activity heartbeats until ctx is cancelled.
// The returned channel closes once the loop exits.
func (a *ActivityTracker) StartHeartbeatLoop(ctx context.Context, cfg HeartbeatConfig) <-chan struct{} {
	done := make(chan struct{})
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.LifecycleURL), "/")
	if baseURL == "" {
		close(done)
		return done
	}

	interval := cfg.Interval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.Default()
	}

	go func() {
		defer close(done)
		send := func() {
			reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if err := a.SendHeartbeat(reqCtx, baseURL, client); err != nil && ctx.Err() == nil {
				logger.Printf("che-agent: heartbeat error: %v", err)
			}
		}

		// Send an initial heartbeat on startup.
		send()

		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				send()
			}
		}
	}()

	return done
}

// ActivityWriter wraps an io.Writer and records activity on writes, throttled by minInterval.
type ActivityWriter struct {
	dst         io.Writer
	tracker     *ActivityTracker
	source      ActivitySource
	minInterval time.Duration

	mu         sync.Mutex
	lastRecord time.Time
}

// NewActivityWriter returns a writer that records throttled activity when non-empty bytes are written.
func NewActivityWriter(dst io.Writer, tracker *ActivityTracker, source ActivitySource, minInterval time.Duration) io.Writer {
	if tracker == nil {
		return dst
	}
	if minInterval <= 0 {
		minInterval = time.Second
	}
	return &ActivityWriter{
		dst:         dst,
		tracker:     tracker,
		source:      source,
		minInterval: minInterval,
	}
}

func (w *ActivityWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	if n > 0 {
		w.mu.Lock()
		now := time.Now()
		shouldRecord := w.lastRecord.IsZero() || now.Sub(w.lastRecord) >= w.minInterval
		if shouldRecord {
			w.lastRecord = now
		}
		w.mu.Unlock()
		if shouldRecord {
			w.tracker.Record(w.source)
		}
	}
	return n, err
}
