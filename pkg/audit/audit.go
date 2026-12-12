// SPDX-License-Identifier: EPL-2.0

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultRingCapacity is the default number of recent audit events retained in memory.
	DefaultRingCapacity = 1024
	// DefaultMaxBodyBytes limits the size of incoming POST /v1/audit payloads.
	DefaultMaxBodyBytes = 1 << 20 // 1 MiB
)

// Event represents a structured SIEM-ready audit record emitted by Eclipse Che
// MicroK8s extension components.
type Event struct {
	Timestamp string         `json:"timestamp"`
	Action    string         `json:"action"`
	Actor     string         `json:"actor,omitempty"`
	Groups    []string       `json:"groups,omitempty"`
	Workspace string         `json:"workspace,omitempty"`
	Namespace string         `json:"namespace,omitempty"`
	SourceIP  string         `json:"source_ip,omitempty"`
	Outcome   string         `json:"outcome"`
	Reason    string         `json:"reason,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
}

// Filter specifies optional exact-match filters when querying recent events.
type Filter struct {
	Action    string
	Actor     string
	Workspace string
	Namespace string
	Outcome   string
}

// Recorder is the minimal interface consumed by components emitting audit events.
type Recorder interface {
	Record(evt Event) error
}

// Config configures a structured JSONL audit Logger.
type Config struct {
	// FilePath is the optional append-only JSONL file destination.
	FilePath string
	// RingCapacity is the number of events kept in the in-memory ring buffer.
	// Defaults to DefaultRingCapacity if <= 0.
	RingCapacity int
	// MirrorWriter optionally receives a copy of every serialized JSONL line
	// (e.g., os.Stdout for container log collectors / Fluent Bit / SIEM).
	MirrorWriter io.Writer
	// RemoteURL optionally forwards recorded events asynchronously to a central
	// audit collector endpoint (e.g. http://che-lifecycle-controller:8090/v1/audit).
	RemoteURL string
	// InternalAPIToken is sent as X-Che-Internal-Token when forwarding to RemoteURL
	// (defaults to CHE_INTERNAL_API_TOKEN when empty).
	InternalAPIToken string
	// HTTPClient is an optional HTTP client used when RemoteURL is set.
	HTTPClient *http.Client
	// Clock overrides time.Now for deterministic testing.
	Clock func() time.Time
}

// Logger is a thread-safe structured JSONL audit logger backed by an optional
// append-only file, an optional stream mirror, and an in-memory ring buffer.
type Logger struct {
	mu            sync.Mutex
	file          *os.File
	mirror        io.Writer
	ring          []Event
	ringCap       int
	ringHead      int
	ringCount     int
	remoteURL     string
	internalToken string
	httpClient    *http.Client
	clock         func() time.Time
	closed        bool
}

// NewLogger constructs a new audit Logger.
func NewLogger(cfg Config) (*Logger, error) {
	capacity := cfg.RingCapacity
	if capacity <= 0 {
		capacity = DefaultRingCapacity
	}
	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}

	var f *os.File
	if cfg.FilePath != "" {
		dir := filepath.Dir(cfg.FilePath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("create audit log directory %q: %w", dir, err)
			}
		}
		opened, err := os.OpenFile(cfg.FilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open audit log file %q: %w", cfg.FilePath, err)
		}
		f = opened
	}

	client := cfg.HTTPClient
	if client == nil && cfg.RemoteURL != "" {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	internalTok := strings.TrimSpace(cfg.InternalAPIToken)
	if internalTok == "" {
		internalTok = strings.TrimSpace(os.Getenv("CHE_INTERNAL_API_TOKEN"))
	}

	return &Logger{
		file:          f,
		mirror:        cfg.MirrorWriter,
		ring:          make([]Event, capacity),
		ringCap:       capacity,
		remoteURL:     strings.TrimSpace(cfg.RemoteURL),
		internalToken: internalTok,
		httpClient:    client,
		clock:         clock,
	}, nil
}

// Close flushes and closes the underlying append-only file, if configured.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	if l.file != nil {
		err := l.file.Close()
		l.file = nil
		return err
	}
	return nil
}

// Record stores an audit event in the ring buffer and writes a single JSONL line
// to any configured file and mirror writer. If RemoteURL is configured, the event
// is forwarded over HTTP without blocking local persistence.
func (l *Logger) Record(evt Event) error {
	if strings.TrimSpace(evt.Action) == "" {
		return errors.New("audit event requires non-empty action")
	}

	normalized := cloneEvent(evt)
	if normalized.Timestamp == "" {
		normalized.Timestamp = l.clock().UTC().Format(time.RFC3339Nano)
	}
	if normalized.Outcome == "" {
		normalized.Outcome = "recorded"
	}

	line, err := json.Marshal(normalized)
	if err != nil {
		return fmt.Errorf("marshal audit event: %w", err)
	}
	lineWithNewline := append(line, '\n')

	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return errors.New("audit logger is closed")
	}

	// Store in circular ring buffer.
	l.ring[l.ringHead] = normalized
	l.ringHead = (l.ringHead + 1) % l.ringCap
	if l.ringCount < l.ringCap {
		l.ringCount++
	}

	var writeErr error
	if l.file != nil {
		if _, err := l.file.Write(lineWithNewline); err != nil {
			writeErr = fmt.Errorf("write audit file: %w", err)
		}
	}
	if l.mirror != nil {
		if _, err := l.mirror.Write(lineWithNewline); err != nil && writeErr == nil {
			writeErr = fmt.Errorf("write audit mirror: %w", err)
		}
	}
	remoteURL := l.remoteURL
	httpClient := l.httpClient
	l.mu.Unlock()

	if remoteURL != "" && httpClient != nil {
		l.forwardRemote(remoteURL, httpClient, line)
	}

	return writeErr
}

func (l *Logger) forwardRemote(remoteURL string, client *http.Client, payload []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, remoteURL, bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if l.internalToken != "" {
		req.Header.Set("X-Che-Internal-Token", l.internalToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
}

// Recent returns up to limit matching events from the in-memory ring buffer in
// chronological order (oldest to newest). If limit <= 0, all matching buffered
// events are returned.
func (l *Logger) Recent(limit int, filter Filter) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.ringCount == 0 {
		return []Event{}
	}

	start := 0
	if l.ringCount == l.ringCap {
		start = l.ringHead
	}

	matched := make([]Event, 0, l.ringCount)
	for i := 0; i < l.ringCount; i++ {
		idx := (start + i) % l.ringCap
		evt := l.ring[idx]
		if !matchesFilter(evt, filter) {
			continue
		}
		matched = append(matched, cloneEvent(evt))
	}

	if limit > 0 && len(matched) > limit {
		matched = matched[len(matched)-limit:]
	}
	return matched
}

// HTTPHandler returns an http.Handler serving POST /v1/audit and GET /v1/audit.
func (l *Logger) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/audit", l.HandleAudit)
	return mux
}

// HandleAudit serves POST /v1/audit (ingest) and GET /v1/audit (query).
func (l *Logger) HandleAudit(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		l.handlePostAudit(w, r)
	case http.MethodGet:
		l.handleGetAudit(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (l *Logger) handlePostAudit(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, DefaultMaxBodyBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	if len(body) > DefaultMaxBodyBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "request payload too large")
		return
	}

	var evt Event
	if err := json.Unmarshal(body, &evt); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid json payload: %v", err))
		return
	}
	if strings.TrimSpace(evt.Action) == "" {
		writeJSONError(w, http.StatusBadRequest, "field 'action' is required")
		return
	}
	if evt.SourceIP == "" {
		evt.SourceIP = extractSourceIP(r)
	}
	if evt.Timestamp == "" {
		evt.Timestamp = l.clock().UTC().Format(time.RFC3339Nano)
	}
	if evt.Outcome == "" {
		evt.Outcome = "recorded"
	}

	if err := l.Record(evt); err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("record audit event: %v", err))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(evt)
}

func (l *Logger) handleGetAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 100
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed < 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid limit query parameter")
			return
		}
		limit = parsed
	}

	filter := Filter{
		Action:    q.Get("action"),
		Actor:     q.Get("actor"),
		Workspace: q.Get("workspace"),
		Namespace: q.Get("namespace"),
		Outcome:   q.Get("outcome"),
	}

	events := l.Recent(limit, filter)
	resp := struct {
		Count  int     `json:"count"`
		Events []Event `json:"events"`
	}{
		Count:  len(events),
		Events: events,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func matchesFilter(evt Event, f Filter) bool {
	if f.Action != "" && evt.Action != f.Action {
		return false
	}
	if f.Actor != "" && evt.Actor != f.Actor {
		return false
	}
	if f.Workspace != "" && evt.Workspace != f.Workspace {
		return false
	}
	if f.Namespace != "" && evt.Namespace != f.Namespace {
		return false
	}
	if f.Outcome != "" && evt.Outcome != f.Outcome {
		return false
	}
	return true
}

func cloneEvent(evt Event) Event {
	out := evt
	if evt.Groups != nil {
		out.Groups = append([]string(nil), evt.Groups...)
	}
	if evt.Details != nil {
		out.Details = make(map[string]any, len(evt.Details))
		for k, v := range evt.Details {
			out.Details[k] = v
		}
	}
	return out
}

func extractSourceIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		if first := strings.TrimSpace(parts[0]); first != "" {
			return first
		}
	}
	host := r.RemoteAddr
	if idx := strings.LastIndex(host, ":"); idx != -1 {
		// Handle IPv6 [::1]:port and IPv4 1.2.3.4:port.
		if strings.HasPrefix(host, "[") {
			if end := strings.Index(host, "]"); end != -1 {
				return host[1:end]
			}
		}
		return host[:idx]
	}
	return host
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
