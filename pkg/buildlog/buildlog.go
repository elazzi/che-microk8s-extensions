// SPDX-License-Identifier: EPL-2.0

// Package buildlog provides clean-room workspace build, startup-script, and provisioner
// log collection with workspace-owner authorization, snapshot queries, and bounded
// Server-Sent Events (SSE) live streaming.
package buildlog

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// MaxBuildLogSSESubscribers caps active build-log SSE connections across the process.
	MaxBuildLogSSESubscribers = 1024
	maxBuildLogBodyBytes      = 256 << 10 // 256 KiB
)

// Entry represents a single timestamped workspace build or startup log line.
type Entry struct {
	Seq       uint64    `json:"seq"`
	Workspace string    `json:"workspace"`
	Namespace string    `json:"namespace,omitempty"`
	Stage     string    `json:"stage,omitempty"` // e.g. prebuild, pod, startup-script, agent
	Level     string    `json:"level,omitempty"` // info, warn, error
	Message   string    `json:"message"`
	Timestamp time.Time `json:"timestamp"`
}

// WorkspaceAuthorizer checks whether callerUPN (with callerRole) is allowed to inspect workspace logs.
type WorkspaceAuthorizer func(workspace, callerUPN, callerRole string) bool

// KeyValuePersister abstracts pluggable HA state persistence (FileStore or PostgresStore).
type KeyValuePersister interface {
	LoadJSON(key string, dst any) (bool, error)
	SaveJSON(key string, val any) error
}

type versionedKeyValuePersister interface {
	PeekRevision(key string) (uint64, bool, error)
	LoadVersionedJSON(key string, dst any) (uint64, bool, error)
}

type buildLogSnapshot struct {
	Seq  uint64             `json:"seq"`
	Logs map[string][]Entry `json:"logs"`
}

// Store retains bounded per-workspace build log history and fans out live SSE events.
type Store struct {
	mu         sync.RWMutex
	maxLines   int
	seq        uint64
	logs       map[string][]Entry
	subs       map[string]map[chan Entry]struct{}
	totalSubs  int
	clock      func() time.Time
	stateFile  string
	persister  KeyValuePersister
	lastRev    uint64
	lastSync   time.Time
	onChange   func()
	authorizer WorkspaceAuthorizer
}

// SetOnChange registers an optional callback invoked after build log mutations.
func (s *Store) SetOnChange(fn func()) {
	s.mu.Lock()
	s.onChange = fn
	s.mu.Unlock()
}

// SetAuthorizer configures workspace-level access checks on GET /v1/builds/logs and /v1/builds/stream.
func (s *Store) SetAuthorizer(fn WorkspaceAuthorizer) {
	s.mu.Lock()
	s.authorizer = fn
	s.mu.Unlock()
}

func (s *Store) applySnapshotLocked(snap buildLogSnapshot) {
	if snap.Logs != nil {
		s.logs = snap.Logs
	} else {
		s.logs = make(map[string][]Entry)
	}
	if snap.Seq > s.seq {
		s.seq = snap.Seq
	}
	for _, entries := range s.logs {
		for _, e := range entries {
			if e.Seq > s.seq {
				s.seq = e.Seq
			}
		}
	}
}

// SetPersister attaches an HA Store (e.g. PostgresStore) using key "buildlogs".
func (s *Store) SetPersister(p KeyValuePersister) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.persister = p
	s.lastRev = 0
	s.lastSync = time.Time{}
	if p == nil {
		return nil
	}
	var snap buildLogSnapshot
	if vp, isVP := p.(versionedKeyValuePersister); isVP {
		rev, ok, err := vp.LoadVersionedJSON("buildlogs", &snap)
		if err != nil {
			return err
		}
		if ok {
			s.applySnapshotLocked(snap)
			s.lastRev = rev
			s.lastSync = time.Now()
			return nil
		}
	} else {
		ok, err := p.LoadJSON("buildlogs", &snap)
		if err != nil {
			return err
		}
		if ok {
			s.applySnapshotLocked(snap)
			s.lastSync = time.Now()
			return nil
		}
	}
	if len(s.logs) > 0 {
		_ = p.SaveJSON("buildlogs", buildLogSnapshot{Seq: s.seq, Logs: s.logs})
		if vp, isVP := p.(versionedKeyValuePersister); isVP {
			if rev, found, err := vp.PeekRevision("buildlogs"); err == nil && found {
				s.lastRev = rev
				s.lastSync = time.Now()
			}
		}
	}
	return nil
}

// SetStateFile loads persisted build logs and writes future Append calls atomically to disk.
// When an HA Persister is attached and already holds "buildlogs", PostgreSQL remains authoritative.
func (s *Store) SetStateFile(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stateFile = strings.TrimSpace(path)
	if s.persister != nil {
		if vp, isVP := s.persister.(versionedKeyValuePersister); isVP {
			if _, found, err := vp.PeekRevision("buildlogs"); err == nil && found {
				return nil
			}
		} else {
			var existing buildLogSnapshot
			if ok, err := s.persister.LoadJSON("buildlogs", &existing); err == nil && ok {
				return nil
			}
		}
	}
	if s.stateFile == "" {
		return nil
	}
	raw, err := os.ReadFile(s.stateFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var snap buildLogSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return err
	}
	s.applySnapshotLocked(snap)
	if s.persister != nil {
		_ = s.persister.SaveJSON("buildlogs", buildLogSnapshot{Seq: s.seq, Logs: s.logs})
		if vp, isVP := s.persister.(versionedKeyValuePersister); isVP {
			if rev, found, err := vp.PeekRevision("buildlogs"); err == nil && found {
				s.lastRev = rev
				s.lastSync = time.Now()
			}
		}
	}
	return nil
}

func (s *Store) persistLocked() {
	snapshot := buildLogSnapshot{Seq: s.seq, Logs: s.logs}
	if s.persister != nil {
		_ = s.persister.SaveJSON("buildlogs", snapshot)
		if vp, ok := s.persister.(versionedKeyValuePersister); ok {
			if rev, found, err := vp.PeekRevision("buildlogs"); err == nil && found {
				s.lastRev = rev
				s.lastSync = time.Now()
			}
		}
	}
	if s.onChange != nil {
		go s.onChange()
	}
	if s.stateFile == "" {
		return
	}
	if dir := filepath.Dir(s.stateFile); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return
	}
	tmp := s.stateFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, s.stateFile)
	}
}

func (s *Store) syncFromPersister(force bool) {
	s.mu.RLock()
	p := s.persister
	lastRev := s.lastRev
	recent := !force && !s.lastSync.IsZero() && time.Since(s.lastSync) < 120*time.Millisecond
	s.mu.RUnlock()
	if p == nil || recent {
		return
	}
	vp, ok := p.(versionedKeyValuePersister)
	if !ok {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.lastSync = time.Now()
		var snap buildLogSnapshot
		if okLoad, err := p.LoadJSON("buildlogs", &snap); err == nil && okLoad {
			s.applySnapshotLocked(snap)
		}
		return
	}
	rev, found, err := vp.PeekRevision("buildlogs")
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastSync = time.Now()
	if !found || (rev == s.lastRev && rev == lastRev) {
		return
	}
	var snap buildLogSnapshot
	loadedRev, okLoad, lerr := vp.LoadVersionedJSON("buildlogs", &snap)
	if lerr != nil || !okLoad {
		return
	}
	s.applySnapshotLocked(snap)
	s.lastRev = loadedRev
}

// NewStore creates a Store retaining up to maxLines per workspace (default 500).
func NewStore(maxLines int, clock func() time.Time) *Store {
	if maxLines <= 0 {
		maxLines = 500
	}
	if clock == nil {
		clock = time.Now
	}
	return &Store{
		maxLines: maxLines,
		logs:     make(map[string][]Entry),
		subs:     make(map[string]map[chan Entry]struct{}),
		clock:    clock,
	}
}

// Append records a log line for e.Workspace and broadcasts it to active SSE subscribers.
func (s *Store) Append(e Entry) (Entry, error) {
	s.syncFromPersister(true)
	e.Workspace = strings.TrimSpace(e.Workspace)
	if e.Workspace == "" || strings.TrimSpace(e.Message) == "" {
		return Entry{}, fmt.Errorf("workspace and message are required")
	}
	if e.Level == "" {
		e.Level = "info"
	}
	if e.Stage == "" {
		e.Stage = "build"
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = s.clock().UTC()
	}

	s.mu.Lock()
	s.seq++
	e.Seq = s.seq
	buf := append(s.logs[e.Workspace], e)
	if len(buf) > s.maxLines {
		buf = buf[len(buf)-s.maxLines:]
	}
	s.logs[e.Workspace] = buf
	s.persistLocked()
	for ch := range s.subs[e.Workspace] {
		select {
		case ch <- e:
		default:
		}
	}
	s.mu.Unlock()
	return e, nil
}

// List returns recorded log lines for workspace (optionally filtered to seq > sinceSeq).
func (s *Store) List(workspace string, sinceSeq uint64) []Entry {
	s.syncFromPersister(false)
	s.mu.RLock()
	defer s.mu.RUnlock()
	src := s.logs[strings.TrimSpace(workspace)]
	out := make([]Entry, 0, len(src))
	for _, e := range src {
		if e.Seq > sinceSeq {
			out = append(out, e)
		}
	}
	return out
}

// Subscribe returns a channel receiving live log entries for workspace and an unsubscribe func.
func (s *Store) Subscribe(workspace string) (<-chan Entry, func()) {
	ch, unsub, _ := s.trySubscribe(workspace)
	return ch, unsub
}

func (s *Store) trySubscribe(workspace string) (<-chan Entry, func(), error) {
	ws := strings.TrimSpace(workspace)
	ch := make(chan Entry, 64)
	s.mu.Lock()
	if s.totalSubs >= MaxBuildLogSSESubscribers {
		s.mu.Unlock()
		return nil, nil, errors.New("too many build log SSE subscribers")
	}
	if s.subs[ws] == nil {
		s.subs[ws] = make(map[chan Entry]struct{})
	}
	s.subs[ws][ch] = struct{}{}
	s.totalSubs++
	s.mu.Unlock()

	var once sync.Once
	return ch, func() {
		once.Do(func() {
			s.mu.Lock()
			if m := s.subs[ws]; m != nil {
				if _, exists := m[ch]; exists {
					delete(m, ch)
					s.totalSubs--
				}
				if len(m) == 0 {
					delete(s.subs, ws)
				}
			}
			s.mu.Unlock()
			close(ch)
		})
	}, nil
}

func (s *Store) checkReadAccess(w http.ResponseWriter, r *http.Request, ws string) bool {
	s.mu.RLock()
	authFn := s.authorizer
	s.mu.RUnlock()
	if authFn == nil {
		return true
	}
	caller := strings.TrimSpace(r.Header.Get("X-Forwarded-Email"))
	if caller == "" {
		caller = strings.TrimSpace(r.Header.Get("X-Forwarded-User"))
	}
	role := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Che-Role")))
	if !authFn(ws, caller, role) {
		http.Error(w, "forbidden: workspace build logs restricted to owner or admin", http.StatusForbidden)
		return false
	}
	return true
}

// HTTPHandler serves:
//   - POST /v1/builds/log
//   - GET  /v1/builds/logs?workspace=<name>
//   - GET  /v1/builds/stream?workspace=<name> (Server-Sent Events)
func (s *Store) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/builds/log", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		caller := strings.TrimSpace(r.Header.Get("X-Forwarded-Email"))
		role := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Che-Role")))
		// End-user browser sessions (where che-console sets X-Forwarded-Email) cannot inject build logs unless admin.
		if caller != "" && role != "admin" {
			http.Error(w, "forbidden: only internal control-plane or admin may append build logs", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBuildLogBodyBytes)
		var e Entry
		if err := json.NewDecoder(r.Body).Decode(&e); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		saved, err := s.Append(e)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(saved)
	})

	mux.HandleFunc("/v1/builds/logs", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ws := strings.TrimSpace(r.URL.Query().Get("workspace"))
		if !s.checkReadAccess(w, r, ws) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.List(ws, 0))
	})

	mux.HandleFunc("/v1/builds/stream", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ws := strings.TrimSpace(r.URL.Query().Get("workspace"))
		if ws == "" {
			http.Error(w, "workspace query parameter is required", http.StatusBadRequest)
			return
		}
		if !s.checkReadAccess(w, r, ws) {
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		ch, unsub, err := s.trySubscribe(ws)
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		defer unsub()

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		var lastSeq uint64
		s.syncFromPersister(true)
		for _, hist := range s.List(ws, 0) {
			raw, _ := json.Marshal(hist)
			fmt.Fprintf(w, "id: %d\ndata: %s\n\n", hist.Seq, raw)
			lastSeq = hist.Seq
		}
		flusher.Flush()

		haTicker := time.NewTicker(250 * time.Millisecond)
		defer haTicker.Stop()

		for {
			select {
			case <-r.Context().Done():
				return
			case entry, open := <-ch:
				if !open {
					return
				}
				if entry.Seq <= lastSeq {
					continue
				}
				raw, _ := json.Marshal(entry)
				fmt.Fprintf(w, "id: %d\ndata: %s\n\n", entry.Seq, raw)
				lastSeq = entry.Seq
				flusher.Flush()
			case <-haTicker.C:
				s.syncFromPersister(false)
				for _, entry := range s.List(ws, lastSeq) {
					if entry.Seq <= lastSeq {
						continue
					}
					raw, _ := json.Marshal(entry)
					fmt.Fprintf(w, "id: %d\ndata: %s\n\n", entry.Seq, raw)
					lastSeq = entry.Seq
					flusher.Flush()
				}
			}
		}
	})
	return mux
}
