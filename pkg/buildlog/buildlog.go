// SPDX-License-Identifier: EPL-2.0

// Package buildlog provides clean-room workspace build, startup-script, and provisioner
// log collection with both snapshot queries and Server-Sent Events (SSE) live streaming.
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

// Store retains bounded per-workspace build log history and fans out live SSE events.
type Store struct {
	mu        sync.RWMutex
	maxLines  int
	seq       uint64
	logs      map[string][]Entry
	subs      map[string]map[chan Entry]struct{}
	clock     func() time.Time
	stateFile string
}

// SetStateFile loads persisted build logs and writes future Append calls atomically to disk.
func (s *Store) SetStateFile(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stateFile = strings.TrimSpace(path)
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
	var snap struct {
		Seq  uint64             `json:"seq"`
		Logs map[string][]Entry `json:"logs"`
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		return err
	}
	if snap.Logs != nil {
		s.logs = snap.Logs
	}
	if snap.Seq > s.seq {
		s.seq = snap.Seq
	}
	return nil
}

func (s *Store) persistLocked() {
	if s.stateFile == "" {
		return
	}
	if dir := filepath.Dir(s.stateFile); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o750)
	}
	raw, err := json.Marshal(struct {
		Seq  uint64             `json:"seq"`
		Logs map[string][]Entry `json:"logs"`
	}{Seq: s.seq, Logs: s.logs})
	if err != nil {
		return
	}
	tmp := s.stateFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o640) == nil {
		_ = os.Rename(tmp, s.stateFile)
	}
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
	ws := strings.TrimSpace(workspace)
	ch := make(chan Entry, 64)
	s.mu.Lock()
	if s.subs[ws] == nil {
		s.subs[ws] = make(map[chan Entry]struct{})
	}
	s.subs[ws][ch] = struct{}{}
	s.mu.Unlock()

	return ch, func() {
		s.mu.Lock()
		if m := s.subs[ws]; m != nil {
			delete(m, ch)
			if len(m) == 0 {
				delete(s.subs, ws)
			}
		}
		s.mu.Unlock()
		close(ch)
	}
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
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		ch, unsub := s.Subscribe(ws)
		defer unsub()

		var lastSeq uint64
		for _, hist := range s.List(ws, 0) {
			raw, _ := json.Marshal(hist)
			fmt.Fprintf(w, "id: %d\ndata: %s\n\n", hist.Seq, raw)
			lastSeq = hist.Seq
		}
		flusher.Flush()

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
				flusher.Flush()
			}
		}
	})
	return mux
}
