// SPDX-License-Identifier: EPL-2.0

// Package insights aggregates clean-room workspace usage, template adoption,
// GitHub Copilot Enterprise utilization, and PowerStore prebuild FinOps analytics
//.
package insights

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// UsageSample records a single workspace usage/activity observation.
type UsageSample struct {
	UserUPN        string    `json:"user_upn"`
	TemplateName   string    `json:"template_name"`
	Workspace      string    `json:"workspace"`
	IDE            string    `json:"ide"` // windows-vscode-ssh | browser-che-code
	CopilotEnabled bool      `json:"copilot_enabled"`
	PrebuildUsed   bool      `json:"prebuild_used"`
	ActiveMinutes  float64   `json:"active_minutes"`
	Timestamp      time.Time `json:"timestamp"`
}

// TemplateMetrics aggregates adoption stats per DevWorkspace template.
type TemplateMetrics struct {
	TemplateName   string  `json:"template_name"`
	UniqueUsers    int     `json:"unique_users"`
	Sessions       int     `json:"sessions"`
	ActiveMinutes  float64 `json:"active_minutes"`
	PrebuildHits   int     `json:"prebuild_hits"`
	CopilotEnabled int     `json:"copilot_enabled"`
}

// Summary reports org-wide deployment usage & FinOps insights.
type Summary struct {
	TotalSamples        int               `json:"total_samples"`
	UniqueActiveUsers   int               `json:"unique_active_users"`
	TotalActiveMinutes  float64           `json:"total_active_minutes"`
	WindowsVSCodeShares int               `json:"windows_vscode_sessions"`
	BrowserCheCodeCount int               `json:"browser_che_code_sessions"`
	CopilotSessions     int               `json:"copilot_enterprise_sessions"`
	PrebuildHits        int               `json:"powerstore_prebuild_hits"`
	Templates           []TemplateMetrics `json:"templates"`
}

// KeyValuePersister abstracts pluggable HA state persistence (FileStore or PostgresStore).
type KeyValuePersister interface {
	LoadJSON(key string, dst any) (bool, error)
	SaveJSON(key string, val any) error
}

type versionedKeyValuePersister interface {
	PeekRevision(key string) (uint64, bool, error)
	LoadVersionedJSON(key string, dst any) (uint64, bool, error)
}

// Store collects UsageSamples with optional atomic JSON or PostgreSQL HA persistence.
type Store struct {
	mu        sync.RWMutex
	samples   []UsageSample
	stateFile string
	persister KeyValuePersister
	lastRev   uint64
	lastSync  time.Time
	onChange  func()
	clock     func() time.Time
}

// NewStore creates an insights Store.
func NewStore(clock func() time.Time) *Store {
	if clock == nil {
		clock = time.Now
	}
	return &Store{clock: clock}
}

// SetOnChange registers an optional callback invoked after insights mutations.
func (s *Store) SetOnChange(fn func()) {
	s.mu.Lock()
	s.onChange = fn
	s.mu.Unlock()
}

// SetPersister attaches an HA Store (e.g. PostgresStore) using key "insights".
func (s *Store) SetPersister(p KeyValuePersister) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.persister = p
	s.lastRev = 0
	s.lastSync = time.Time{}
	if p == nil {
		return nil
	}
	var loaded []UsageSample
	if vp, isVP := p.(versionedKeyValuePersister); isVP {
		rev, ok, err := vp.LoadVersionedJSON("insights", &loaded)
		if err != nil {
			return err
		}
		if ok {
			s.samples = loaded
			s.lastRev = rev
			s.lastSync = time.Now()
			return nil
		}
	} else {
		ok, err := p.LoadJSON("insights", &loaded)
		if err != nil {
			return err
		}
		if ok {
			s.samples = loaded
			s.lastSync = time.Now()
			return nil
		}
	}
	if len(s.samples) > 0 {
		_ = p.SaveJSON("insights", s.samples)
		if vp, isVP := p.(versionedKeyValuePersister); isVP {
			if rev, found, err := vp.PeekRevision("insights"); err == nil && found {
				s.lastRev = rev
				s.lastSync = time.Now()
			}
		}
	}
	return nil
}

// SetStateFile loads persisted insights samples and persists future updates atomically.
// When an HA Persister is attached and already holds "insights", PostgreSQL remains authoritative.
func (s *Store) SetStateFile(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stateFile = strings.TrimSpace(path)
	if s.persister != nil {
		if vp, isVP := s.persister.(versionedKeyValuePersister); isVP {
			if _, found, err := vp.PeekRevision("insights"); err == nil && found {
				return nil
			}
		} else {
			var existing []UsageSample
			if ok, err := s.persister.LoadJSON("insights", &existing); err == nil && ok {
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
	var loaded []UsageSample
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return err
	}
	s.samples = loaded
	if s.persister != nil {
		_ = s.persister.SaveJSON("insights", s.samples)
		if vp, isVP := s.persister.(versionedKeyValuePersister); isVP {
			if rev, found, err := vp.PeekRevision("insights"); err == nil && found {
				s.lastRev = rev
				s.lastSync = time.Now()
			}
		}
	}
	return nil
}

func (s *Store) persistLocked() {
	if s.persister != nil {
		_ = s.persister.SaveJSON("insights", s.samples)
		if vp, ok := s.persister.(versionedKeyValuePersister); ok {
			if rev, found, err := vp.PeekRevision("insights"); err == nil && found {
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
		_ = os.MkdirAll(dir, 0o750)
	}
	raw, err := json.MarshalIndent(s.samples, "", "  ")
	if err != nil {
		return
	}
	tmp := s.stateFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o640) == nil {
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
		var loaded []UsageSample
		if okLoad, err := p.LoadJSON("insights", &loaded); err == nil && okLoad {
			s.samples = loaded
		}
		return
	}
	rev, found, err := vp.PeekRevision("insights")
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastSync = time.Now()
	if !found || (rev == s.lastRev && rev == lastRev) {
		return
	}
	var loaded []UsageSample
	loadedRev, okLoad, lerr := vp.LoadVersionedJSON("insights", &loaded)
	if lerr != nil || !okLoad {
		return
	}
	s.samples = loaded
	s.lastRev = loadedRev
}

// Record stores a workspace usage sample.
func (s *Store) Record(sample UsageSample) {
	s.syncFromPersister(true)
	if sample.Timestamp.IsZero() {
		sample.Timestamp = s.clock().UTC()
	}
	if sample.IDE == "" {
		sample.IDE = "windows-vscode-ssh"
	}
	s.mu.Lock()
	s.samples = append(s.samples, sample)
	if len(s.samples) > 10000 {
		s.samples = s.samples[len(s.samples)-10000:]
	}
	s.persistLocked()
	s.mu.Unlock()
}

// Summarize computes org-wide and per-template analytics.
func (s *Store) Summarize() Summary {
	s.syncFromPersister(false)
	s.mu.RLock()
	defer s.mu.RUnlock()

	users := make(map[string]struct{})
	tplUsers := make(map[string]map[string]struct{})
	tplMap := make(map[string]*TemplateMetrics)

	var out Summary
	out.TotalSamples = len(s.samples)
	for _, sm := range s.samples {
		if sm.UserUPN != "" {
			users[sm.UserUPN] = struct{}{}
		}
		out.TotalActiveMinutes += sm.ActiveMinutes
		switch sm.IDE {
		case "browser-che-code":
			out.BrowserCheCodeCount++
		default:
			out.WindowsVSCodeShares++
		}
		if sm.CopilotEnabled {
			out.CopilotSessions++
		}
		if sm.PrebuildUsed {
			out.PrebuildHits++
		}
		tpl := sm.TemplateName
		if tpl == "" {
			tpl = "unknown"
		}
		tm, ok := tplMap[tpl]
		if !ok {
			tm = &TemplateMetrics{TemplateName: tpl}
			tplMap[tpl] = tm
			tplUsers[tpl] = make(map[string]struct{})
		}
		tm.Sessions++
		tm.ActiveMinutes += sm.ActiveMinutes
		if sm.PrebuildUsed {
			tm.PrebuildHits++
		}
		if sm.CopilotEnabled {
			tm.CopilotEnabled++
		}
		if sm.UserUPN != "" {
			tplUsers[tpl][sm.UserUPN] = struct{}{}
		}
	}

	out.UniqueActiveUsers = len(users)
	out.Templates = make([]TemplateMetrics, 0, len(tplMap))
	for name, tm := range tplMap {
		tm.UniqueUsers = len(tplUsers[name])
		out.Templates = append(out.Templates, *tm)
	}
	sort.Slice(out.Templates, func(i, j int) bool { return out.Templates[i].TemplateName < out.Templates[j].TemplateName })
	return out
}

// HTTPHandler serves GET /v1/insights/summary and POST /v1/insights/record.
func (s *Store) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/insights/summary", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.Summarize())
	})
	mux.HandleFunc("/v1/insights/record", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
		var sm UsageSample
		if err := json.NewDecoder(r.Body).Decode(&sm); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.Record(sm)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "recorded"})
	})
	return mux
}
