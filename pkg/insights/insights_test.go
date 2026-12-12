// SPDX-License-Identifier: EPL-2.0

package insights

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/store"
)

func TestInsights_SummaryAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "insights.json")
	st := NewStore(nil)
	if err := st.SetStateFile(path); err != nil {
		t.Fatalf("set state file: %v", err)
	}
	st.Record(UsageSample{
		UserUPN: "alice@corp.example", TemplateName: "java-21", Workspace: "ws-1",
		IDE: "windows-vscode-ssh", CopilotEnabled: true, PrebuildUsed: true, ActiveMinutes: 45,
	})
	st.Record(UsageSample{
		UserUPN: "bob@corp.example", TemplateName: "java-21", Workspace: "ws-2",
		IDE: "browser-che-code", CopilotEnabled: false, PrebuildUsed: false, ActiveMinutes: 15,
	})

	st2 := NewStore(nil)
	if err := st2.SetStateFile(path); err != nil {
		t.Fatalf("reload state: %v", err)
	}
	sum := st2.Summarize()
	if sum.UniqueActiveUsers != 2 || sum.TotalActiveMinutes != 60 || sum.CopilotSessions != 1 || sum.PrebuildHits != 1 {
		t.Fatalf("unexpected insights summary: %+v", sum)
	}
	if len(sum.Templates) != 1 || sum.Templates[0].UniqueUsers != 2 {
		t.Fatalf("unexpected template metrics: %+v", sum.Templates)
	}
}

func TestInsights_MultiReplicaHASyncAndHTTPHandler(t *testing.T) {
	haStore, err := store.NewFileStore("")
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}

	localFile := filepath.Join(t.TempDir(), "insights-seed.json")
	seed := NewStore(nil)
	_ = seed.SetStateFile(localFile)
	seed.Record(UsageSample{UserUPN: "seed@corp", Workspace: "ws-seed", ActiveMinutes: 10}) // default IDE & unknown template

	rep1 := NewStore(nil)
	rep1.SetOnChange(func() {})
	if err := rep1.SetPersister(haStore); err != nil {
		t.Fatalf("rep1 SetPersister: %v", err)
	}
	if err := rep1.SetStateFile(localFile); err != nil {
		t.Fatalf("rep1 SetStateFile auto-migrate: %v", err)
	}

	rep2 := NewStore(nil)
	if err := rep2.SetPersister(haStore); err != nil {
		t.Fatalf("rep2 SetPersister: %v", err)
	}
	// Authoritative persister must not be overwritten by another SetStateFile
	_ = rep2.SetStateFile(filepath.Join(t.TempDir(), "empty.json"))

	h1 := rep1.HTTPHandler()
	h2 := rep2.HTTPHandler()

	// POST /v1/insights/record on rep1 -> GET /v1/insights/summary on rep2 sees both samples!
	postRec := httptest.NewRecorder()
	h1.ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/v1/insights/record",
		bytes.NewBufferString(`{"user_upn":"carol@corp","template_name":"go-microservices","workspace":"ws-go","ide":"browser-che-code","copilot_enabled":true,"prebuild_used":true,"active_minutes":25}`)))
	if postRec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/insights/record failed: %d %s", postRec.Code, postRec.Body.String())
	}

	time.Sleep(130 * time.Millisecond)
	sumRec := httptest.NewRecorder()
	h2.ServeHTTP(sumRec, httptest.NewRequest(http.MethodGet, "/v1/insights/summary", nil))
	if sumRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/insights/summary failed: %d", sumRec.Code)
	}
	var sum Summary
	if err := json.Unmarshal(sumRec.Body.Bytes(), &sum); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if sum.TotalSamples != 2 || sum.UniqueActiveUsers != 2 || sum.TotalActiveMinutes != 35 || sum.BrowserCheCodeCount != 1 || sum.WindowsVSCodeShares != 1 {
		t.Fatalf("unexpected cross-replica insights summary: %+v", sum)
	}

	// Error & 405 branches
	badRec := httptest.NewRecorder()
	h1.ServeHTTP(badRec, httptest.NewRequest(http.MethodPost, "/v1/insights/record", bytes.NewBufferString(`{bad`)))
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad JSON, got %d", badRec.Code)
	}
	m1 := httptest.NewRecorder()
	h1.ServeHTTP(m1, httptest.NewRequest(http.MethodPost, "/v1/insights/summary", nil))
	if m1.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /v1/insights/summary, got %d", m1.Code)
	}
	m2 := httptest.NewRecorder()
	h1.ServeHTTP(m2, httptest.NewRequest(http.MethodGet, "/v1/insights/record", nil))
	if m2.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /v1/insights/record, got %d", m2.Code)
	}

	_ = rep1.SetPersister(nil)
	corrupt := filepath.Join(t.TempDir(), "corrupt-ins.json")
	_ = os.WriteFile(corrupt, []byte("{bad"), 0o600)
	if err := NewStore(nil).SetStateFile(corrupt); err == nil {
		t.Fatal("expected corrupt insights.json error")
	}

	// Non-versioned KeyValuePersister fallback & SetStateFile("")
	kv := &simpleInsightsKV{m: map[string][]byte{}}
	s1 := NewStore(nil)
	_ = s1.SetStateFile("")
	s1.Record(UsageSample{UserUPN: "u@corp", ActiveMinutes: 5})
	if err := s1.SetPersister(kv); err != nil {
		t.Fatalf("s1 SetPersister: %v", err)
	}
	s2 := NewStore(nil)
	if err := s2.SetPersister(kv); err != nil {
		t.Fatalf("s2 SetPersister: %v", err)
	}
	_ = s2.SetStateFile(filepath.Join(t.TempDir(), "ignored.json"))
	time.Sleep(130 * time.Millisecond)
	if s2.Summarize().TotalSamples != 1 {
		t.Fatal("expected 1 sample synced via non-versioned KeyValuePersister")
	}
}

type simpleInsightsKV struct {
	m map[string][]byte
}

func (s *simpleInsightsKV) LoadJSON(key string, dst any) (bool, error) {
	raw, ok := s.m[key]
	if !ok {
		return false, nil
	}
	return true, json.Unmarshal(raw, dst)
}

func (s *simpleInsightsKV) SaveJSON(key string, val any) error {
	raw, err := json.Marshal(val)
	if err != nil {
		return err
	}
	s.m[key] = raw
	return nil
}
