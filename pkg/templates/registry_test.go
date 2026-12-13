// SPDX-License-Identifier: EPL-2.0

package templates

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/store"
)

func TestRegistry_ImmutabilityPromotionPresetsAndOutdatedDetection(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	reg := NewRegistry(func() time.Time {
		now = now.Add(time.Minute)
		return now
	})

	_, err := reg.Publish(TemplateVersion{
		TemplateName:       "java-backend-copilot",
		Version:            "1.0.0",
		AllowedEntraGroups: []string{"entra-group:backend"},
		Presets: []Preset{
			{Name: "standard", Default: true, Parameters: map[string]string{"CPU": "4", "JDK": "21"}, PrebuildInstances: 2},
			{Name: "large", Parameters: map[string]string{"CPU": "16", "JDK": "21"}, PrebuildInstances: 1},
		},
	})
	if err != nil {
		t.Fatalf("publish v1.0.0: %v", err)
	}

	// Immutability: re-publishing 1.0.0 must fail.
	if _, err := reg.Publish(TemplateVersion{TemplateName: "java-backend-copilot", Version: "1.0.0"}); err == nil {
		t.Fatalf("expected immutability error on duplicate version 1.0.0")
	}

	// Publish v2.0.0 inactive, verify active remains 1.0.0, then promote 2.0.0.
	_, err = reg.Publish(TemplateVersion{
		TemplateName: "java-backend-copilot",
		Version:      "2.0.0",
		Presets: []Preset{
			{Name: "standard", Default: true, Parameters: map[string]string{"CPU": "4", "JDK": "25"}},
		},
	})
	if err != nil {
		t.Fatalf("publish v2.0.0: %v", err)
	}
	if active, ok := reg.Active("java-backend-copilot"); !ok || active.Version != "1.0.0" {
		t.Fatalf("expected active=1.0.0 before promotion, got %+v", active)
	}

	if _, err := reg.Promote("java-backend-copilot", "2.0.0"); err != nil {
		t.Fatalf("promote v2.0.0: %v", err)
	}
	if outdated, latest := reg.IsWorkspaceOutdated("java-backend-copilot", "1.0.0"); !outdated || latest != "2.0.0" {
		t.Fatalf("expected v1.0.0 workspace flagged outdated (latest=2.0.0), got outdated=%v latest=%q", outdated, latest)
	}

	// Preset resolution + override check.
	params, err := reg.ResolvePresetParams("java-backend-copilot", "1.0.0", "large", map[string]string{"JDK": "25"})
	if err != nil {
		t.Fatalf("resolve preset: %v", err)
	}
	if params["CPU"] != "16" || params["JDK"] != "25" {
		t.Fatalf("unexpected resolved preset params: %+v", params)
	}
}

type simpleKVPersister struct {
	data map[string][]byte
}

func (s *simpleKVPersister) LoadJSON(key string, dst any) (bool, error) {
	raw, ok := s.data[key]
	if !ok {
		return false, nil
	}
	return true, json.Unmarshal(raw, dst)
}

func (s *simpleKVPersister) SaveJSON(key string, val any) error {
	raw, err := json.Marshal(val)
	if err != nil {
		return err
	}
	s.data[key] = raw
	return nil
}

func TestRegistry_MultiReplicaHASyncUpdateAllowedGroupsDeleteAndHTTPHandler(t *testing.T) {
	haStore, err := store.NewFileStore("")
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}

	// 1. Seed local templates.json on disk, attach empty HA persister -> auto-migrates to HA store!
	tmpDir := t.TempDir()
	localPath := filepath.Join(tmpDir, "templates.json")
	seedReg := NewRegistry(nil)
	if err := seedReg.SetStateFile(localPath); err != nil {
		t.Fatalf("seed SetStateFile: %v", err)
	}
	var changed atomic.Int32
	seedReg.SetOnChange(func() { changed.Add(1) })
	_, err = seedReg.Publish(TemplateVersion{
		TemplateName:       "restricted-go",
		Version:            "1.0.0",
		AllowedEntraGroups: []string{"grp-core"},
		DevfileVariables:   map[string]string{"GO_VER": "1.23"},
		Presets:            []Preset{{Name: "std", Default: true, Parameters: map[string]string{"CPU": "4"}}},
	})
	if err != nil {
		t.Fatalf("seed Publish: %v", err)
	}

	rep1 := NewRegistry(nil)
	if err := rep1.SetPersister(haStore); err != nil {
		t.Fatalf("rep1 SetPersister: %v", err)
	}
	if err := rep1.SetStateFile(localPath); err != nil {
		t.Fatalf("rep1 SetStateFile auto-migrate: %v", err)
	}

	// Sibling replica rep2 attaches to haStore (with a different local state file that must NOT override authoritative HA store!)
	otherLocal := filepath.Join(tmpDir, "other.json")
	_ = os.WriteFile(otherLocal, []byte(`{"versions":{},"active":{}}`), 0o600)
	rep2 := NewRegistry(nil)
	if err := rep2.SetPersister(haStore); err != nil {
		t.Fatalf("rep2 SetPersister: %v", err)
	}
	if err := rep2.SetStateFile(otherLocal); err != nil {
		t.Fatalf("rep2 SetStateFile: %v", err)
	}
	if got := len(rep2.ListTemplates()); got != 1 {
		t.Fatalf("expected rep2 to load 1 migrated template from authoritative HA store, got %d", got)
	}

	// 2. UpdateAllowedGroups on rep1 mutates active TemplateVersion in-place & syncs to rep2 after 120ms window
	if err := rep1.UpdateAllowedGroups("RESTRICTED-GO", []string{"grp-core", "grp-payments", "GRP-CORE", " "}); err != nil {
		t.Fatalf("UpdateAllowedGroups: %v", err)
	}
	if err := rep1.UpdateAllowedGroups("", []string{"g"}); err == nil {
		t.Fatal("expected error for empty template_name in UpdateAllowedGroups")
	}
	if err := rep1.UpdateAllowedGroups("missing-tpl", []string{"g"}); err == nil {
		t.Fatal("expected error for unknown template in UpdateAllowedGroups")
	}
	time.Sleep(130 * time.Millisecond)
	act, ok := rep2.Active("restricted-go")
	if !ok || len(act.AllowedEntraGroups) != 2 || act.AllowedEntraGroups[1] != "grp-payments" {
		t.Fatalf("expected rep2 synced AllowedEntraGroups [grp-core grp-payments], got %+v", act)
	}

	// Default preset resolution + error paths
	resolved, err := rep2.ResolvePresetParams("restricted-go", "", "", map[string]string{"EXTRA": "1"})
	if err != nil || resolved["GO_VER"] != "1.23" || resolved["CPU"] != "4" || resolved["EXTRA"] != "1" {
		t.Fatalf("unexpected default preset resolution: %v err=%v", resolved, err)
	}
	if _, err := rep2.ResolvePresetParams("restricted-go", "", "no-such-preset", nil); err == nil {
		t.Fatal("expected error for missing preset")
	}
	if _, err := rep2.ResolvePresetParams("missing-tpl", "", "", nil); err == nil {
		t.Fatal("expected error for missing template")
	}
	if out, ver := rep2.IsWorkspaceOutdated("missing-tpl", "1.0.0"); out || ver != "" {
		t.Fatalf("expected false for unknown template outdated check, got %v %q", out, ver)
	}

	// Archived version cannot be promoted
	_, _ = rep1.Publish(TemplateVersion{TemplateName: "restricted-go", Version: "2.0.0-arch", Archived: true})
	if _, err := rep1.Promote("restricted-go", "2.0.0-arch"); err == nil {
		t.Fatal("expected archived version promotion rejected")
	}
	if _, err := rep1.Promote("restricted-go", "9.9.9"); err == nil {
		t.Fatal("expected missing version promotion rejected")
	}

	// 3. HTTPHandler full lifecycle (publish, list, versions, promote, delete, error statuses)
	h1 := rep1.HTTPHandler()
	h2 := rep2.HTTPHandler()

	pubBody := `{"template_name":"eval-tpl","version":"v1.0.0","presets":[{"name":"small","default":true,"parameters":{"cpu":"2"}}]}`
	rec := httptest.NewRecorder()
	h1.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/templates/publish", bytes.NewBufferString(pubBody)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/templates/publish failed: %d %s", rec.Code, rec.Body.String())
	}

	// Duplicate publish -> 409; missing required -> 400; invalid JSON -> 400; wrong method -> 405
	dupRec := httptest.NewRecorder()
	h1.ServeHTTP(dupRec, httptest.NewRequest(http.MethodPost, "/v1/templates/publish", bytes.NewBufferString(pubBody)))
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate publish, got %d", dupRec.Code)
	}
	reqMissing := httptest.NewRecorder()
	h1.ServeHTTP(reqMissing, httptest.NewRequest(http.MethodPost, "/v1/templates/publish", bytes.NewBufferString(`{"template_name":""}`)))
	if reqMissing.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty template_name, got %d", reqMissing.Code)
	}
	badPub := httptest.NewRecorder()
	h1.ServeHTTP(badPub, httptest.NewRequest(http.MethodPost, "/v1/templates/publish", bytes.NewBufferString(`{bad`)))
	if badPub.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad JSON publish, got %d", badPub.Code)
	}
	mPub := httptest.NewRecorder()
	h1.ServeHTTP(mPub, httptest.NewRequest(http.MethodGet, "/v1/templates/publish", nil))
	if mPub.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /v1/templates/publish, got %d", mPub.Code)
	}

	// Publish v1.1.0 inactive and promote via HTTP
	_, _ = rep1.Publish(TemplateVersion{TemplateName: "eval-tpl", Version: "v1.1.0"})
	promRec := httptest.NewRecorder()
	h1.ServeHTTP(promRec, httptest.NewRequest(http.MethodPost, "/v1/templates/promote", bytes.NewBufferString(`{"template_name":"eval-tpl","version":"v1.1.0"}`)))
	if promRec.Code != http.StatusOK {
		t.Fatalf("POST /v1/templates/promote failed: %d %s", promRec.Code, promRec.Body.String())
	}
	badProm := httptest.NewRecorder()
	h1.ServeHTTP(badProm, httptest.NewRequest(http.MethodPost, "/v1/templates/promote", bytes.NewBufferString(`{"template_name":"eval-tpl","version":"nope"}`)))
	if badProm.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown version promote, got %d", badProm.Code)
	}

	// Versions list on rep2 after 120ms window
	time.Sleep(130 * time.Millisecond)
	verRec := httptest.NewRecorder()
	h2.ServeHTTP(verRec, httptest.NewRequest(http.MethodGet, "/v1/templates/versions?name=eval-tpl", nil))
	if verRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/templates/versions failed: %d", verRec.Code)
	}
	var vers []TemplateVersion
	_ = json.Unmarshal(verRec.Body.Bytes(), &vers)
	if len(vers) != 2 {
		t.Fatalf("expected 2 versions on rep2, got %d", len(vers))
	}

	// DELETE /v1/templates?name=eval-tpl on rep2 -> vanishes on rep1 too!
	delRec := httptest.NewRecorder()
	h2.ServeHTTP(delRec, httptest.NewRequest(http.MethodDelete, "/v1/templates?name=eval-tpl", nil))
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/templates?name=eval-tpl failed: %d %s", delRec.Code, delRec.Body.String())
	}
	time.Sleep(130 * time.Millisecond)
	listRec := httptest.NewRecorder()
	h1.ServeHTTP(listRec, httptest.NewRequest(http.MethodGet, "/v1/templates", nil))
	var listed []TemplateVersion
	_ = json.Unmarshal(listRec.Body.Bytes(), &listed)
	for _, item := range listed {
		if item.TemplateName == "eval-tpl" {
			t.Fatal("expected eval-tpl deleted across HA replicas")
		}
	}

	// Delete via /v1/templates/<name> path + 400/404/405 branches
	pathDelRec := httptest.NewRecorder()
	h1.ServeHTTP(pathDelRec, httptest.NewRequest(http.MethodDelete, "/v1/templates/restricted-go", nil))
	if pathDelRec.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/templates/restricted-go failed: %d", pathDelRec.Code)
	}
	emptyDel := httptest.NewRecorder()
	h1.ServeHTTP(emptyDel, httptest.NewRequest(http.MethodDelete, "/v1/templates", nil))
	if emptyDel.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on DELETE without name, got %d", emptyDel.Code)
	}
	notFoundDel := httptest.NewRecorder()
	h1.ServeHTTP(notFoundDel, httptest.NewRequest(http.MethodDelete, "/v1/templates?name=missing", nil))
	if notFoundDel.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on DELETE missing template, got %d", notFoundDel.Code)
	}
	mTpl := httptest.NewRecorder()
	h1.ServeHTTP(mTpl, httptest.NewRequest(http.MethodPut, "/v1/templates", nil))
	if mTpl.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on PUT /v1/templates, got %d", mTpl.Code)
	}

	// Non-versioned KeyValuePersister fallback & corrupt file error
	kv := &simpleKVPersister{data: map[string][]byte{}}
	rSimple := NewRegistry(nil)
	_, _ = rSimple.Publish(TemplateVersion{TemplateName: "t1", Version: "v1"})
	_ = rSimple.SetPersister(kv)
	rSimple2 := NewRegistry(nil)
	_ = rSimple2.SetPersister(kv)
	if len(rSimple2.ListTemplates()) != 1 {
		t.Fatal("expected non-versioned KeyValuePersister sync")
	}
	_ = rSimple2.SetPersister(nil)

	corruptFile := filepath.Join(tmpDir, "corrupt.json")
	_ = os.WriteFile(corruptFile, []byte("{corrupt"), 0o600)
	if err := NewRegistry(nil).SetStateFile(corruptFile); err == nil {
		t.Fatal("expected error decoding corrupt templates state file")
	}
}

func TestRegistry_AllowedImageRegistries(t *testing.T) {
	r := NewRegistry(nil)
	r.SetAllowedImageRegistries("registry.corp.internal/che/, docker.io/library/che-workspace")
	if _, err := r.Publish(TemplateVersion{
		TemplateName:   "blocked-tpl",
		Version:        "v1.0.0",
		ContainerImage: "evil.registry.io/hacker/shell:latest",
	}); err == nil {
		t.Fatal("expected unapproved image registry rejected")
	}
	if _, err := r.Publish(TemplateVersion{
		TemplateName:   "approved-tpl",
		Version:        "v1.0.0",
		ContainerImage: "registry.corp.internal/che/go:v1",
	}); err != nil {
		t.Fatalf("expected approved image registry allowed: %v", err)
	}
}
