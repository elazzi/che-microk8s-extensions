// SPDX-License-Identifier: EPL-2.0

package scim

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

func TestSCIM_EntraUserGroupSyncAndDeprovisionHook(t *testing.T) {
	var deprovisioned string
	st := NewStore("scim-secret-token", func(userName string) { deprovisioned = userName })
	if err := st.SetStateFile(filepath.Join(t.TempDir(), "scim.json")); err != nil {
		t.Fatalf("set state file: %v", err)
	}
	srv := httptest.NewServer(st.HTTPHandler())
	defer srv.Close()

	// 1. Missing bearer token -> 401
	resp, _ := http.Get(srv.URL + "/scim/v2/Users")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// 2. Provision Entra user via SCIM POST
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/scim/v2/Users",
		bytes.NewBufferString(`{"userName":"alice@corp.example","displayName":"Alice","active":true}`))
	req.Header.Set("Authorization", "Bearer scim-secret-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("create user failed: status=%v err=%v", resp, err)
	}
	var created User
	_ = json.NewDecoder(resp.Body).Decode(&created)
	_ = resp.Body.Close()

	// 3. Deactivate user via SCIM PATCH -> fires deprovision hook
	patchReq, _ := http.NewRequest(http.MethodPatch, srv.URL+"/scim/v2/Users/"+created.ID,
		bytes.NewBufferString(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`))
	patchReq.Header.Set("Authorization", "Bearer scim-secret-token")
	pResp, err := http.DefaultClient.Do(patchReq)
	if err != nil || pResp.StatusCode != http.StatusOK {
		t.Fatalf("patch user failed: status=%v err=%v", pResp, err)
	}
	_ = pResp.Body.Close()
	if deprovisioned != "alice@corp.example" {
		t.Fatalf("expected deprovision hook for alice@corp.example, got %q", deprovisioned)
	}

	// 4. Fail-closed check when SCIM bearer token is empty!
	emptyStore := NewStore("", nil)
	emptySrv := httptest.NewServer(emptyStore.HTTPHandler())
	defer emptySrv.Close()
	failClosedResp, _ := http.Get(emptySrv.URL + "/scim/v2/Users")
	failClosedResp.Body.Close()
	if failClosedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected fail-closed 401 when SCIM bearer token is empty, got %d", failClosedResp.StatusCode)
	}

	// 5. SCIM DELETE persists deleted users across restart with 0600 file permissions!
	stateFile := filepath.Join(t.TempDir(), "scim-del.json")
	st1 := NewStore("tok-1", nil)
	_ = st1.SetStateFile(stateFile)
	s1 := httptest.NewServer(st1.HTTPHandler())
	defer s1.Close()

	cReq, _ := http.NewRequest(http.MethodPost, s1.URL+"/scim/v2/Users", bytes.NewBufferString(`{"userName":"terminated@corp.example","active":true}`))
	cReq.Header.Set("Authorization", "Bearer tok-1")
	cResp, _ := http.DefaultClient.Do(cReq)
	var u User
	_ = json.NewDecoder(cResp.Body).Decode(&u)
	cResp.Body.Close()

	dReq, _ := http.NewRequest(http.MethodDelete, s1.URL+"/scim/v2/Users/"+u.ID, nil)
	dReq.Header.Set("Authorization", "Bearer tok-1")
	dResp, _ := http.DefaultClient.Do(dReq)
	dResp.Body.Close()

	info, err := os.Stat(stateFile)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on scim.json, got err=%v mode=%v", err, info)
	}

	st2 := NewStore("tok-1", nil)
	if err := st2.SetStateFile(stateFile); err != nil {
		t.Fatalf("reload scim.json: %v", err)
	}
	rev := st2.DeactivatedUsers()
	if len(rev) != 1 || rev[0] != "terminated@corp.example" {
		t.Fatalf("expected deleted SCIM user persisted across restart, got %v", rev)
	}
}

func TestSCIM_MultiReplicaHASyncEnabledCheckGroupCallbacksAndRevokedHandler(t *testing.T) {
	haStore, err := store.NewFileStore("")
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}

	// Seed local scim.json and auto-migrate into HA store
	localFile := filepath.Join(t.TempDir(), "scim-seed.json")
	seed := NewStore("", nil)
	seed.SetAllowUnauthenticatedDev(true)
	_ = seed.SetStateFile(localFile)
	seedRec := httptest.NewRecorder()
	seed.HTTPHandler().ServeHTTP(seedRec, httptest.NewRequest(http.MethodPost, "/scim/v2/Users", bytes.NewBufferString(`{"id":"usr-seed","userName":"seed@corp.internal","active":true}`)))
	if seedRec.Code != http.StatusCreated {
		t.Fatalf("seed user create: %d", seedRec.Code)
	}

	var deprovList []string
	rep1 := NewStore("scim-ha-tok", func(u string) { deprovList = append(deprovList, u) })
	rep2 := NewStore("scim-ha-tok", nil)
	if err := rep1.SetPersister(haStore); err != nil {
		t.Fatalf("rep1 SetPersister: %v", err)
	}
	if err := rep1.SetStateFile(localFile); err != nil {
		t.Fatalf("rep1 SetStateFile auto-migrate: %v", err)
	}
	if err := rep2.SetPersister(haStore); err != nil {
		t.Fatalf("rep2 SetPersister: %v", err)
	}
	if len(rep2.ListUsers()) != 1 {
		t.Fatalf("expected rep2 to load migrated SCIM user, got %+v", rep2.ListUsers())
	}

	// 1. SetEnabledCheck -> HTTP 503 when disabled, 200 when re-enabled
	enabled := false
	rep1.SetEnabledCheck(func() bool { return enabled })
	req503 := httptest.NewRequest(http.MethodGet, "/scim/v2/Users", nil)
	req503.Header.Set("Authorization", "Bearer scim-ha-tok")
	rec503 := httptest.NewRecorder()
	rep1.HTTPHandler().ServeHTTP(rec503, req503)
	if rec503.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when SCIMEnabled=false, got %d", rec503.Code)
	}
	enabled = true

	// Invalid bearer token -> 401
	badTokReq := httptest.NewRequest(http.MethodGet, "/scim/v2/Users", nil)
	badTokReq.Header.Set("Authorization", "Bearer wrong-tok")
	badTokRec := httptest.NewRecorder()
	rep1.HTTPHandler().ServeHTTP(badTokRec, badTokReq)
	if badTokRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong SCIM bearer token, got %d", badTokRec.Code)
	}

	doSCIM := func(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		r.Header.Set("Authorization", "Bearer scim-ha-tok")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	h1 := rep1.HTTPHandler()
	h2 := rep2.HTTPHandler()

	// 2. Users GET/PUT/PATCH/DELETE + cross-replica /v1/scim/revoked sync!
	uCreate := doSCIM(h1, http.MethodPost, "/scim/v2/Users", `{"userName":"contractor@corp.internal","displayName":"Contractor","active":true}`)
	if uCreate.Code != http.StatusCreated {
		t.Fatalf("create contractor: %d %s", uCreate.Code, uCreate.Body.String())
	}
	var contractor User
	_ = json.Unmarshal(uCreate.Body.Bytes(), &contractor)

	// GET user by ID on rep2 after sync
	time.Sleep(130 * time.Millisecond)
	if gRec := doSCIM(h2, http.MethodGet, "/scim/v2/Users/"+contractor.ID, ""); gRec.Code != http.StatusOK {
		t.Fatalf("rep2 GET user by ID: %d", gRec.Code)
	}

	// PUT user active=false on rep1 -> immediately appears in rep2 /v1/scim/revoked (0ms delay!)
	putDeact := doSCIM(h1, http.MethodPut, "/scim/v2/Users/"+contractor.ID, `{"userName":"contractor@corp.internal","displayName":"Contractor Off","active":false}`)
	if putDeact.Code != http.StatusOK {
		t.Fatalf("PUT user deactivate: %d", putDeact.Code)
	}
	revRec := httptest.NewRecorder()
	rep2.RevokedHTTPHandler().ServeHTTP(revRec, httptest.NewRequest(http.MethodGet, "/v1/scim/revoked", nil))
	if revRec.Code != http.StatusOK || !bytes.Contains(revRec.Body.Bytes(), []byte("contractor@corp.internal")) {
		t.Fatalf("expected instant cross-replica revocation on rep2 /v1/scim/revoked, got %d %s", revRec.Code, revRec.Body.String())
	}
	rev405 := httptest.NewRecorder()
	rep2.RevokedHTTPHandler().ServeHTTP(rev405, httptest.NewRequest(http.MethodPost, "/v1/scim/revoked", nil))
	if rev405.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /v1/scim/revoked, got %d", rev405.Code)
	}

	// Reactivate via PATCH map value -> clears revocation across replicas!
	patchReact := doSCIM(h2, http.MethodPatch, "/scim/v2/Users/"+contractor.ID, `{"Operations":[{"op":"replace","value":{"active":true,"displayName":"Contractor Back"}}]}`)
	if patchReact.Code != http.StatusOK {
		t.Fatalf("PATCH user reactivate: %d", patchReact.Code)
	}
	if revs := rep1.DeactivatedUsers(); len(revs) != 0 {
		t.Fatalf("expected 0 revoked users after reactivation, got %v", revs)
	}

	// 3. SCIM Groups create / GET / PUT / PATCH (add, replace, filter-remove, clear) / DELETE + SetOnGroupChange callback!
	type grpEvent struct {
		name, display string
		members       []string
	}
	var grpEvents []grpEvent
	rep1.SetOnGroupChange(func(name, displayName string, members []string) {
		grpEvents = append(grpEvents, grpEvent{name: name, display: displayName, members: append([]string(nil), members...)})
	})
	rep2.SetOnGroupChange(func(name, displayName string, members []string) {
		grpEvents = append(grpEvents, grpEvent{name: name, display: displayName, members: append([]string(nil), members...)})
	})

	gCreate := doSCIM(h1, http.MethodPost, "/scim/v2/Groups", `{"displayName":"payments-scim","members":[{"value":"usr-seed"},{"value":"ext-id","display":"carol@corp.internal"}]}`)
	if gCreate.Code != http.StatusCreated {
		t.Fatalf("POST /scim/v2/Groups: %d %s", gCreate.Code, gCreate.Body.String())
	}
	var grp Group
	_ = json.Unmarshal(gCreate.Body.Bytes(), &grp)
	if len(grpEvents) != 1 || len(grpEvents[0].members) != 2 || grpEvents[0].members[0] != "seed@corp.internal" || grpEvents[0].members[1] != "carol@corp.internal" {
		t.Fatalf("unexpected onGroupChange on create: %+v", grpEvents)
	}

	// List & Get on rep2
	time.Sleep(130 * time.Millisecond)
	if listG := doSCIM(h2, http.MethodGet, "/scim/v2/Groups", ""); listG.Code != http.StatusOK {
		t.Fatalf("GET /scim/v2/Groups on rep2: %d", listG.Code)
	}
	if getG := doSCIM(h2, http.MethodGet, "/scim/v2/Groups/"+grp.ID, ""); getG.Code != http.StatusOK {
		t.Fatalf("GET /scim/v2/Groups/<id> on rep2: %d", getG.Code)
	}

	// PUT replace group on rep2
	putG := doSCIM(h2, http.MethodPut, "/scim/v2/Groups/"+grp.ID, `{"displayName":"payments-scim","members":[{"value":"usr-seed"}]}`)
	if putG.Code != http.StatusOK {
		t.Fatalf("PUT /scim/v2/Groups/<id>: %d %s", putG.Code, putG.Body.String())
	}

	// PATCH add + filter-remove + displayName update on rep1
	patchG1 := doSCIM(h1, http.MethodPatch, "/scim/v2/Groups/"+grp.ID,
		`{"Operations":[{"op":"add","path":"members","value":[{"value":"dave@corp.internal"}]},{"op":"remove","path":"members[value eq \"usr-seed\"]"},{"op":"replace","path":"displayName","value":"payments-scim-v2"}]}`)
	if patchG1.Code != http.StatusOK {
		t.Fatalf("PATCH /scim/v2/Groups/<id>: %d %s", patchG1.Code, patchG1.Body.String())
	}
	lastEv := grpEvents[len(grpEvents)-1]
	if lastEv.display != "payments-scim-v2" || len(lastEv.members) != 1 || lastEv.members[0] != "dave@corp.internal" {
		t.Fatalf("unexpected group state after PATCH: %+v", lastEv)
	}

	// PATCH remove all members + map replace
	_ = doSCIM(h1, http.MethodPatch, "/scim/v2/Groups/"+grp.ID, `{"Operations":[{"op":"remove","path":"members"},{"op":"replace","value":{"displayName":"payments-scim-v3","members":[{"value":"eve@corp.internal"}]}}]}`)

	// DELETE group on rep2 -> fires onGroupChange with empty displayName & nil members
	delG := doSCIM(h2, http.MethodDelete, "/scim/v2/Groups/"+grp.ID, "")
	if delG.Code != http.StatusNoContent {
		t.Fatalf("DELETE /scim/v2/Groups/<id>: %d", delG.Code)
	}
	delEv := grpEvents[len(grpEvents)-1]
	if delEv.name != "payments-scim-v3" || delEv.display != "" || delEv.members != nil {
		t.Fatalf("unexpected onGroupChange on delete: %+v", delEv)
	}

	// Error & 404/405 branches
	for _, tc := range []struct {
		method, path, body string
		want               int
	}{
		{http.MethodPost, "/scim/v2/Users", `{bad`, http.StatusBadRequest},
		{http.MethodPut, "/scim/v2/Users", ``, http.StatusMethodNotAllowed},
		{http.MethodGet, "/scim/v2/Users/missing", ``, http.StatusNotFound},
		{http.MethodPut, "/scim/v2/Users/missing", `{"userName":"a@b"}`, http.StatusNotFound},
		{http.MethodPut, "/scim/v2/Users/" + contractor.ID, `{bad`, http.StatusBadRequest},
		{http.MethodPatch, "/scim/v2/Users/missing", `{"Operations":[]}`, http.StatusNotFound},
		{http.MethodPatch, "/scim/v2/Users/" + contractor.ID, `{bad`, http.StatusBadRequest},
		{http.MethodPost, "/scim/v2/Users/" + contractor.ID, ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/scim/v2/Groups", `{bad`, http.StatusBadRequest},
		{http.MethodPut, "/scim/v2/Groups", ``, http.StatusMethodNotAllowed},
		{http.MethodGet, "/scim/v2/Groups/missing", ``, http.StatusNotFound},
		{http.MethodPut, "/scim/v2/Groups/missing", `{"displayName":"g"}`, http.StatusNotFound},
		{http.MethodPut, "/scim/v2/Groups/missing", `{bad`, http.StatusBadRequest},
		{http.MethodPatch, "/scim/v2/Groups/missing", `{"Operations":[]}`, http.StatusNotFound},
		{http.MethodPatch, "/scim/v2/Groups/missing", `{bad`, http.StatusBadRequest},
		{http.MethodPost, "/scim/v2/Groups/missing", ``, http.StatusMethodNotAllowed},
	} {
		w := doSCIM(h1, tc.method, tc.path, tc.body)
		if w.Code != tc.want {
			t.Fatalf("%s %s: expected %d, got %d (%s)", tc.method, tc.path, tc.want, w.Code, w.Body.String())
		}
	}

	_ = rep1.SetPersister(nil)
	corrupt := filepath.Join(t.TempDir(), "corrupt-scim.json")
	_ = os.WriteFile(corrupt, []byte("{bad"), 0o600)
	if err := NewStore("t", nil).SetStateFile(corrupt); err == nil {
		t.Fatal("expected corrupt scim.json error")
	}
}
