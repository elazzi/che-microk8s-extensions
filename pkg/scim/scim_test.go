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
