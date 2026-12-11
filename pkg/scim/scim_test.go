// SPDX-License-Identifier: EPL-2.0

package scim

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
}
