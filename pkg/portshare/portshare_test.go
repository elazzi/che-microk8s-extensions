// SPDX-License-Identifier: EPL-2.0

package portshare

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"
)

func TestPortShare_OwnerGroupAuthenticatedACLsAndReverseProxy(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "APP_OK path=%s caller=%s", r.URL.Path, r.Header.Get("X-Che-Caller-UPN"))
	}))
	defer upstream.Close()

	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse upstream url: %v", err)
	}
	port, _ := strconv.Atoi(u.Port())

	mgr := NewManager(nil, func() time.Time { return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC) })
	_, err = mgr.Upsert(ShareGrant{
		ID:                 "app-team",
		Workspace:          "ws-java",
		Namespace:          "alice-che",
		OwnerUPN:           "alice@corp.example",
		TargetIP:           u.Hostname(),
		TargetPort:         port,
		Visibility:         VisibilityGroup,
		AllowedEntraGroups: []string{"grp-backend"},
	})
	if err != nil {
		t.Fatalf("upsert group share: %v", err)
	}

	_, err = mgr.Upsert(ShareGrant{
		ID:         "app-private",
		Workspace:  "ws-java",
		Namespace:  "alice-che",
		OwnerUPN:   "alice@corp.example",
		TargetIP:   u.Hostname(),
		TargetPort: port,
		Visibility: VisibilityOwner,
	})
	if err != nil {
		t.Fatalf("upsert owner share: %v", err)
	}

	srv := httptest.NewServer(mgr.HTTPHandler())
	defer srv.Close()

	// 1. Unauthenticated caller -> 401
	resp, err := http.Get(srv.URL + "/share/app-team/hello")
	if err != nil {
		t.Fatalf("get unauth: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated caller, got %d", resp.StatusCode)
	}

	// 2. Non-member on group share -> 403
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/share/app-team/hello", nil)
	req.Header.Set("X-Forwarded-Email", "bob@corp.example")
	req.Header.Set("X-Forwarded-Groups", "grp-frontend")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("get non-member: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-member, got %d", resp.StatusCode)
	}

	// 3. Entra group member on group share -> 200 proxied
	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/share/app-team/api/v1", nil)
	req.Header.Set("X-Forwarded-Email", "carol@corp.example")
	req.Header.Set("X-Forwarded-Groups", "grp-backend,grp-all")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("get group member: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "APP_OK path=/api/v1 caller=carol@corp.example" {
		t.Fatalf("unexpected proxied response: status=%d body=%q", resp.StatusCode, string(body))
	}

	// 4. Owner-only share rejects other users -> 403, allows owner -> 200
	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/share/app-private/", nil)
	req.Header.Set("X-Forwarded-Email", "carol@corp.example")
	resp, _ = http.DefaultClient.Do(req)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-owner on private share, got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/share/app-private/ping", nil)
	req.Header.Set("X-Forwarded-Email", "alice@corp.example")
	resp, _ = http.DefaultClient.Do(req)
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "APP_OK path=/ping caller=alice@corp.example" {
		t.Fatalf("unexpected owner response: status=%d body=%q", resp.StatusCode, string(body))
	}
}

func TestPortShare_BlocksIMDSControlPlaneLoopbackSSRFAndCrossUserIDOR(t *testing.T) {
	mgr := NewManager(nil, nil)

	// 1. Direct Upsert to Cloud IMDS (169.254.169.254) and control-plane loopback (18090 / 8090) MUST fail!
	for _, tc := range []struct {
		ip   string
		port int
	}{
		{"169.254.169.254", 80},
		{"fe80::1", 80},
		{"fd00:ec2::254", 80},
		{"0.0.0.0", 8080},
		{"127.0.0.1", 18090},
		{"127.0.0.1", 8090},
		{"127.0.0.1", 18088},
	} {
		if _, err := mgr.Upsert(ShareGrant{
			ID: "ssrf", Workspace: "ws-1", OwnerUPN: "alice@corp.example",
			TargetIP: tc.ip, TargetPort: tc.port, Visibility: VisibilityOwner,
		}); err == nil {
			t.Fatalf("CRITICAL SSRF: expected %s:%d blocked in portshare.Upsert", tc.ip, tc.port)
		}
	}

	// 2. Wire authoritative workspace resolver: non-owner Bob cannot share Alice's workspace,
	//    and client-supplied TargetIP/OwnerUPN are overridden by workspace metadata!
	mgr.SetWorkspaceResolver(func(workspace string) (string, string, bool) {
		if workspace == "ws-alice" {
			return "alice@corp.example", "10.220.42.15", true
		}
		return "", "", false
	})
	srv := httptest.NewServer(mgr.HTTPHandler())
	defer srv.Close()

	// Bob tries to create a share for ws-alice -> 403 Forbidden
	bobCreate, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/shares", bytes.NewBufferString(`{"id":"s1","workspace":"ws-alice","target_ip":"169.254.169.254","target_port":3000}`))
	bobCreate.Header.Set("X-Forwarded-Email", "bob@corp.example")
	bobResp, _ := http.DefaultClient.Do(bobCreate)
	bobResp.Body.Close()
	if bobResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected Bob blocked (403) from sharing Alice's workspace, got %d", bobResp.StatusCode)
	}

	// Alice creates share s1 trying to smuggle target_ip=169.254.169.254 -> bound safely to 10.220.42.15!
	aliceCreate, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/shares", bytes.NewBufferString(`{"id":"s1","workspace":"ws-alice","owner_upn":"spoofed@corp.example","target_ip":"169.254.169.254","target_port":3000}`))
	aliceCreate.Header.Set("X-Forwarded-Email", "alice@corp.example")
	aliceResp, err := http.DefaultClient.Do(aliceCreate)
	if err != nil || aliceResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected Alice share creation to succeed (201), got %v %v", err, aliceResp)
	}
	var saved ShareGrant
	_ = json.NewDecoder(aliceResp.Body).Decode(&saved)
	aliceResp.Body.Close()
	if saved.TargetIP != "10.220.42.15" || saved.OwnerUPN != "alice@corp.example" {
		t.Fatalf("expected TargetIP/OwnerUPN bound to resolved workspace, got %+v", saved)
	}

	// Bob tries to delete Alice's share s1 -> 403 Forbidden!
	bobDel, _ := http.NewRequest(http.MethodDelete, srv.URL+"/v1/shares?id=s1", nil)
	bobDel.Header.Set("X-Forwarded-Email", "bob@corp.example")
	bobDelResp, _ := http.DefaultClient.Do(bobDel)
	bobDelResp.Body.Close()
	if bobDelResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected Bob blocked (403) from deleting Alice's share, got %d", bobDelResp.StatusCode)
	}
}
