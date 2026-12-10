// SPDX-License-Identifier: EPL-2.0

package portshare

import (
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
