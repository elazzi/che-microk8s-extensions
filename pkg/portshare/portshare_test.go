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
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
	"github.com/elazzi/che-microk8s-extensions/pkg/store"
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

func TestPortShare_MultiReplicaHASyncGetServeShareAndEdgeCases(t *testing.T) {
	var seenCookies []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, ck := range r.Cookies() {
			seenCookies = append(seenCookies, ck.Name)
		}
		fmt.Fprintf(w, "PROXIED:%s", r.URL.Path)
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	port, _ := strconv.Atoi(u.Port())

	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	auditLog, _ := audit.NewLogger(audit.Config{RingCapacity: 32})
	haStore, _ := store.NewFileStore("")

	// Seed local shares.json and auto-migrate into HA store
	stateFile := filepath.Join(t.TempDir(), "shares.json")
	seed := NewManager(auditLog, clock)
	_ = seed.SetStateFile(stateFile)
	_, err := seed.Upsert(ShareGrant{
		ID:         "pub-ide",
		Workspace:  "ws-1",
		OwnerUPN:   "alice@corp.example",
		TargetIP:   u.Hostname(),
		TargetPort: port,
		Visibility: VisibilityPublic,
	})
	if err != nil {
		t.Fatalf("seed public share: %v", err)
	}

	rep1 := NewManager(auditLog, clock)
	if err := rep1.SetPersister(haStore); err != nil {
		t.Fatalf("rep1 SetPersister: %v", err)
	}
	if err := rep1.SetStateFile(stateFile); err != nil {
		t.Fatalf("rep1 SetStateFile auto-migrate: %v", err)
	}

	rep2 := NewManager(auditLog, clock)
	if err := rep2.SetPersister(haStore); err != nil {
		t.Fatalf("rep2 SetPersister: %v", err)
	}

	// 1. Get & ServeShare on rep2 immediately see share created on rep1!
	if g, ok := rep2.Get("pub-ide"); !ok || g.ID != "pub-ide" {
		t.Fatalf("expected rep2.Get(pub-ide) to succeed across HA store, got ok=%v g=%+v", ok, g)
	}
	if _, ok := rep2.Get(""); ok {
		t.Fatal("expected empty Get to return false")
	}
	if _, ok := rep2.Get("nonexistent"); ok {
		t.Fatal("expected missing Get to return false")
	}

	// Unauthenticated request to public share without trailing slash + console cookie stripping
	shareReq := httptest.NewRequest(http.MethodGet, "/share/pub-ide", nil)
	shareReq.AddCookie(&http.Cookie{Name: "che_console_session", Value: "secret-jwt"})
	shareReq.AddCookie(&http.Cookie{Name: "app_theme", Value: "dark"})
	shareRec := httptest.NewRecorder()
	rep2.ServeShare(shareRec, shareReq)
	if shareRec.Code != http.StatusOK || shareRec.Body.String() != "PROXIED:/" {
		t.Fatalf("expected 200 PROXIED:/ from rep2.ServeShare, got %d %q", shareRec.Code, shareRec.Body.String())
	}
	if len(seenCookies) != 1 || seenCookies[0] != "app_theme" {
		t.Fatalf("expected che_console_session cookie stripped and app_theme kept, got %v", seenCookies)
	}

	// Authenticated visibility + expired share handling
	_, _ = rep1.Upsert(ShareGrant{
		ID:         "auth-only",
		Workspace:  "ws-1",
		OwnerUPN:   "alice@corp.example",
		TargetIP:   u.Hostname(),
		TargetPort: port,
		Visibility: VisibilityAuthenticated,
	})
	_, _ = rep1.Upsert(ShareGrant{
		ID:         "expired-share",
		Workspace:  "ws-1",
		OwnerUPN:   "alice@corp.example",
		TargetIP:   u.Hostname(),
		TargetPort: port,
		Visibility: VisibilityAuthenticated,
		ExpiresAt:  now.Add(-5 * time.Minute),
	})

	time.Sleep(130 * time.Millisecond)
	callerBob := Identity{UPN: "bob@corp.example", Groups: []string{"devs"}, Role: "user"}
	visibleToBob := rep2.ListForCaller(callerBob)
	if len(visibleToBob) != 2 {
		t.Fatalf("expected 2 non-expired shares visible to Bob on rep2, got %d: %+v", len(visibleToBob), visibleToBob)
	}
	if _, ok := rep2.Get("expired-share"); ok {
		t.Fatal("expected expired share omitted from Get")
	}
	expRec := httptest.NewRecorder()
	expReq := httptest.NewRequest(http.MethodGet, "/share/expired-share/", nil)
	expReq.Header.Set("X-Forwarded-Email", "bob@corp.example")
	rep2.ServeShare(expRec, expReq)
	if expRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for expired share, got %d", expRec.Code)
	}

	// Validation error branches
	for _, bad := range []ShareGrant{
		{ID: "", Workspace: "w", OwnerUPN: "u", TargetIP: "127.0.0.1", TargetPort: port},
		{ID: "bad/id", Workspace: "w", OwnerUPN: "u", TargetIP: "127.0.0.1", TargetPort: port},
		{ID: "s", Workspace: "w", OwnerUPN: "u", TargetIP: "127.0.0.1", TargetPort: 0},
		{ID: "s", Workspace: "w", OwnerUPN: "u", TargetIP: "127.0.0.1", TargetPort: port, Visibility: VisibilityGroup},
		{ID: "s", Workspace: "w", OwnerUPN: "u", TargetIP: "127.0.0.1", TargetPort: port, Visibility: "invalid"},
	} {
		if _, err := rep1.Upsert(bad); err == nil {
			t.Fatalf("expected validation failure for %+v", bad)
		}
	}

	// Cross-replica delete via HTTPHandler + HTTP error branches
	delReq := httptest.NewRequest(http.MethodDelete, "/v1/shares?id=auth-only", nil)
	delReq.Header.Set("X-Forwarded-Email", "alice@corp.example")
	delRec := httptest.NewRecorder()
	rep2.HTTPHandler().ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on owner DELETE /v1/shares, got %d", delRec.Code)
	}
	time.Sleep(130 * time.Millisecond)
	if _, ok := rep1.Get("auth-only"); ok {
		t.Fatal("expected auth-only deleted on rep1 after rep2 delete")
	}

	// Missing share id on /share/, 405 on /v1/shares, 404 on unknown delete
	missRec := httptest.NewRecorder()
	rep1.ServeShare(missRec, httptest.NewRequest(http.MethodGet, "/share/", nil))
	if missRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on /share/ without ID, got %d", missRec.Code)
	}
	mRec := httptest.NewRecorder()
	rep1.HTTPHandler().ServeHTTP(mRec, httptest.NewRequest(http.MethodPut, "/v1/shares", nil))
	if mRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on PUT /v1/shares, got %d", mRec.Code)
	}
	nfDel := httptest.NewRecorder()
	rep1.HTTPHandler().ServeHTTP(nfDel, httptest.NewRequest(http.MethodDelete, "/v1/shares?id=nope", nil))
	if nfDel.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown share delete, got %d", nfDel.Code)
	}

	corrupt := filepath.Join(t.TempDir(), "corrupt-shares.json")
	_ = os.WriteFile(corrupt, []byte("{corrupt"), 0o600)
	if err := NewManager(nil, nil).SetStateFile(corrupt); err == nil {
		t.Fatal("expected corrupt shares.json error")
	}

	// Non-versioned KeyValuePersister fallback, SetOnChange, resolver empty PodIP, and HTTP POST branches
	simpleKV := &simpleShareKV{m: map[string][]byte{}}
	m1 := NewManager(auditLog, clock)
	m1.SetOnChange(func() {})
	_, _ = m1.Upsert(ShareGrant{ID: "kv-1", Workspace: "ws-1", OwnerUPN: "alice@corp.example", TargetIP: "127.0.0.1", TargetPort: 13100})
	if err := m1.SetPersister(simpleKV); err != nil {
		t.Fatalf("simpleKV SetPersister: %v", err)
	}
	if err := m1.SetStateFile(""); err != nil {
		t.Fatalf("empty SetStateFile: %v", err)
	}
	m2 := NewManager(auditLog, clock)
	if err := m2.SetPersister(simpleKV); err != nil {
		t.Fatalf("m2 SetPersister: %v", err)
	}
	_ = m2.SetStateFile(filepath.Join(t.TempDir(), "ignored.json"))
	time.Sleep(130 * time.Millisecond)
	if len(m2.List()) != 1 {
		t.Fatalf("expected 1 share via simpleKV, got %d", len(m2.List()))
	}
	_ = m2.SetPersister(nil)

	// HTTP POST/DELETE branches: bad JSON, overwrite another user's share ID, workspace not found, empty podIP -> 127.0.0.1:13100 vs blocked 13333, no-resolver caller binding
	noRes := NewManager(auditLog, clock)
	hNoRes := noRes.HTTPHandler()
	p1 := httptest.NewRequest(http.MethodPost, "/v1/shares", bytes.NewBufferString(`{"id":"s-own","workspace":"ws-x","target_ip":"127.0.0.1","target_port":13100}`))
	p1.Header.Set("X-Forwarded-User", "alice@corp.example")
	w1 := httptest.NewRecorder()
	hNoRes.ServeHTTP(w1, p1)
	if w1.Code != http.StatusCreated {
		t.Fatalf("expected 201 on no-resolver user share, got %d: %s", w1.Code, w1.Body.String())
	}
	// Bob tries to overwrite s-own -> 403
	pOverwrite := httptest.NewRequest(http.MethodPost, "/v1/shares", bytes.NewBufferString(`{"id":"s-own","workspace":"ws-x","target_ip":"127.0.0.1","target_port":13100}`))
	pOverwrite.Header.Set("X-Forwarded-Email", "bob@corp.example")
	wOw := httptest.NewRecorder()
	hNoRes.ServeHTTP(wOw, pOverwrite)
	if wOw.Code != http.StatusForbidden {
		t.Fatalf("expected 403 overwriting another user's share ID, got %d", wOw.Code)
	}
	// Bad JSON & empty delete ID
	wBad := httptest.NewRecorder()
	hNoRes.ServeHTTP(wBad, httptest.NewRequest(http.MethodPost, "/v1/shares", bytes.NewBufferString(`{bad`)))
	if wBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad JSON, got %d", wBad.Code)
	}
	wEmptyDel := httptest.NewRecorder()
	hNoRes.ServeHTTP(wEmptyDel, httptest.NewRequest(http.MethodDelete, "/v1/shares", nil))
	if wEmptyDel.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on empty delete id, got %d", wEmptyDel.Code)
	}

	// Resolver with empty podIP -> binds 127.0.0.1 (allowed on 13100, blocked 403 on control-plane 13333, 404 on missing ws)
	noRes.SetWorkspaceResolver(func(ws string) (string, string, bool) {
		if ws == "ws-local" {
			return "alice@corp.example", "", true
		}
		return "", "", false
	})
	pNotFound := httptest.NewRequest(http.MethodPost, "/v1/shares", bytes.NewBufferString(`{"id":"s-nf","workspace":"ws-missing","target_port":13100}`))
	pNotFound.Header.Set("X-Forwarded-Email", "alice@corp.example")
	wNF := httptest.NewRecorder()
	hNoRes.ServeHTTP(wNF, pNotFound)
	if wNF.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing workspace, got %d", wNF.Code)
	}
	pBlockedPort := httptest.NewRequest(http.MethodPost, "/v1/shares", bytes.NewBufferString(`{"id":"s-blk","workspace":"ws-local","target_port":13333}`))
	pBlockedPort.Header.Set("X-Forwarded-Email", "alice@corp.example")
	wBlk := httptest.NewRecorder()
	hNoRes.ServeHTTP(wBlk, pBlockedPort)
	if wBlk.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on loopback control-plane port 13333, got %d", wBlk.Code)
	}
}

type simpleShareKV struct {
	m map[string][]byte
}

func (s *simpleShareKV) LoadJSON(key string, dst any) (bool, error) {
	raw, ok := s.m[key]
	if !ok {
		return false, nil
	}
	return true, json.Unmarshal(raw, dst)
}

func (s *simpleShareKV) SaveJSON(key string, val any) error {
	raw, err := json.Marshal(val)
	if err != nil {
		return err
	}
	s.m[key] = raw
	return nil
}

func TestManager_MaxVisibilityCeiling(t *testing.T) {
	m := NewManager(nil, nil)
	m.SetMaxVisibility(VisibilityGroup)
	if got := m.MaxVisibility(); got != VisibilityGroup {
		t.Fatalf("MaxVisibility = %q, want group", got)
	}
	// Public share must be rejected when ceiling is group
	if _, err := m.Upsert(ShareGrant{
		ID:         "s-pub",
		Workspace:  "ws-1",
		OwnerUPN:   "dev@corp.internal",
		TargetIP:   "127.0.0.1",
		TargetPort: 8080,
		Visibility: VisibilityPublic,
	}); err == nil {
		t.Fatal("expected public share rejected above group ceiling")
	}
	// Owner share is allowed under group ceiling
	if _, err := m.Upsert(ShareGrant{
		ID:         "s-own",
		Workspace:  "ws-1",
		OwnerUPN:   "dev@corp.internal",
		TargetIP:   "127.0.0.1",
		TargetPort: 8080,
		Visibility: VisibilityOwner,
	}); err != nil {
		t.Fatalf("owner share under group ceiling failed: %v", err)
	}
}

func TestManager_CASConflictReloadMergeRetry(t *testing.T) {
	st, err := store.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	rep1 := NewManager(nil, nil)
	rep2 := NewManager(nil, nil)
	if err := rep1.SetPersister(st); err != nil {
		t.Fatalf("rep1.SetPersister: %v", err)
	}
	if err := rep2.SetPersister(st); err != nil {
		t.Fatalf("rep2.SetPersister: %v", err)
	}
	if _, err := rep1.Upsert(ShareGrant{ID: "share-a", Workspace: "ws-a", OwnerUPN: "alice@corp.internal", TargetIP: "127.0.0.1", TargetPort: 8080, Visibility: VisibilityOwner}); err != nil {
		t.Fatalf("rep1.Upsert: %v", err)
	}
	// rep2 has stale lastRev=0; CAS must detect conflict, reload share-a, merge share-b, and persist both.
	if _, err := rep2.Upsert(ShareGrant{ID: "share-b", Workspace: "ws-b", OwnerUPN: "bob@corp.internal", TargetIP: "127.0.0.1", TargetPort: 8081, Visibility: VisibilityOwner}); err != nil {
		t.Fatalf("rep2.Upsert: %v", err)
	}
	if _, ok := rep2.Get("share-a"); !ok {
		t.Fatal("CAS conflict lost share-a on rep2")
	}
	if _, ok := rep2.Get("share-b"); !ok {
		t.Fatal("missing share-b on rep2")
	}
	var stored map[string]*ShareGrant
	if _, ok, err := st.LoadVersionedJSON("shares", &stored); err != nil || !ok || len(stored) != 2 {
		t.Fatalf("expected 2 merged shares in store, got len=%d ok=%v err=%v", len(stored), ok, err)
	}
}
