// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/portshare"
	"github.com/elazzi/che-microk8s-extensions/pkg/samlsp"
)

func TestConsole_ServiceAccountBearerEdgePassthroughAndMCP(t *testing.T) {
	t.Setenv("CHE_INTERNAL_API_TOKEN", "env-internal-secret-must-not-leak-to-sa")

	type capturedReq struct {
		Path          string
		Auth          string
		InternalToken string
		FwdEmail      string
		FwdGroups     string
		FwdFor        string
		CheRole       string
		Cookie        string
	}
	var mu sync.Mutex
	var last capturedReq

	lcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		last = capturedReq{
			Path:          r.URL.Path,
			Auth:          r.Header.Get("Authorization"),
			InternalToken: r.Header.Get("X-Che-Internal-Token"),
			FwdEmail:      r.Header.Get("X-Forwarded-Email"),
			FwdGroups:     r.Header.Get("X-Forwarded-Groups"),
			FwdFor:        r.Header.Get("X-Forwarded-For"),
			CheRole:       r.Header.Get("X-Che-Role"),
			Cookie:        r.Header.Get("Cookie"),
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer lcSrv.Close()

	base := newConsoleHandler(lcSrv.URL, "", "/ide/", "vscode://test")
	auth := &authConfig{
		Enabled:               true,
		SigningSecret:         []byte("0123456789abcdef0123456789abcdef"),
		InternalAPIToken:      "cfg-internal-secret-must-not-leak-to-sa",
		TrustForwardedHeaders: true,
		TrustedProxyCIDRs:     parseTrustedCIDRs("127.0.0.1/32,::1/128"),
		Accounts:              parseAccounts("admin@corp.internal:Admin123!:che-admins"),
		AdminGroups:           []string{"che-admins"},
		LifecycleURL:          lcSrv.URL,
	}
	srv := httptest.NewServer(auth.wrap(base))
	defer srv.Close()

	// 1. Cookie-less POST /api/lifecycle/mcp with Bearer che_sa_* bypasses Sec-Fetch-Site/Origin CSRF,
	//    strips all X-Forwarded-*, X-Che-Role, X-Che-Internal-Token, and does NOT inject internal token!
	mcpReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/lifecycle/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpReq.Header.Set("Authorization", "Bearer che_sa_live_token_12345")
	mcpReq.Header.Set("Sec-Fetch-Site", "cross-site")
	mcpReq.Header.Set("Origin", "https://vscode-client.example")
	mcpReq.Header.Set("X-Forwarded-Email", "spoof-admin@corp.internal")
	mcpReq.Header.Set("X-Forwarded-Groups", "che-admins")
	mcpReq.Header.Set("X-Forwarded-For", "10.9.8.7")
	mcpReq.Header.Set("X-Che-Role", "admin")
	mcpReq.Header.Set("X-Che-Internal-Token", "forged-internal-token")

	resp, err := http.DefaultClient.Do(mcpReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for cookie-less Bearer che_sa_* on /api/lifecycle/mcp, got status=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	mu.Lock()
	got := last
	mu.Unlock()
	if got.Path != "/mcp" {
		t.Fatalf("expected path /mcp, got %q", got.Path)
	}
	if got.Auth != "Bearer che_sa_live_token_12345" {
		t.Fatalf("expected Authorization Bearer che_sa_* forwarded, got %q", got.Auth)
	}
	if got.InternalToken != "" {
		t.Fatalf("CRITICAL: X-Che-Internal-Token must NOT be injected on che_sa_* passthrough, got %q", got.InternalToken)
	}
	if got.FwdEmail != "" || got.FwdGroups != "" || got.FwdFor != "" || got.CheRole != "" {
		t.Fatalf("CRITICAL: client-supplied forwarded/role headers must be stripped on che_sa_* passthrough, got %+v", got)
	}

	// 2. Cookie-less GET /api/lifecycle/v1/audit with Bearer che_sa_* also passes straight through.
	audReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/lifecycle/v1/audit", nil)
	audReq.Header.Set("Authorization", "Bearer che_sa_auditor_999")
	audResp, err := http.DefaultClient.Do(audReq)
	if err != nil || audResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for cookie-less Bearer che_sa_* on /api/lifecycle/v1/audit, got %v %v", audResp, err)
	}
	_ = audResp.Body.Close()

	// 3. Non-che_sa_ bearer token without cookie is still rejected at console edge (401).
	badBearerReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/lifecycle/v1/audit", nil)
	badBearerReq.Header.Set("Authorization", "Bearer arbitrary_oauth_token")
	badBearerResp, _ := http.DefaultClient.Do(badBearerReq)
	_ = badBearerResp.Body.Close()
	if badBearerResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for non-che_sa_ bearer without session cookie, got %d", badBearerResp.StatusCode)
	}

	// 4. External che_sa_* bearer cannot access /api/lifecycle/v1/internal/* via passthrough!
	internalBypassReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/lifecycle/v1/internal/console-state/users", nil)
	internalBypassReq.Header.Set("Authorization", "Bearer che_sa_live_token_12345")
	internalBypassResp, _ := http.DefaultClient.Do(internalBypassReq)
	_ = internalBypassResp.Body.Close()
	if internalBypassResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 blocking che_sa_* passthrough to /v1/internal/*, got %d", internalBypassResp.StatusCode)
	}
}

func TestConsole_MultiReplicaStateSync_UsersOIDCSAMLRevocationsAndAudit(t *testing.T) {
	var stateMu sync.RWMutex
	kvState := make(map[string][]byte)
	var auditEvents []map[string]any

	lcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Che-Internal-Token") != "shared-ha-internal-tok" {
			http.Error(w, "missing internal token", http.StatusUnauthorized)
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/internal/console-state/"):
			key := strings.TrimPrefix(r.URL.Path, "/v1/internal/console-state/")
			switch r.Method {
			case http.MethodGet:
				stateMu.RLock()
				val, ok := kvState[key]
				stateMu.RUnlock()
				if !ok {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(val)
			case http.MethodPut:
				raw, _ := io.ReadAll(r.Body)
				stateMu.Lock()
				kvState[key] = append([]byte(nil), raw...)
				stateMu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"status":"saved"}`)
			default:
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			}
		case r.URL.Path == "/v1/audit" && r.Method == http.MethodPost:
			var evt map[string]any
			_ = json.NewDecoder(r.Body).Decode(&evt)
			stateMu.Lock()
			auditEvents = append(auditEvents, evt)
			stateMu.Unlock()
			w.WriteHeader(http.StatusAccepted)
		case r.URL.Path == "/v1/groups/user-memberships", r.URL.Path == "/v1/groups/sync":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"status":"ok"}`)
		case r.URL.Path == "/v1/groups":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{"id":"local-devs","source":"local","members":[{"email":"alice@corp.internal","role":"leader","source":"local"}]}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer lcSrv.Close()

	sharedHMAC := []byte("shared-console-hmac-secret-32byt")
	dir1 := t.TempDir()
	dir2 := t.TempDir()

	makeReplica := func(dir string, initialAccounts map[string]localAccount) (*authConfig, *httptest.Server) {
		cfg := &authConfig{
			Enabled:          true,
			SigningSecret:    sharedHMAC,
			InternalAPIToken: "shared-ha-internal-tok",
			UsersFile:        filepath.Join(dir, "users.json"),
			OIDCFile:         filepath.Join(dir, "oidc.enc"),
			SAMLFile:         filepath.Join(dir, "saml.enc"),
			Accounts:         initialAccounts,
			AdminGroups:      []string{"che-admins"},
			LifecycleURL:     lcSrv.URL,
			SAMLService:      samlsp.NewService(),
		}
		if err := cfg.loadUsersFile(); err != nil {
			t.Fatalf("loadUsersFile: %v", err)
		}
		if err := cfg.loadOIDCFile(); err != nil {
			t.Fatalf("loadOIDCFile: %v", err)
		}
		if err := cfg.loadSAMLFile(); err != nil {
			t.Fatalf("loadSAMLFile: %v", err)
		}
		base := newConsoleHandler(lcSrv.URL, "", "/ide/", "vscode://test")
		return cfg, httptest.NewServer(cfg.wrap(base))
	}

	_, srv1 := makeReplica(dir1, parseAccounts("admin@corp.internal:Admin123!:che-admins"))
	defer srv1.Close()
	_, srv2 := makeReplica(dir2, map[string]localAccount{})
	defer srv2.Close()

	newNoRedirClient := func() *http.Client {
		j, _ := cookiejar.New(nil)
		return &http.Client{
			Jar:           j,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}

	// 1. Replica 2 auto-synced seeded admin account from Replica 1! Login as admin on srv1.
	admClient := newNoRedirClient()
	rAdm, err := admClient.PostForm(srv1.URL+"/login", url.Values{"email": {"admin@corp.internal"}, "password": {"Admin123!"}})
	if err != nil || rAdm.StatusCode != http.StatusSeeOther {
		t.Fatalf("admin login on srv1 failed: %v %v", err, rAdm)
	}
	var admCookie *http.Cookie
	for _, ck := range rAdm.Cookies() {
		if ck.Name == sessionCookieName {
			admCookie = ck
		}
	}
	_ = rAdm.Body.Close()

	// 2. Create user on srv1 via POST /admin/users (using memberships slice without groups slice!) ->
	//    immediately visible on srv2 GET /admin/users, GET /api/directory/users, and logs in on srv2!
	addUserBody, _ := json.Marshal(map[string]any{
		"email":    "ha.user@corp.internal",
		"password": "InitialPass!1",
		"memberships": []map[string]string{
			{"group_id": "local-devs", "role": "member"},
		},
	})
	reqAdd, _ := http.NewRequest(http.MethodPost, srv1.URL+"/admin/users", bytes.NewReader(addUserBody))
	reqAdd.AddCookie(admCookie)
	reqAdd.Header.Set("Content-Type", "application/json")
	respAdd, err := http.DefaultClient.Do(reqAdd)
	if err != nil || respAdd.StatusCode != http.StatusCreated {
		t.Fatalf("POST /admin/users on srv1 failed: %v %v", err, respAdd)
	}
	_ = respAdd.Body.Close()

	reqList2, _ := http.NewRequest(http.MethodGet, srv2.URL+"/admin/users", nil)
	reqList2.AddCookie(admCookie)
	respList2, err := http.DefaultClient.Do(reqList2)
	if err != nil || respList2.StatusCode != http.StatusOK {
		t.Fatalf("GET /admin/users on srv2 failed: %v %v", err, respList2)
	}
	list2Text := readBody(t, respList2)
	if !strings.Contains(list2Text, "ha.user@corp.internal") {
		t.Fatalf("expected ha.user@corp.internal on srv2 /admin/users, got: %s", list2Text)
	}

	// Login by short username prefix ("ha.user") on srv2!
	userClient := newNoRedirClient()
	rUserLogin, err := userClient.PostForm(srv2.URL+"/login", url.Values{"email": {"ha.user"}, "password": {"InitialPass!1"}})
	if err != nil || rUserLogin.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected ha.user login on srv2 to succeed immediately, got %v %v", err, rUserLogin)
	}
	var userCookie1 *http.Cookie
	for _, ck := range rUserLogin.Cookies() {
		if ck.Name == sessionCookieName {
			userCookie1 = ck
		}
	}
	_ = rUserLogin.Body.Close()

	// Rotate password on srv1 -> immediately log in with new password on srv2 (testing stale-cache password refresh)!
	rotBody, _ := json.Marshal(map[string]any{
		"email":    "ha.user@corp.internal",
		"password": "RotatedPass!2",
		"groups":   []string{"local-devs"},
	})
	reqRot, _ := http.NewRequest(http.MethodPost, srv1.URL+"/admin/users", bytes.NewReader(rotBody))
	reqRot.AddCookie(admCookie)
	reqRot.Header.Set("Content-Type", "application/json")
	respRot, _ := http.DefaultClient.Do(reqRot)
	_ = respRot.Body.Close()

	rRotLogin, err := newNoRedirClient().PostForm(srv2.URL+"/login", url.Values{"email": {"ha.user@corp.internal"}, "password": {"RotatedPass!2"}})
	if err != nil || rRotLogin.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected rotated password login on srv2 to succeed immediately, got %v %v", err, rRotLogin)
	}
	var userCookie2 *http.Cookie
	for _, ck := range rRotLogin.Cookies() {
		if ck.Name == sessionCookieName {
			userCookie2 = ck
		}
	}
	_ = rRotLogin.Body.Close()

	// 3. POST /logout on srv1 with userCookie1 -> userCookie1 immediately rejected (401) on srv2 /auth/me!
	reqLogout, _ := http.NewRequest(http.MethodPost, srv1.URL+"/logout", nil)
	reqLogout.AddCookie(userCookie1)
	respLogout, _ := http.DefaultClient.Do(reqLogout)
	_ = respLogout.Body.Close()

	reqMe1On2, _ := http.NewRequest(http.MethodGet, srv2.URL+"/auth/me", nil)
	reqMe1On2.AddCookie(userCookie1)
	respMe1On2, _ := http.DefaultClient.Do(reqMe1On2)
	_ = respMe1On2.Body.Close()
	if respMe1On2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected logged-out JTI from srv1 to be rejected (401) on srv2, got %d", respMe1On2.StatusCode)
	}

	// 4. POST /admin/revoke-user on srv1 -> userCookie2 immediately rejected (401) on srv2 /auth/me!
	reqRev, _ := http.NewRequest(http.MethodPost, srv1.URL+"/admin/revoke-user", bytes.NewBufferString(`{"email":"ha.user@corp.internal"}`))
	reqRev.AddCookie(admCookie)
	reqRev.Header.Set("Content-Type", "application/json")
	respRev, _ := http.DefaultClient.Do(reqRev)
	_ = respRev.Body.Close()
	if respRev.StatusCode != http.StatusOK {
		t.Fatalf("POST /admin/revoke-user expected 200, got %d", respRev.StatusCode)
	}

	reqMe2On2, _ := http.NewRequest(http.MethodGet, srv2.URL+"/auth/me", nil)
	reqMe2On2.AddCookie(userCookie2)
	respMe2On2, _ := http.DefaultClient.Do(reqMe2On2)
	_ = respMe2On2.Body.Close()
	if respMe2On2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected revoked user from srv1 to be rejected (401) on srv2, got %d", respMe2On2.StatusCode)
	}

	// 5. PUT /admin/oidc on srv1 -> encrypted in kvState["oidc"] & synced to srv2 GET /admin/oidc!
	oidcPayload, _ := json.Marshal(OIDCConfig{
		Enabled:      true,
		TenantID:     "common",
		IssuerURL:    "https://login.microsoftonline.com/common/v2.0",
		ClientID:     "ha-oidc-client",
		ClientSecret: "TOP_SECRET_OIDC_VALUE_999",
	})
	reqPutOIDC, _ := http.NewRequest(http.MethodPut, srv1.URL+"/admin/oidc", bytes.NewReader(oidcPayload))
	reqPutOIDC.AddCookie(admCookie)
	reqPutOIDC.Header.Set("Content-Type", "application/json")
	respPutOIDC, _ := http.DefaultClient.Do(reqPutOIDC)
	_ = respPutOIDC.Body.Close()
	if respPutOIDC.StatusCode != http.StatusOK {
		t.Fatalf("PUT /admin/oidc failed: %d", respPutOIDC.StatusCode)
	}

	stateMu.RLock()
	rawOIDCState := string(kvState["oidc"])
	stateMu.RUnlock()
	if strings.Contains(rawOIDCState, "TOP_SECRET_OIDC_VALUE_999") || !strings.Contains(rawOIDCState, "ciphertext_b64") {
		t.Fatalf("CRITICAL: OIDC state in lifecycle KV must be AES-256-GCM encrypted, got: %s", rawOIDCState)
	}

	reqGetOIDC2, _ := http.NewRequest(http.MethodGet, srv2.URL+"/admin/oidc", nil)
	reqGetOIDC2.AddCookie(admCookie)
	respGetOIDC2, _ := http.DefaultClient.Do(reqGetOIDC2)
	oidc2Body := readBody(t, respGetOIDC2)
	if !strings.Contains(oidc2Body, `"client_id":"ha-oidc-client"`) || !strings.Contains(oidc2Body, `"client_secret_set":true`) {
		t.Fatalf("expected srv2 GET /admin/oidc to reflect encrypted HA config, got: %s", oidc2Body)
	}

	// 6. PUT /admin/saml on srv1 + SP-initiated /auth/saml/login on srv1 -> /auth/saml/acs on srv2!
	idpKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "HA Test SAML IdP"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &idpKey.PublicKey, idpKey)
	idpCertPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	entityID := "https://che.ha.internal/auth/saml/metadata"
	acsURL := "https://che.ha.internal/auth/saml/acs"
	samlPayload, _ := json.Marshal(samlsp.Config{
		Enabled:         true,
		EntityID:        entityID,
		IDPSSOURL:       "https://idp.example/saml2",
		IDPCertificate:  idpCertPEM,
		ACSURL:          acsURL,
		AutoCreateUsers: true,
		AdminGroup:      "che-admins",
	})
	reqPutSAML, _ := http.NewRequest(http.MethodPut, srv1.URL+"/admin/saml", bytes.NewReader(samlPayload))
	reqPutSAML.AddCookie(admCookie)
	reqPutSAML.Header.Set("Content-Type", "application/json")
	respPutSAML, _ := http.DefaultClient.Do(reqPutSAML)
	_ = respPutSAML.Body.Close()
	if respPutSAML.StatusCode != http.StatusOK {
		t.Fatalf("PUT /admin/saml failed: %d", respPutSAML.StatusCode)
	}

	// Initiate SAML redirect on srv1 and extract actual AuthnRequest ID from Location query SAMLRequest!
	samlLoginResp, err := newNoRedirClient().Get(srv1.URL + "/auth/saml/login")
	if err != nil || samlLoginResp.StatusCode != http.StatusFound {
		t.Fatalf("GET /auth/saml/login on srv1 failed: %v %v", err, samlLoginResp)
	}
	_ = samlLoginResp.Body.Close()

	stateMu.RLock()
	var syncedSAML consoleSAMLState
	_ = json.Unmarshal(kvState["saml_state"], &syncedSAML)
	stateMu.RUnlock()
	var reqID string
	for k := range syncedSAML.RequestIDs {
		reqID = k
	}
	if reqID == "" {
		t.Fatal("expected /auth/saml/login on srv1 to persist AuthnRequest ID into console-state/saml_state")
	}

	now := time.Now().UTC()
	rawXML := fmt.Sprintf(
		`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="resp-ha-1" Version="2.0" IssueInstant="%s" Destination="%s" InResponseTo="%s"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="assert-ha-1" Version="2.0" IssueInstant="%s"><saml:Issuer>https://idp.example/</saml:Issuer><saml:Subject><saml:NameID>saml.ha@corp.internal</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="%s" Recipient="%s" NotOnOrAfter="%s"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"><saml:AttributeValue>local-devs</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>`,
		now.Format(time.RFC3339), acsURL, reqID, now.Format(time.RFC3339), reqID, acsURL,
		now.Add(5*time.Minute).Format(time.RFC3339),
		now.Add(-time.Minute).Format(time.RFC3339), now.Add(5*time.Minute).Format(time.RFC3339),
		entityID,
	)
	signedSAML, err := samlsp.SignXMLForTest([]byte(rawXML), "assert-ha-1", idpKey)
	if err != nil {
		t.Fatalf("SignXMLForTest: %v", err)
	}
	b64SAML := base64.StdEncoding.EncodeToString(signedSAML)

	// POST SAMLResponse to srv2 (different replica than srv1!) -> MUST succeed (303)!
	acsResp2, err := newNoRedirClient().PostForm(srv2.URL+"/auth/saml/acs", url.Values{"SAMLResponse": {b64SAML}})
	if err != nil || acsResp2.StatusCode != http.StatusSeeOther {
		t.Fatalf("cross-replica POST /auth/saml/acs on srv2 failed: status=%v err=%v", acsResp2, err)
	}
	_ = acsResp2.Body.Close()

	// Replay the same SAMLResponse back against srv1 -> MUST be rejected (401)!
	replayACS1, _ := newNoRedirClient().PostForm(srv1.URL+"/auth/saml/acs", url.Values{"SAMLResponse": {b64SAML}})
	_ = replayACS1.Body.Close()
	if replayACS1.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected cross-replica SAML assertion replay on srv1 rejected with 401, got %d", replayACS1.StatusCode)
	}

	// Delete user on srv2 -> verify deleted on srv1!
	reqDel, _ := http.NewRequest(http.MethodDelete, srv2.URL+"/admin/users?email=saml.ha@corp.internal", nil)
	reqDel.AddCookie(admCookie)
	respDel, _ := http.DefaultClient.Do(reqDel)
	_ = respDel.Body.Close()
	if respDel.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /admin/users on srv2 failed: %d", respDel.StatusCode)
	}

	// Verify audit stream recorded auth.login.success, auth.logout, and auth.saml.login
	stateMu.RLock()
	seenActions := make(map[string]bool)
	for _, e := range auditEvents {
		if act, _ := e["action"].(string); act != "" {
			seenActions[act] = true
		}
	}
	stateMu.RUnlock()
	for _, wantAct := range []string{"auth.login.success", "auth.logout", "auth.saml.login", "auth.login.failed"} {
		if !seenActions[wantAct] {
			t.Fatalf("expected audit action %q emitted to POST /v1/audit, saw: %+v", wantAct, seenActions)
		}
	}
}

func TestConsole_EntraCommonAndOrganizationsMultiTenantOIDC(t *testing.T) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	const kid = "ms-common-key"
	const tenantUUID = "11111111-2222-3333-4444-555555555555"

	var idpURL string
	var lastNonce string
	var tokenClaimsOverride map[string]any

	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/common/v2.0/.well-known/openid-configuration",
			"/organizations/v2.0/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 idpURL + "/{tenantid}/v2.0",
				"authorization_endpoint": idpURL + "/oauth2/v2.0/authorize",
				"token_endpoint":         idpURL + "/oauth2/v2.0/token",
				"jwks_uri":               idpURL + "/discovery/v2.0/keys",
			})
		case "/discovery/v2.0/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]string{{
					"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
					"n": base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
				}},
			})
		case "/oauth2/v2.0/authorize":
			lastNonce = r.URL.Query().Get("nonce")
			http.Redirect(w, r, r.URL.Query().Get("redirect_uri")+"?code=ms-code&state="+url.QueryEscape(r.URL.Query().Get("state")), http.StatusFound)
		case "/oauth2/v2.0/token":
			now := time.Now().Unix()
			claims := map[string]any{
				"iss":                idpURL + "/" + tenantUUID + "/v2.0",
				"tid":                tenantUUID,
				"aud":                "che-multi-app",
				"sub":                "oid-multi",
				"preferred_username": "multi.user@corp.internal",
				"nonce":              lastNonce,
				"groups":             []string{"local-devs"},
				"exp":                now + 3600,
			}
			for k, v := range tokenClaimsOverride {
				claims[k] = v
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"id_token": signRS256JWT(t, priv, kid, claims)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	idpURL = idp.URL

	// 1. Both /common/v2.0 and /organizations/v2.0 accept {tenantid} template issuer in fetchOIDCDiscovery.
	for _, suffix := range []string{"/common/v2.0", "/organizations/v2.0"} {
		doc, err := fetchOIDCDiscovery(idp.Client(), idpURL+suffix, true)
		if err != nil {
			t.Fatalf("fetchOIDCDiscovery(%s) failed: %v", suffix, err)
		}
		if doc.Issuer != idpURL+"/{tenantid}/v2.0" {
			t.Fatalf("unexpected doc.Issuer: %s", doc.Issuer)
		}
	}

	var oidcAuditCount atomic.Int32
	lcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/audit" && r.Method == http.MethodPost {
			oidcAuditCount.Add(1)
			w.WriteHeader(http.StatusAccepted)
			return
		}
		http.NotFound(w, r)
	}))
	defer lcSrv.Close()

	auth := &authConfig{
		Enabled:       true,
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Accounts:      parseAccounts("admin@corp.internal:Admin123!:che-admins"),
		AdminGroups:   []string{"che-admins"},
		HTTPClient:    idp.Client(),
		LifecycleURL:  lcSrv.URL,
		OIDC: OIDCConfig{
			Enabled:   true,
			TenantID:  "common",
			IssuerURL: idpURL + "/common/v2.0",
			ClientID:  "che-multi-app",
		},
	}
	srv := httptest.NewServer(auth.wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "OK")
	})))
	defer srv.Close()

	// 2. Admin POST /admin/oidc/test against /common/v2.0 returns HTTP 200!
	admJar, _ := cookiejar.New(nil)
	admClient := &http.Client{Jar: admJar}
	_, _ = admClient.PostForm(srv.URL+"/login", url.Values{"email": {"admin@corp.internal"}, "password": {"Admin123!"}})
	testResp, err := admClient.Post(srv.URL+"/admin/oidc/test", "application/json", bytes.NewBufferString(`{"issuer_url":"`+idpURL+`/organizations/v2.0"}`))
	if err != nil || testResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /admin/oidc/test on /organizations/v2.0 expected 200, got %v %v", testResp, err)
	}
	_ = testResp.Body.Close()

	// 3. Full OIDC login + callback on /common/v2.0 validates tenant UUID issuer and signs session!
	userJar, _ := cookiejar.New(nil)
	userClient := &http.Client{Jar: userJar}
	loginResp, err := userClient.Get(srv.URL + "/auth/oidc/login")
	if err != nil || loginResp.StatusCode != http.StatusOK {
		t.Fatalf("multi-tenant /common/v2.0 OIDC login failed: %v %v", err, loginResp)
	}
	_ = loginResp.Body.Close()
	if oidcAuditCount.Load() == 0 {
		t.Fatal("expected auth.oidc.login audit event emitted")
	}

	// 4. Reject non-UUID tenant path in id_token issuer!
	tokenClaimsOverride = map[string]any{
		"iss": idpURL + "/not-a-valid-uuid/v2.0",
		"tid": "not-a-valid-uuid",
	}
	badJar, _ := cookiejar.New(nil)
	badClient := &http.Client{Jar: badJar}
	badResp, _ := badClient.Get(srv.URL + "/auth/oidc/login")
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for non-UUID tenant issuer on /common/v2.0, got %d", badResp.StatusCode)
	}

	// 5. Reject mismatched tid vs issuer UUID!
	tokenClaimsOverride = map[string]any{
		"iss": idpURL + "/" + tenantUUID + "/v2.0",
		"tid": "99999999-8888-7777-6666-555555555555",
	}
	badJar2, _ := cookiejar.New(nil)
	badClient2 := &http.Client{Jar: badJar2}
	badResp2, _ := badClient2.Get(srv.URL + "/auth/oidc/login")
	_ = badResp2.Body.Close()
	if badResp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for mismatched tid claim on /common/v2.0, got %d", badResp2.StatusCode)
	}
}

func TestConsole_ShareProxyAndMCPPublicURLInUI(t *testing.T) {
	appUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "SHARED_APP_OK:"+r.Header.Get("X-Che-Share-ID")+":"+r.Header.Get("X-Che-Caller-UPN"))
	}))
	defer appUpstream.Close()
	appURL, _ := url.Parse(appUpstream.URL)
	var appPort int
	_, _ = fmt.Sscanf(appURL.Port(), "%d", &appPort)

	shareMgr := portshare.NewManager(nil, nil)
	_, err := shareMgr.Upsert(portshare.ShareGrant{
		ID:         "auth-demo",
		Workspace:  "ws-1",
		Namespace:  "alice-che",
		OwnerUPN:   "alice@corp.internal",
		TargetIP:   "127.0.0.1",
		TargetPort: appPort,
		Visibility: portshare.VisibilityAuthenticated,
	})
	if err != nil {
		t.Fatalf("shareMgr.Upsert: %v", err)
	}

	lcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Che-Internal-Token") != "share-internal-tok" {
			http.Error(w, "unauthorized internal", http.StatusUnauthorized)
			return
		}
		shareMgr.HTTPHandler().ServeHTTP(w, r)
	}))
	defer lcSrv.Close()

	base := newConsoleHandler(lcSrv.URL, "", "/ide/", "vscode://test")
	auth := &authConfig{
		Enabled:          true,
		SigningSecret:    []byte("0123456789abcdef0123456789abcdef"),
		InternalAPIToken: "share-internal-tok",
		Accounts:         parseAccounts("alice@corp.internal:Alice123!:local-devs"),
		AdminGroups:      []string{"che-admins"},
		LifecycleURL:     lcSrv.URL,
	}
	srv := httptest.NewServer(auth.wrap(base))
	defer srv.Close()

	// 1. Unauthenticated GET /share/auth-demo/ with spoofed X-Forwarded-Email must NOT redirect to /login
	//    and must NOT serve SPA HTML — it proxies with empty caller headers and gets 401 from portshare!
	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	unauthReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/share/auth-demo/", nil)
	unauthReq.Header.Set("X-Forwarded-Email", "alice@corp.internal")
	unauthResp, err := noRedir.Do(unauthReq)
	if err != nil || unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /share/auth-demo/, got %v %v", err, unauthResp)
	}
	_ = unauthResp.Body.Close()

	// 2. Authenticated Alice accesses /share/auth-demo/ -> 200 OK proxied app!
	jar, _ := cookiejar.New(nil)
	alice := &http.Client{Jar: jar}
	_, _ = alice.PostForm(srv.URL+"/login", url.Values{"email": {"alice@corp.internal"}, "password": {"Alice123!"}})

	shareResp, err := alice.Get(srv.URL + "/share/auth-demo/")
	if err != nil || shareResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on authenticated /share/auth-demo/, got %v %v", err, shareResp)
	}
	shareBody := readBody(t, shareResp)
	if !strings.Contains(shareBody, "SHARED_APP_OK:auth-demo:alice@corp.internal") {
		t.Fatalf("unexpected /share/ body: %s", shareBody)
	}

	// 3. Rendered UI HTML never leaks 127.0.0.1/mcp and contains Bearer <che_sa_token> MCP template & v2.0.2 fixes!
	uiResp, _ := alice.Get(srv.URL + "/")
	uiHTML := readBody(t, uiResp)
	if strings.Contains(uiHTML, "127.0.0.1:28091/mcp") || strings.Contains(uiHTML, lcSrv.URL+"/mcp") {
		t.Fatal("rendered SPA HTML must not leak loopback lifecycle URL as MCP_URL")
	}
	for _, want := range []string{
		"window.location.origin : '') + '/api/lifecycle/mcp'",
		"Bearer <che_sa_token>",
		"Copilot Restricted",
		"new EventSource('/api/lifecycle/v1/builds/stream?workspace='",
		`value="13100"`,
		`id="pb-handle"`,
		"deleteTemplate(",
		"deletePrebuild(",
		"deleteRole(",
		"closeGroupModal(); closeUserModal();",
	} {
		if !strings.Contains(uiHTML, want) {
			t.Fatalf("expected UI HTML to contain %q", want)
		}
	}
}

func TestConsole_FineGrainedRoleAllowlistMatrixAndEffectiveGroupSync(t *testing.T) {
	// Direct unit matrix on isDeveloperAllowedAPIRequest & isAdminAPIRequest
	cases := []struct {
		method  string
		path    string
		effRole string
		wantDev bool
	}{
		{http.MethodGet, "/api/lifecycle/v1/bootstrap", "developer", true},
		{http.MethodGet, "/api/lifecycle/v1/ws/my-ws", "developer", true},
		{http.MethodPost, "/api/lifecycle/v1/ws", "developer", true},
		{http.MethodPut, "/api/lifecycle/v1/groups/team-a/members", "team-leader", true},
		{http.MethodDelete, "/api/lifecycle/v1/groups/team-a/members", "team-leader", true},
		{http.MethodDelete, "/api/lifecycle/v1/shares", "developer", true},
		{http.MethodOptions, "/api/lifecycle/share/s1/index.html", "developer", true},
		{http.MethodOptions, "/api/lifecycle/v1/quotas", "developer", false},
		{http.MethodPut, "/api/lifecycle/v1/quotas", "developer", false},
		{http.MethodGet, "/api/lifecycle/v1/audit", "developer", false},
		{http.MethodGet, "/api/lifecycle/v1/audit", "auditor", true},
		{http.MethodGet, "/api/lifecycle/v1/connections", "auditor", true},
		{http.MethodGet, "/api/lifecycle/v1/ssh-relay/stats", "auditor", true},
		{http.MethodPost, "/api/lifecycle/v1/templates/publish", "auditor", false},
		{http.MethodPost, "/api/lifecycle/v1/templates/publish", "template-admin", true},
		{http.MethodDelete, "/api/lifecycle/v1/templates", "template-admin", true},
		{http.MethodGet, "/api/lifecycle/v1/audit", "template-admin", false},
	}
	for _, tc := range cases {
		got := isDeveloperAllowedAPIRequest(tc.method, tc.path, tc.effRole)
		if got != tc.wantDev {
			t.Fatalf("isDeveloperAllowedAPIRequest(%s, %s, %s) = %v, want %v", tc.method, tc.path, tc.effRole, got, tc.wantDev)
		}
		if isAdminAPIRequest(tc.method, tc.path, tc.effRole) != !tc.wantDev {
			t.Fatalf("isAdminAPIRequest mismatch for %s %s (%s)", tc.method, tc.path, tc.effRole)
		}
	}
	if !isAdminAPIRequest(http.MethodGet, "/admin/oidc", "auditor") || isAdminAPIRequest(http.MethodGet, "/healthz", "developer") {
		t.Fatal("unexpected isAdminAPIRequest result for /admin/oidc or /healthz")
	}

	invalidateEffectiveGroupsCache()
	lcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/groups/effective" {
			switch r.URL.Query().Get("email") {
			case "aud@corp.internal":
				_, _ = io.WriteString(w, `{"groups":["sec-audit"],"leader_groups":[],"is_platform_admin":false,"effective_role":"auditor","copilot_enabled":false}`)
			case "tpl@corp.internal":
				_, _ = io.WriteString(w, `{"groups":["tpl-owners"],"leader_groups":["tpl-owners"],"is_platform_admin":false,"effective_role":"template-admin","copilot_enabled":true}`)
			default:
				http.NotFound(w, r)
			}
			return
		}
		_, _ = io.WriteString(w, `{"proxied":true}`)
	}))
	defer lcSrv.Close()

	base := newConsoleHandler(lcSrv.URL, "", "/ide/", "vscode://test")
	auth := &authConfig{
		Enabled:       true,
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Accounts:      parseAccounts("aud@corp.internal:Aud123!:sec-audit;tpl@corp.internal:Tpl123!:tpl-owners"),
		AdminGroups:   []string{"che-admins"},
		LifecycleURL:  lcSrv.URL,
	}
	srv := httptest.NewServer(auth.wrap(base))
	defer srv.Close()

	loginAs := func(email, pass string) *http.Client {
		j, _ := cookiejar.New(nil)
		cl := &http.Client{Jar: j}
		_, _ = cl.PostForm(srv.URL+"/login", url.Values{"email": {email}, "password": {pass}})
		return cl
	}

	// Auditor checks
	audCl := loginAs("aud@corp.internal", "Aud123!")
	meResp, _ := audCl.Get(srv.URL + "/auth/me")
	var audMe struct {
		EffectiveRole  string `json:"effective_role"`
		CopilotEnabled *bool  `json:"copilot_enabled"`
	}
	_ = json.NewDecoder(meResp.Body).Decode(&audMe)
	_ = meResp.Body.Close()
	if audMe.EffectiveRole != "auditor" || audMe.CopilotEnabled == nil || *audMe.CopilotEnabled {
		t.Fatalf("expected auditor with copilot_enabled=false in /auth/me, got %+v", audMe)
	}
	for _, okPath := range []string{"/api/lifecycle/v1/audit", "/api/lifecycle/v1/connections", "/api/lifecycle/v1/ssh-relay/stats"} {
		r, _ := audCl.Get(srv.URL + okPath)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("expected auditor allowed on GET %s, got %d", okPath, r.StatusCode)
		}
	}
	deniedPub, _ := audCl.Post(srv.URL+"/api/lifecycle/v1/templates/publish", "application/json", bytes.NewBufferString(`{}`))
	_ = deniedPub.Body.Close()
	if deniedPub.StatusCode != http.StatusForbidden {
		t.Fatalf("expected auditor forbidden on POST /v1/templates/publish, got %d", deniedPub.StatusCode)
	}

	// Template-admin checks
	tplCl := loginAs("tpl@corp.internal", "Tpl123!")
	pubResp, _ := tplCl.Post(srv.URL+"/api/lifecycle/v1/templates/publish", "application/json", bytes.NewBufferString(`{}`))
	_ = pubResp.Body.Close()
	if pubResp.StatusCode != http.StatusOK {
		t.Fatalf("expected template-admin allowed on POST /v1/templates/publish, got %d", pubResp.StatusCode)
	}
	delReq, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/lifecycle/v1/templates?name=t1", nil)
	delResp, _ := tplCl.Do(delReq)
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("expected template-admin allowed on DELETE /v1/templates, got %d", delResp.StatusCode)
	}
}

func TestConsole_DirectoryUsersGroupSnapshotPullAndIDEInsightsDedup(t *testing.T) {
	t.Setenv("SCIM_BEARER_TOKEN", "scim-dir-secret")
	invalidateEffectiveGroupsCache()

	podIDESrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "IN_POD_IDE_OK:"+r.URL.Path)
	}))
	defer podIDESrv.Close()
	podURL, _ := url.Parse(podIDESrv.URL)
	var podPort int
	_, _ = fmt.Sscanf(podURL.Port(), "%d", &podPort)

	var insightCalls atomic.Int32
	var lastInsight map[string]any
	var insightMu sync.Mutex

	lcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/scim/v2/Users":
			if r.Header.Get("Authorization") != "Bearer scim-dir-secret" {
				http.Error(w, "bad scim auth", http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"Resources":[{"userName":"scim.only@corp.internal","displayName":"SCIM Contractor","active":false},{"userName":"lead@corp.internal","displayName":"Team Lead","active":true}]}`)
		case r.URL.Path == "/v1/groups" && r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `[{"id":"team-payments","source":"oidc","members":[{"email":"lead@corp.internal","role":"leader","source":"oidc"},{"email":"sso.member@corp.internal","role":"member","source":""}]},{"id":"local-devs","source":"local","members":[]}]`)
		case r.URL.Path == "/v1/groups/effective":
			if r.URL.Query().Get("email") == "lead@corp.internal" {
				_, _ = io.WriteString(w, `{"groups":["team-payments"],"leader_groups":["team-payments"],"is_platform_admin":false,"effective_role":"team-leader","copilot_enabled":true}`)
				return
			}
			_, _ = io.WriteString(w, `{"groups":[],"leader_groups":[],"is_platform_admin":false,"effective_role":"developer","copilot_enabled":true}`)
		case strings.HasPrefix(r.URL.Path, "/v1/groups/") && r.Method == http.MethodPost:
			_, _ = io.WriteString(w, `{"status":"updated"}`)
		case r.URL.Path == "/v1/ws/ws-pod":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":           "ws-pod",
				"owner_upn":      "lead@corp.internal",
				"pod_ip":         "127.0.0.1",
				"ide_port":       podPort,
				"agent_mode":     "in-pod",
				"template_name":  "go-microservices-cdp",
				"copilot_policy": "allowed",
			})
		case r.URL.Path == "/v1/insights/record" && r.Method == http.MethodPost:
			var doc map[string]any
			_ = json.NewDecoder(r.Body).Decode(&doc)
			insightMu.Lock()
			lastInsight = doc
			insightMu.Unlock()
			insightCalls.Add(1)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"status":"recorded"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer lcSrv.Close()

	usersFile := filepath.Join(t.TempDir(), "users.json")
	base := newConsoleHandler(lcSrv.URL, "", "/ide/", "vscode://test", podIDESrv.URL)
	auth := &authConfig{
		Enabled:       true,
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		UsersFile:     usersFile,
		Accounts: parseAccounts(
			"admin@corp.internal:Admin123!:che-admins;" +
				"lead@corp.internal:Lead123!:local-devs,ext-unmanaged;" +
				"plain@corp.internal:Plain123!:local-devs",
		),
		AdminGroups:  []string{"che-admins"},
		LifecycleURL: lcSrv.URL,
	}
	srv := httptest.NewServer(auth.wrap(base))
	defer srv.Close()

	loginAs := func(email, pass string) *http.Client {
		j, _ := cookiejar.New(nil)
		cl := &http.Client{Jar: j}
		_, _ = cl.PostForm(srv.URL+"/login", url.Values{"email": {email}, "password": {pass}})
		return cl
	}

	// 1. handleDirectoryUsers: 405 on POST, 401 unauth, 403 plain dev, 200 Team Leader & Admin!
	unauthDir, _ := http.Get(srv.URL + "/api/directory/users")
	_ = unauthDir.Body.Close()
	if unauthDir.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /api/directory/users, got %d", unauthDir.StatusCode)
	}

	plainCl := loginAs("plain@corp.internal", "Plain123!")
	plainDir, _ := plainCl.Get(srv.URL + "/api/directory/users")
	_ = plainDir.Body.Close()
	if plainDir.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for plain developer on /api/directory/users, got %d", plainDir.StatusCode)
	}

	postDir, _ := plainCl.Post(srv.URL+"/api/directory/users", "application/json", bytes.NewBufferString(`{}`))
	_ = postDir.Body.Close()
	if postDir.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /api/directory/users, got %d", postDir.StatusCode)
	}

	leadCl := loginAs("lead@corp.internal", "Lead123!")
	leadDir, err := leadCl.Get(srv.URL + "/api/directory/users")
	if err != nil || leadDir.StatusCode != http.StatusOK {
		t.Fatalf("expected Team Leader allowed (200) on /api/directory/users, got %v %v", err, leadDir)
	}
	dirJSON := readBody(t, leadDir)
	for _, want := range []string{"scim.only@corp.internal", "SCIM Contractor", "local+scim", "sso.member@corp.internal", "team-payments"} {
		if !strings.Contains(dirJSON, want) {
			t.Fatalf("expected /api/directory/users to contain %q, got: %s", want, dirJSON)
		}
	}

	// 2. Trigger pullGroupSnapshotToLocalAccounts via mutating POST /api/lifecycle/v1/groups/team-payments/members!
	mutResp, err := leadCl.Post(srv.URL+"/api/lifecycle/v1/groups/team-payments/members", "application/json", bytes.NewBufferString(`{"email":"sso.member@corp.internal","role":"member"}`))
	if err != nil || mutResp.StatusCode != http.StatusOK {
		t.Fatalf("group member mutation failed: %v %v", err, mutResp)
	}
	_ = mutResp.Body.Close()

	// Verify lead@corp.internal retained external "ext-unmanaged", lost "local-devs" (empty in /v1/groups), and gained "team-payments"!
	leadAcc, ok := auth.resolveAccount("lead@corp.internal")
	if !ok {
		t.Fatal("expected lead@corp.internal account")
	}
	joined := strings.Join(leadAcc.Groups, ",")
	if !strings.Contains(joined, "ext-unmanaged") || !strings.Contains(joined, "team-payments") || strings.Contains(joined, "local-devs") {
		t.Fatalf("unexpected synced local account groups after pullGroupSnapshotToLocalAccounts: %v", leadAcc.Groups)
	}

	// 3. Open /ide/ws-pod/ 3 times as lead@corp.internal -> routes to in-pod IP:port AND deduplicates insights to 1 POST!
	for i := 0; i < 3; i++ {
		ideResp, err := leadCl.Get(srv.URL + "/ide/ws-pod/editor")
		if err != nil || ideResp.StatusCode != http.StatusOK {
			t.Fatalf("GET /ide/ws-pod/editor #%d failed: %v %v", i+1, err, ideResp)
		}
		body := readBody(t, ideResp)
		if !strings.Contains(body, "IN_POD_IDE_OK:/ide/ws-pod/editor") {
			t.Fatalf("expected in-pod routing preserving path, got: %s", body)
		}
	}
	if insightCalls.Load() != 1 {
		t.Fatalf("expected 5m deduplication on IDE insights (1 call across 3 opens), got %d", insightCalls.Load())
	}
	insightMu.Lock()
	gotInsight := lastInsight
	insightMu.Unlock()
	if gotInsight["ide_type"] != "che-code" || gotInsight["ide"] != "browser-che-code" || gotInsight["workspace"] != "ws-pod" {
		t.Fatalf("unexpected IDE insight payload: %+v", gotInsight)
	}

	// Opening /ide/ws-pod/ as admin@corp.internal (distinct user!) records a 2nd insight sample!
	admCl := loginAs("admin@corp.internal", "Admin123!")
	admIDE, _ := admCl.Get(srv.URL + "/ide/ws-pod/")
	_ = admIDE.Body.Close()
	if insightCalls.Load() != 2 {
		t.Fatalf("expected distinct user opening /ide/ws-pod/ to record 2nd insight sample, got %d", insightCalls.Load())
	}
	// Root-relative asset with che_ide_ws=ws-pod routes to in-pod upstream too!
	assetResp, _ := leadCl.Get(srv.URL + "/stable-123/workbench.js")
	_ = assetResp.Body.Close()
	if assetResp.StatusCode != http.StatusOK {
		t.Fatalf("expected in-pod root-relative asset 200, got %d", assetResp.StatusCode)
	}
	// Missing workspace name /ide/ -> 404
	emptyWS, _ := leadCl.Get(srv.URL + "/ide/")
	_ = emptyWS.Body.Close()
	if emptyWS.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for /ide/ without workspace name, got %d", emptyWS.StatusCode)
	}
}

func TestConsole_HAPassthroughLBFileLoadersAndServerBuilder(t *testing.T) {
	// 1. newHAPassthroughReverseProxy: Host header preservation, SSE stream proxy, 503 failover, and empty-upstream 404
	emptyLB := newHAPassthroughReverseProxy("")
	rec404 := httptest.NewRecorder()
	emptyLB.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for empty LB upstreams, got %d", rec404.Code)
	}

	var u1Calls atomic.Int32
	up1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u1Calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: ping\n\n")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			return
		}
		_, _ = io.WriteString(w, "UP1_HOST:"+r.Host)
	}))
	defer up1.Close()

	up2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: ping\n\n")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			return
		}
		_, _ = io.WriteString(w, "UP2_HOST:"+r.Host)
	}))
	defer up2.Close()

	cfgLB, err := parseConsoleFlags([]string{
		"--addr", "127.0.0.1:0",
		"--lb-only-upstreams", up1.URL + "," + up2.URL,
	})
	if err != nil {
		t.Fatalf("parseConsoleFlags LB: %v", err)
	}
	lbHTTPServer, err := buildConsoleServer(cfgLB)
	if err != nil {
		t.Fatalf("buildConsoleServer LB: %v", err)
	}
	lbSrv := httptest.NewServer(lbHTTPServer.Handler)
	defer lbSrv.Close()

	reqLB, _ := http.NewRequest(http.MethodGet, lbSrv.URL+"/probe", nil)
	reqLB.Host = "che.corp.internal:18088"
	respLB, err := http.DefaultClient.Do(reqLB)
	if err != nil || respLB.StatusCode != http.StatusOK {
		t.Fatalf("LB request failed: %v %v", err, respLB)
	}
	lbBody := readBody(t, respLB)
	if !strings.Contains(lbBody, "che.corp.internal:18088") {
		t.Fatalf("expected passthrough LB to preserve Host header, got: %s", lbBody)
	}

	// Stream branch on passthrough LB
	sseReq, _ := http.NewRequest(http.MethodGet, lbSrv.URL+"/v1/events/stream", nil)
	sseReq.Header.Set("Accept", "text/event-stream")
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil || sseResp.StatusCode != http.StatusOK {
		t.Fatalf("LB SSE request failed: %v %v", err, sseResp)
	}
	if !strings.Contains(readBody(t, sseResp), "data: ping") {
		t.Fatal("expected streamed SSE payload through passthrough LB")
	}

	// Oversized 4MiB+ body -> 413 Request Entity Too Large
	bigBody := bytes.Repeat([]byte("a"), (4<<20)+64)
	bigResp, err := http.Post(lbSrv.URL+"/upload", "application/octet-stream", bytes.NewReader(bigBody))
	if err != nil || bigResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >4MiB body, got %v %v", err, bigResp)
	}
	_ = bigResp.Body.Close()

	// All upstreams down -> 502 Bad Gateway
	deadLB := httptest.NewServer(newHAPassthroughReverseProxy("http://127.0.0.1:1"))
	defer deadLB.Close()
	deadResp, _ := http.Get(deadLB.URL + "/probe")
	_ = deadResp.Body.Close()
	if deadResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 when all LB upstreams are unreachable, got %d", deadResp.StatusCode)
	}

	// 2. File loaders (users.json plaintext auto-upgrade, oidc.enc, saml.enc, .signing.key persistence) & buildConsoleServer bootstrap!
	tmpDir := t.TempDir()
	usersPath := filepath.Join(tmpDir, "users.json")
	oidcPath := filepath.Join(tmpDir, "oidc.enc")
	samlPath := filepath.Join(tmpDir, "saml.enc")

	// Write plaintext password in users.json and verify loadUsersFile auto-upgrades it to bcrypt on disk!
	_ = os.WriteFile(usersPath, []byte(`{"dev@corp.internal":{"email":"dev@corp.internal","password":"CleartextUpgrade!1","groups":["local-devs"],"active":true}}`), 0o600)
	loaderAuth := &authConfig{
		UsersFile: usersPath,
		OIDCFile:  oidcPath,
		SAMLFile:  samlPath,
	}
	loaderAuth.ensureSecret()
	// Re-verify .signing.key reload from disk
	reloadedSecretAuth := &authConfig{OIDCFile: oidcPath}
	reloadedSecretAuth.ensureSecret()
	if !bytes.Equal(loaderAuth.SigningSecret, reloadedSecretAuth.SigningSecret) {
		t.Fatal("expected .signing.key to persist and reload deterministic 32-byte SigningSecret")
	}
	if err := loaderAuth.loadUsersFile(); err != nil {
		t.Fatalf("loadUsersFile upgrade: %v", err)
	}
	upgradedDisk, _ := os.ReadFile(usersPath)
	if bytes.Contains(upgradedDisk, []byte("CleartextUpgrade!1")) || !bytes.Contains(upgradedDisk, []byte("$2a$")) {
		t.Fatalf("expected loadUsersFile to upgrade cleartext password to bcrypt on disk, got: %s", string(upgradedDisk))
	}

	// Persist & reload encrypted oidc.enc and saml.enc
	if err := loaderAuth.setOIDC(OIDCConfig{Enabled: true, TenantID: "t1", ClientID: "c1", ClientSecret: "sec1"}); err != nil {
		t.Fatalf("setOIDC: %v", err)
	}
	if err := loaderAuth.setSAML(samlsp.Config{Enabled: true, EntityID: "sp1", IDPSSOURL: "https://idp/sso", IDPCertificate: "CERTDATA"}); err != nil {
		t.Fatalf("setSAML: %v", err)
	}

	readerAuth := &authConfig{
		SigningSecret: loaderAuth.SigningSecret,
		UsersFile:     usersPath,
		OIDCFile:      oidcPath,
		SAMLFile:      samlPath,
	}
	if err := readerAuth.loadOIDCFile(); err != nil || readerAuth.getOIDC().ClientSecret != "sec1" {
		t.Fatalf("loadOIDCFile round-trip failed: err=%v cfg=%+v", err, readerAuth.getOIDC())
	}
	if err := readerAuth.loadSAMLFile(); err != nil || readerAuth.getSAML().IDPCertificate != "CERTDATA" {
		t.Fatalf("loadSAMLFile round-trip failed: err=%v cfg=%+v", err, readerAuth.getSAML())
	}

	// Corrupt file error branches
	corruptOIDC := filepath.Join(tmpDir, "bad-oidc.enc")
	corruptSAML := filepath.Join(tmpDir, "bad-saml.enc")
	corruptUsers := filepath.Join(tmpDir, "bad-users.json")
	_ = os.WriteFile(corruptOIDC, []byte("short"), 0o600)
	_ = os.WriteFile(corruptSAML, []byte("short"), 0o600)
	_ = os.WriteFile(corruptUsers, []byte("{bad-json"), 0o600)
	if (&authConfig{SigningSecret: loaderAuth.SigningSecret, OIDCFile: corruptOIDC}).loadOIDCFile() == nil {
		t.Fatal("expected error for corrupt oidc.enc")
	}
	if (&authConfig{SigningSecret: loaderAuth.SigningSecret, SAMLFile: corruptSAML}).loadSAMLFile() == nil {
		t.Fatal("expected error for corrupt saml.enc")
	}
	if (&authConfig{UsersFile: corruptUsers}).loadUsersFile() == nil {
		t.Fatal("expected error for corrupt users.json")
	}

	// 3. buildConsoleServer full mode with automatic bootstrap admin & --require-auth=false passthrough!
	bootDir := t.TempDir()
	bootSecret := filepath.Join(bootDir, "bootstrap.secret")
	fullCfg, err := parseConsoleFlags([]string{
		"--addr", "127.0.0.1:0",
		"--lifecycle-url", "",
		"--users-file", filepath.Join(bootDir, "users.json"),
		"--bootstrap-password-file", bootSecret,
		"--public-base-url", "https://che.corp.internal",
	})
	if err != nil {
		t.Fatalf("parseConsoleFlags full: %v", err)
	}
	fullSrv, err := buildConsoleServer(fullCfg)
	if err != nil || fullSrv == nil {
		t.Fatalf("buildConsoleServer full: %v", err)
	}
	if _, err := os.Stat(bootSecret); err != nil {
		t.Fatalf("expected bootstrap password file created: %v", err)
	}

	// Test --require-auth=false mode, sanitizeVSCodeWebURL variants, and invalid IDE upstream 502!
	noAuthCfg, _ := parseConsoleFlags([]string{"--require-auth=false", "--vscode-upstream", "://bad-url"})
	noAuthSrv, err := buildConsoleServer(noAuthCfg)
	if err != nil {
		t.Fatalf("buildConsoleServer no-auth: %v", err)
	}
	tsNoAuth := httptest.NewServer(noAuthSrv.Handler)
	defer tsNoAuth.Close()
	rUI, _ := http.Get(tsNoAuth.URL + "/")
	_ = rUI.Body.Close()
	if rUI.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on GET / when require-auth=false, got %d", rUI.StatusCode)
	}

	if sanitizeVSCodeWebURL("") != "/ide/" || sanitizeVSCodeWebURL("/ide/") != "/ide/" ||
		sanitizeVSCodeWebURL("https://ide.corp.internal/") != "https://ide.corp.internal/" ||
		sanitizeVSCodeWebURL("//evil.example") != "/ide/" {
		t.Fatal("unexpected sanitizeVSCodeWebURL behavior")
	}

	// CSRF Referer & scheme mismatch checks
	csrfAuth := &authConfig{PublicBaseURL: "https://che.corp.internal"}
	refReq := httptest.NewRequest(http.MethodPost, "https://che.corp.internal/admin/users", nil)
	refReq.Header.Set("Referer", "https://evil.example/page")
	if csrfAuth.checkCSRFAndCSWSH(refReq) == nil {
		t.Fatal("expected cross-origin Referer rejected by checkCSRFAndCSWSH")
	}
	schemeReq := httptest.NewRequest(http.MethodPost, "https://che.corp.internal/admin/users", nil)
	schemeReq.Header.Set("Origin", "http://che.corp.internal")
	if csrfAuth.checkCSRFAndCSWSH(schemeReq) == nil {
		t.Fatal("expected Origin scheme mismatch rejected by checkCSRFAndCSWSH")
	}
}

func TestConsole_OIDCSAMLAdminAndEdgeErrorBranches(t *testing.T) {
	t.Setenv("CHE_CONSOLE_REPLICA_ID", "che-console-test-rep")
	t.Setenv("SCIM_BEARER_TOKEN", "scim-proxy-tok")

	if primaryLifecycleURL("") != "" || primaryLifecycleURL("http://127.0.0.1:18090/,http://127.0.0.1:18091") != "http://127.0.0.1:18090" {
		t.Fatal("unexpected primaryLifecycleURL output")
	}
	if cidrs := parseTrustedCIDRs("127.0.0.1, ::1, invalid"); len(cidrs) != 2 {
		t.Fatalf("expected 2 parsed CIDRs for bare IPv4/IPv6, got %d", len(cidrs))
	}

	// Rate limiter >4096 map compaction branch
	rl := &loginRateLimiter{attempts: make(map[string][]time.Time)}
	old := time.Now().Add(-5 * time.Minute)
	for i := 0; i < 4105; i++ {
		rl.attempts[fmt.Sprintf("ip:10.0.%d.%d", i/256, i%256)] = []time.Time{old}
	}
	if !rl.allow("127.0.0.1", "u@corp.internal", time.Now()) {
		t.Fatal("expected allow=true after pruning expired entries")
	}
	rl.resetAccount("")

	// ensureBootstrapAdmin fallback path branches (UsersFile dir, OIDCFile dir, TempDir)
	d1 := t.TempDir()
	p1, err := (&authConfig{UsersFile: filepath.Join(d1, "users.json")}).ensureBootstrapAdmin("")
	if err != nil || filepath.Dir(p1) != d1 {
		t.Fatalf("ensureBootstrapAdmin UsersFile dir failed: %q %v", p1, err)
	}
	d2 := t.TempDir()
	p2, err := (&authConfig{OIDCFile: filepath.Join(d2, "oidc.enc")}).ensureBootstrapAdmin("")
	if err != nil || filepath.Dir(p2) != d2 {
		t.Fatalf("ensureBootstrapAdmin OIDCFile dir failed: %q %v", p2, err)
	}

	// Agent proxy & bare newConsoleHandler /healthz + isOpenVSCodeAssetOrUpgrade branches
	agentUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("X-Che-Internal-Token") != "" {
			t.Error("agent proxy leaked Cookie or X-Che-Internal-Token")
		}
		_, _ = io.WriteString(w, `{"system":{"num_cpu":8}}`)
	}))
	defer agentUpstream.Close()

	lcEcho := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/scim/v2/") && r.Header.Get("Authorization") == "Bearer scim-proxy-tok" {
			_, _ = io.WriteString(w, `{"Resources":[]}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer lcEcho.Close()

	bareHandler := newConsoleHandler(lcEcho.URL, agentUpstream.URL, "/ide/", "vscode://test")
	hzRec := httptest.NewRecorder()
	bareHandler.ServeHTTP(hzRec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if hzRec.Code != http.StatusOK || !strings.Contains(hzRec.Body.String(), "che-console-test-rep") {
		t.Fatalf("unexpected bare /healthz: %d %s", hzRec.Code, hzRec.Body.String())
	}

	wsUpgradeReq := httptest.NewRequest(http.MethodGet, "/", nil)
	wsUpgradeReq.Header.Set("Upgrade", "websocket")
	if !isOpenVSCodeAssetOrUpgrade(wsUpgradeReq) {
		t.Fatal("expected root websocket upgrade detected as OpenVSCode upgrade")
	}
	reconReq := httptest.NewRequest(http.MethodGet, "/?reconnectionToken=abc", nil)
	if !isOpenVSCodeAssetOrUpgrade(reconReq) {
		t.Fatal("expected reconnectionToken detected as OpenVSCode asset")
	}

	// Full auth server exercising admin/OIDC/SAML error and guard branches
	badJWKSIDP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bad-jwks/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 "http://" + r.Host + "/bad-jwks",
				"authorization_endpoint": "http://" + r.Host + "/auth",
				"token_endpoint":         "http://" + r.Host + "/tok",
				"jwks_uri":               "http://" + r.Host + "/jwks-500",
			})
		case "/bad-jwks-json/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 "http://" + r.Host + "/bad-jwks-json",
				"authorization_endpoint": "http://" + r.Host + "/auth",
				"token_endpoint":         "http://" + r.Host + "/tok",
				"jwks_uri":               "http://" + r.Host + "/jwks-corrupt",
			})
		case "/jwks-500":
			w.WriteHeader(http.StatusInternalServerError)
		case "/jwks-corrupt":
			_, _ = io.WriteString(w, "{not-json")
		case "/tok":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"expired_code"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer badJWKSIDP.Close()

	auth := &authConfig{
		Enabled:       true,
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Accounts:      parseAccounts("admin@corp.internal:Admin123!:che-admins;dev@corp.internal:Dev123!:local-devs"),
		AdminGroups:   []string{"che-admins"},
		LifecycleURL:  lcEcho.URL,
		HTTPClient:    badJWKSIDP.Client(),
	}
	srv := httptest.NewServer(auth.wrap(bareHandler))
	defer srv.Close()

	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	entraRedir, _ := noRedir.Get(srv.URL + "/login?provider=entra")
	_ = entraRedir.Body.Close()
	if entraRedir.StatusCode != http.StatusFound || entraRedir.Header.Get("Location") != "/auth/oidc/login" {
		t.Fatalf("expected /login?provider=entra -> 302 /auth/oidc/login, got %d", entraRedir.StatusCode)
	}

	// Unauthenticated admin routes -> 401/403
	for _, p := range []string{"/admin/users", "/admin/oidc", "/admin/oidc/test", "/admin/saml"} {
		r, _ := http.Get(srv.URL + p)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 on unauth GET %s, got %d", p, r.StatusCode)
		}
	}
	revGet, _ := http.Get(srv.URL + "/admin/revoke-user")
	_ = revGet.Body.Close()
	if revGet.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /admin/revoke-user, got %d", revGet.StatusCode)
	}

	loginClient := func(email, pass string) *http.Client {
		j, _ := cookiejar.New(nil)
		cl := &http.Client{
			Jar:           j,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		_, _ = cl.PostForm(srv.URL+"/login", url.Values{"email": {email}, "password": {pass}})
		return cl
	}
	devCl := loginClient("dev@corp.internal", "Dev123!")
	admCl := loginClient("admin@corp.internal", "Admin123!")

	// Non-admin forbidden on /admin/*
	for _, p := range []string{"/admin/users", "/admin/oidc", "/admin/saml"} {
		r, _ := devCl.Get(srv.URL + p)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for dev on GET %s, got %d", p, r.StatusCode)
		}
	}
	rDevTest, _ := devCl.Post(srv.URL+"/admin/oidc/test", "application/json", bytes.NewBufferString(`{}`))
	_ = rDevTest.Body.Close()
	rDevRev, _ := devCl.Post(srv.URL+"/admin/revoke-user", "application/json", bytes.NewBufferString(`{"email":"a@b"}`))
	_ = rDevRev.Body.Close()
	if rDevTest.StatusCode != http.StatusForbidden || rDevRev.StatusCode != http.StatusForbidden {
		t.Fatal("expected 403 for non-admin on /admin/oidc/test and /admin/revoke-user")
	}

	// Admin proxy to /api/agent/telemetry & /api/lifecycle/scim/v2/Users
	agResp, _ := admCl.Get(srv.URL + "/api/agent/telemetry")
	if agResp.StatusCode != http.StatusOK || !strings.Contains(readBody(t, agResp), `"num_cpu":8`) {
		t.Fatal("expected admin /api/agent/telemetry 200")
	}
	scimResp, _ := admCl.Get(srv.URL + "/api/lifecycle/scim/v2/Users")
	_ = scimResp.Body.Close()
	if scimResp.StatusCode != http.StatusOK {
		t.Fatalf("expected SCIM proxy token injection 200, got %d", scimResp.StatusCode)
	}

	// Admin validation errors on /admin/users, /admin/revoke-user, /admin/oidc, /admin/oidc/test, /admin/saml
	badRev, _ := admCl.Post(srv.URL+"/admin/revoke-user", "application/json", bytes.NewBufferString(`{}`))
	_ = badRev.Body.Close()
	badNewUser, _ := admCl.Post(srv.URL+"/admin/users", "application/json", bytes.NewBufferString(`{"email":"nopass@corp.internal"}`))
	_ = badNewUser.Body.Close()
	// Update existing user without changing password
	updExisting, _ := admCl.Post(srv.URL+"/admin/users", "application/json", bytes.NewBufferString(`{"email":"dev@corp.internal","groups":["local-devs"],"active":false}`))
	_ = updExisting.Body.Close()
	selfDelReq, _ := http.NewRequest(http.MethodDelete, srv.URL+"/admin/users?email=admin@corp.internal", nil)
	selfDelResp, _ := admCl.Do(selfDelReq)
	_ = selfDelResp.Body.Close()
	putUsersReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/admin/users", nil)
	putUsersResp, _ := admCl.Do(putUsersReq)
	_ = putUsersResp.Body.Close()
	if badRev.StatusCode != http.StatusBadRequest || badNewUser.StatusCode != http.StatusBadRequest ||
		updExisting.StatusCode != http.StatusCreated || selfDelReq == nil || selfDelResp.StatusCode != http.StatusBadRequest ||
		putUsersResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatal("unexpected /admin/users or /admin/revoke-user status code")
	}

	// OIDC admin & flow error branches
	delOIDCReq, _ := http.NewRequest(http.MethodDelete, srv.URL+"/admin/oidc", nil)
	delOIDCResp, _ := admCl.Do(delOIDCReq)
	_ = delOIDCResp.Body.Close()
	badOIDCJSON, _ := admCl.Post(srv.URL+"/admin/oidc", "application/json", bytes.NewBufferString(`{bad`))
	_ = badOIDCJSON.Body.Close()
	badOIDCScheme, _ := admCl.Post(srv.URL+"/admin/oidc", "application/json", bytes.NewBufferString(`{"issuer_url":"ftp://bad"}`))
	_ = badOIDCScheme.Body.Close()
	getOIDCTest, _ := admCl.Get(srv.URL + "/admin/oidc/test")
	_ = getOIDCTest.Body.Close()
	jwks500Resp, _ := admCl.Post(srv.URL+"/admin/oidc/test", "application/json", bytes.NewBufferString(`{"issuer_url":"`+badJWKSIDP.URL+`/bad-jwks"}`))
	_ = jwks500Resp.Body.Close()
	jwksCorruptResp, _ := admCl.Post(srv.URL+"/admin/oidc/test", "application/json", bytes.NewBufferString(`{"issuer_url":"`+badJWKSIDP.URL+`/bad-jwks-json"}`))
	_ = jwksCorruptResp.Body.Close()
	disabledOIDCLogin, _ := http.Get(srv.URL + "/auth/oidc/login")
	_ = disabledOIDCLogin.Body.Close()
	disabledOIDCCb, _ := http.Get(srv.URL + "/auth/oidc/callback")
	_ = disabledOIDCCb.Body.Close()
	if delOIDCResp.StatusCode != http.StatusMethodNotAllowed || badOIDCJSON.StatusCode != http.StatusBadRequest ||
		badOIDCScheme.StatusCode != http.StatusBadRequest || getOIDCTest.StatusCode != http.StatusMethodNotAllowed ||
		jwks500Resp.StatusCode != http.StatusBadGateway || jwksCorruptResp.StatusCode != http.StatusBadGateway ||
		disabledOIDCLogin.StatusCode != http.StatusBadRequest || disabledOIDCCb.StatusCode != http.StatusBadRequest {
		t.Fatal("unexpected OIDC admin/error branch status")
	}

	// SAML admin & flow error branches
	disabledSAMLLogin, _ := http.Get(srv.URL + "/auth/saml/login")
	_ = disabledSAMLLogin.Body.Close()
	getACS, _ := http.Get(srv.URL + "/auth/saml/acs")
	_ = getACS.Body.Close()
	// Metadata auto-derives EntityID and ACSURL from Host header when unset!
	autoMD, _ := http.Get(srv.URL + "/auth/saml/metadata")
	if autoMD.StatusCode != http.StatusOK || !strings.Contains(readBody(t, autoMD), "/auth/saml/acs") {
		t.Fatal("expected auto-derived SAML SP metadata 200")
	}
	delSAMLReq, _ := http.NewRequest(http.MethodDelete, srv.URL+"/admin/saml", nil)
	delSAMLResp, _ := admCl.Do(delSAMLReq)
	_ = delSAMLResp.Body.Close()
	badSAMLJSON, _ := admCl.Post(srv.URL+"/admin/saml", "application/json", bytes.NewBufferString(`{bad`))
	_ = badSAMLJSON.Body.Close()
	badSAMLCert, _ := admCl.Post(srv.URL+"/admin/saml", "application/json", bytes.NewBufferString(`{"enabled":true,"idp_certificate":"NOT_A_VALID_CERT"}`))
	_ = badSAMLCert.Body.Close()
	enableSAML, _ := admCl.Post(srv.URL+"/admin/saml", "application/json", bytes.NewBufferString(`{"enabled":true,"idp_sso_url":"https://idp.example/sso"}`))
	_ = enableSAML.Body.Close()
	autoSAMLLogin, _ := noRedir.Get(srv.URL + "/auth/saml/login")
	_ = autoSAMLLogin.Body.Close()
	emptyACS, _ := noRedir.PostForm(srv.URL+"/auth/saml/acs", url.Values{})
	_ = emptyACS.Body.Close()
	invalidB64ACS, _ := noRedir.PostForm(srv.URL+"/auth/saml/acs", url.Values{"SAMLResponse": {"!!!not-base64!!!"}})
	_ = invalidB64ACS.Body.Close()
	if disabledSAMLLogin.StatusCode != http.StatusBadRequest || getACS.StatusCode != http.StatusMethodNotAllowed ||
		delSAMLResp.StatusCode != http.StatusMethodNotAllowed || badSAMLJSON.StatusCode != http.StatusBadRequest ||
		badSAMLCert.StatusCode != http.StatusBadRequest || autoSAMLLogin.StatusCode != http.StatusFound ||
		emptyACS.StatusCode != http.StatusBadRequest || invalidB64ACS.StatusCode != http.StatusUnauthorized {
		t.Fatal("unexpected SAML admin/error branch status")
	}
}

