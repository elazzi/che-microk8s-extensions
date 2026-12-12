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
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/groups"
	"github.com/elazzi/che-microk8s-extensions/pkg/samlsp"
)

func TestConsole_FullSAML20MetadataACSAndGroupAutoSync(t *testing.T) {
	// Generate test SAML IdP RSA key & X.509 cert
	idpKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Mock Entra SAML IdP"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &idpKey.PublicKey, idpKey)
	idpCertPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	// Mock lifecycle server hosting pkg/groups
	grpStore := groups.NewStore()
	lcSrv := httptest.NewServer(grpStore.HTTPHandler())
	defer lcSrv.Close()

	samlFile := filepath.Join(t.TempDir(), "saml.enc")
	authCfg := &authConfig{
		Enabled:       true,
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Accounts:      parseAccounts("admin@corp.internal:AdminPass!2026:che-admins"),
		SAMLFile:      samlFile,
		LifecycleURL:  lcSrv.URL,
		AdminGroups:   []string{"che-admins"},
		SAMLService:   samlsp.NewService(),
	}
	consoleSrv := httptest.NewServer(authCfg.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("OK"))
	})))
	defer consoleSrv.Close()

	// 1. Login as Admin and configure SAML 2.0 via PUT /admin/saml
	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Jar: jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.PostForm(consoleSrv.URL+"/login", url.Values{
		"email":    {"admin@corp.internal"},
		"password": {"AdminPass!2026"},
	})
	if err != nil || resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("admin login failed: %v %v", err, resp)
	}
	resp.Body.Close()

	cfgPayload, _ := json.Marshal(samlsp.Config{
		Enabled:         true,
		EntityID:        consoleSrv.URL + "/auth/saml/metadata",
		IDPSSOURL:       "https://login.microsoftonline.com/tenant-1/saml2",
		IDPCertificate:  idpCertPEM,
		ACSURL:          consoleSrv.URL + "/auth/saml/acs",
		GroupAttribute:  "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
		AutoCreateUsers: true,
		AdminGroup:      "che-admins",
	})
	req, _ := http.NewRequest(http.MethodPut, consoleSrv.URL+"/admin/saml", bytes.NewReader(cfgPayload))
	req.Header.Set("Content-Type", "application/json")
	putResp, err := client.Do(req)
	if err != nil || putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /admin/saml failed: %v %v", err, putResp)
	}
	putResp.Body.Close()

	// 2. Verify /login renders SAML 2.0 SSO button and /auth/saml/metadata returns valid XML
	loginPage, _ := http.Get(consoleSrv.URL + "/login")
	var lpBuf bytes.Buffer
	_, _ = lpBuf.ReadFrom(loginPage.Body)
	loginPage.Body.Close()
	if !strings.Contains(lpBuf.String(), "Sign in with SAML 2.0 SSO") {
		t.Fatalf("expected SAML 2.0 SSO button on /login")
	}

	mdResp, err := http.Get(consoleSrv.URL + "/auth/saml/metadata")
	if err != nil || mdResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /auth/saml/metadata failed: %v", err)
	}
	var mdBuf bytes.Buffer
	_, _ = mdBuf.ReadFrom(mdResp.Body)
	mdResp.Body.Close()
	if !strings.Contains(mdBuf.String(), "/auth/saml/acs") {
		t.Fatalf("expected ACS URL in SP metadata")
	}

	// 3. Initiate SAML login to obtain valid InResponseTo request ID via Service
	_, reqID, err := authCfg.SAMLService.CreateRedirectURL(authCfg.getSAML(), "/")
	if err != nil {
		t.Fatalf("CreateRedirectURL: %v", err)
	}

	// 4. POST signed SAMLResponse to /auth/saml/acs as a fresh unauthenticated browser
	userJar, _ := cookiejar.New(nil)
	userClient := &http.Client{
		Jar: userJar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	now := time.Now().UTC()
	rawResp := fmt.Sprintf(
		`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="r1" Version="2.0" IssueInstant="%s" Destination="%s" InResponseTo="%s"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="a1" Version="2.0" IssueInstant="%s"><saml:Issuer>https://sts.windows.net/tenant-1/</saml:Issuer><saml:Subject><saml:NameID>saml-alice@corp.internal</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="%s" Recipient="%s" NotOnOrAfter="%s"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"><saml:AttributeValue>che-admins</saml:AttributeValue><saml:AttributeValue>saml-sre-team</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>`,
		now.Format(time.RFC3339), consoleSrv.URL+"/auth/saml/acs", reqID, now.Format(time.RFC3339), reqID, consoleSrv.URL+"/auth/saml/acs",
		now.Add(5*time.Minute).Format(time.RFC3339),
		now.Add(-time.Minute).Format(time.RFC3339), now.Add(5*time.Minute).Format(time.RFC3339),
		consoleSrv.URL+"/auth/saml/metadata",
	)
	signedXML, err := samlsp.SignXMLForTest([]byte(rawResp), "a1", idpKey)
	if err != nil {
		t.Fatalf("SignXMLForTest: %v", err)
	}
	acsResp, err := userClient.PostForm(consoleSrv.URL+"/auth/saml/acs", url.Values{
		"SAMLResponse": {base64.StdEncoding.EncodeToString(signedXML)},
	})
	if err != nil || acsResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /auth/saml/acs failed: err=%v status=%v", err, acsResp.StatusCode)
	}
	acsResp.Body.Close()

	// 5. Verify /auth/me shows authenticated SAML admin user AND saml-sre-team was auto-created in pkg/groups!
	meResp, err := userClient.Get(consoleSrv.URL + "/auth/me")
	if err != nil || meResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /auth/me failed: %v", err)
	}
	var me sessionUser
	_ = json.NewDecoder(meResp.Body).Decode(&me)
	meResp.Body.Close()
	if me.Email != "saml-alice@corp.internal" || me.Role != "admin" {
		t.Fatalf("unexpected /auth/me after SAML login: %+v", me)
	}

	foundSyncedTeam := false
	for _, g := range grpStore.List() {
		if g.Name == "saml-sre-team" && g.Source == "saml" && g.MemberCount == 1 {
			foundSyncedTeam = true
		}
	}
	if !foundSyncedTeam {
		t.Fatalf("expected SAML login to auto-create and join saml-sre-team in pkg/groups")
	}
}
