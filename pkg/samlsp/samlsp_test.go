// SPDX-License-Identifier: EPL-2.0

package samlsp

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"
)

func generateTestIdPCert(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Mock Entra ID SAML IdP"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return key, string(pemBytes)
}

func TestSAMLSP_MetadataRedirectSignedAssertionAndReplayProtection(t *testing.T) {
	idpKey, idpCertPEM := generateTestIdPCert(t)
	now := time.Date(2026, 12, 12, 14, 0, 0, 0, time.UTC)
	svc := NewService()
	svc.Now = func() time.Time { return now }

	cfg := Config{
		Enabled:        true,
		EntityID:       "https://che.corp.internal/saml/metadata",
		IDPSSOURL:      "https://login.microsoftonline.com/tenant-123/saml2",
		IDPCertificate: idpCertPEM,
		ACSURL:         "https://che.corp.internal/auth/saml/acs",
		GroupAttribute: "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
		AdminGroup:     "che-admins",
	}

	// 1. SP Metadata XML
	md, err := svc.GenerateMetadata(cfg)
	if err != nil {
		t.Fatalf("GenerateMetadata: %v", err)
	}
	if !strings.Contains(md, cfg.EntityID) || !strings.Contains(md, cfg.ACSURL) || !strings.Contains(md, "HTTP-POST") {
		t.Fatalf("unexpected SP metadata:\n%s", md)
	}

	// 2. AuthnRequest Redirect URL
	redirURL, reqID, err := svc.CreateRedirectURL(cfg, "/workspaces")
	if err != nil {
		t.Fatalf("CreateRedirectURL: %v", err)
	}
	u, err := url.Parse(redirURL)
	if err != nil {
		t.Fatalf("parse redirect URL: %v", err)
	}
	if u.Query().Get("SAMLRequest") == "" || u.Query().Get("RelayState") != "/workspaces" {
		t.Fatalf("missing SAMLRequest/RelayState in %s", redirURL)
	}

	// 3. Build and sign a SAMLResponse with RSA-SHA256 XMLDSig
	rawResp := fmt.Sprintf(
		`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="resp-1" Version="2.0" IssueInstant="%s" InResponseTo="%s"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="assert-1" Version="2.0" IssueInstant="%s"><saml:Issuer>https://sts.windows.net/tenant-123/</saml:Issuer><saml:Subject><saml:NameID>alice@corp.internal</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="%s" Recipient="%s"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement SessionIndex="sess-42"/><saml:AttributeStatement><saml:Attribute Name="%s"><saml:AttributeValue>che-admins</saml:AttributeValue><saml:AttributeValue>platform-eng</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>`,
		now.Format(time.RFC3339), reqID, now.Format(time.RFC3339), reqID, cfg.ACSURL,
		now.Add(-time.Minute).Format(time.RFC3339), now.Add(5*time.Minute).Format(time.RFC3339),
		cfg.EntityID, cfg.GroupAttribute,
	)
	signedXML, err := SignXMLForTest([]byte(rawResp), "assert-1", idpKey)
	if err != nil {
		t.Fatalf("SignXMLForTest: %v", err)
	}
	b64 := base64.StdEncoding.EncodeToString(signedXML)

	res, err := svc.Authenticate(b64, cfg)
	if err != nil {
		t.Fatalf("Authenticate valid SAMLResponse: %v", err)
	}
	if res.Username != "alice@corp.internal" || len(res.Groups) != 2 || res.Groups[0] != "che-admins" || res.Groups[1] != "platform-eng" {
		t.Fatalf("unexpected assertion result: %+v", res)
	}

	// 4. Replay of the exact same SAMLResponse must be rejected (consumed request ID)
	if _, err := svc.Authenticate(b64, cfg); err == nil {
		t.Fatalf("expected replay SAMLResponse to fail")
	}

	// 5. Tampered assertion must fail XMLDSig verification
	_, reqID2, _ := svc.CreateRedirectURL(cfg, "")
	rawResp2 := strings.ReplaceAll(rawResp, reqID, reqID2)
	signed2, _ := SignXMLForTest([]byte(rawResp2), "assert-1", idpKey)
	tampered := strings.Replace(string(signed2), "alice@corp.internal", "evil@corp.internal", 1)
	if _, err := svc.Authenticate(base64.StdEncoding.EncodeToString([]byte(tampered)), cfg); err == nil {
		t.Fatalf("expected tampered SAML assertion to fail signature verification")
	}
}
