// SPDX-License-Identifier: EPL-2.0

package samlsp

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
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

func buildValidSAMLResponseXML(now time.Time, respID, assertID, reqID, dest, entityID, user, groupAttr string) string {
	inRespAttr := ""
	scInRespAttr := ""
	if reqID != "" {
		inRespAttr = fmt.Sprintf(` InResponseTo="%s"`, reqID)
		scInRespAttr = fmt.Sprintf(` InResponseTo="%s"`, reqID)
	}
	return fmt.Sprintf(
		`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="%s" Version="2.0" IssueInstant="%s" Destination="%s"%s><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="%s" Version="2.0" IssueInstant="%s"><saml:Issuer>https://sts.windows.net/tenant-123/</saml:Issuer><saml:Subject><saml:NameID>%s</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData%s Recipient="%s" NotOnOrAfter="%s"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement SessionIndex="sess-42"/><saml:AttributeStatement><saml:Attribute Name="%s"><saml:AttributeValue>che-admins</saml:AttributeValue><saml:AttributeValue>platform-eng</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>`,
		respID,
		now.Format(time.RFC3339),
		dest,
		inRespAttr,
		assertID,
		now.Format(time.RFC3339),
		user,
		scInRespAttr,
		dest,
		now.Add(5*time.Minute).Format(time.RFC3339),
		now.Add(-time.Minute).Format(time.RFC3339),
		now.Add(5*time.Minute).Format(time.RFC3339),
		entityID,
		groupAttr,
	)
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

	// 3. Build and sign a SAMLResponse with RSA-SHA256 XMLDSig on <Assertion>
	rawResp := buildValidSAMLResponseXML(now, "resp-1", "assert-1", reqID, cfg.ACSURL, cfg.EntityID, "alice@corp.internal", cfg.GroupAttribute)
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

	// 3b. Root <Response>-signed SAMLResponse is also valid when single direct-child <Assertion> is present.
	_, reqIDResp, _ := svc.CreateRedirectURL(cfg, "/")
	rawRootSigned := buildValidSAMLResponseXML(now, "resp-root-1", "assert-root-1", reqIDResp, cfg.ACSURL, cfg.EntityID, "bob@corp.internal", cfg.GroupAttribute)
	signedRootXML, err := SignXMLForTest([]byte(rawRootSigned), "resp-root-1", idpKey)
	if err != nil {
		t.Fatalf("SignXMLForTest root Response: %v", err)
	}
	resBob, err := svc.Authenticate(base64.StdEncoding.EncodeToString(signedRootXML), cfg)
	if err != nil || resBob.Username != "bob@corp.internal" {
		t.Fatalf("Authenticate root-signed SAMLResponse failed: res=%+v err=%v", resBob, err)
	}

	// 4. Replay of the exact same SAMLResponse must be rejected (consumed request ID & assertion ID)
	if _, err := svc.Authenticate(b64, cfg); err == nil {
		t.Fatalf("expected replay SAMLResponse to fail")
	}

	// 5. Tampered assertion must fail XMLDSig verification
	_, reqID2, _ := svc.CreateRedirectURL(cfg, "")
	rawResp2 := buildValidSAMLResponseXML(now, "resp-2", "assert-2", reqID2, cfg.ACSURL, cfg.EntityID, "alice@corp.internal", cfg.GroupAttribute)
	signed2, _ := SignXMLForTest([]byte(rawResp2), "assert-2", idpKey)
	tampered := strings.Replace(string(signed2), "alice@corp.internal", "evil@corp.internal", 1)
	if _, err := svc.Authenticate(base64.StdEncoding.EncodeToString([]byte(tampered)), cfg); err == nil {
		t.Fatalf("expected tampered SAML assertion to fail signature verification")
	}
}

func TestSAMLSP_RejectsXSWAttacksWeakCryptoAndValidationBypasses(t *testing.T) {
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
		AllowIDPInit:   true,
	}

	// Obtain a valid signed <Assertion> for unprivileged user "guest@corp.internal".
	legitResp := buildValidSAMLResponseXML(now, "resp-legit", "assert-legit", "", cfg.ACSURL, cfg.EntityID, "guest@corp.internal", cfg.GroupAttribute)
	legitSignedResp, err := SignXMLForTest([]byte(legitResp), "assert-legit", idpKey)
	if err != nil {
		t.Fatalf("SignXMLForTest legit: %v", err)
	}
	aStart := strings.Index(string(legitSignedResp), "<saml:Assertion")
	aEnd := strings.Index(string(legitSignedResp), "</saml:Assertion>") + len("</saml:Assertion>")
	signedGuestAssertion := string(legitSignedResp)[aStart:aEnd]

	forgedAdminAssertion := fmt.Sprintf(
		`<saml:Assertion ID="assert-evil" Version="2.0" IssueInstant="%s"><saml:Issuer>https://sts.windows.net/tenant-123/</saml:Issuer><saml:Subject><saml:NameID>admin@corp.internal</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="%s" NotOnOrAfter="%s"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="%s"><saml:AttributeValue>che-admins</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`,
		now.Format(time.RFC3339), cfg.ACSURL, now.Add(5*time.Minute).Format(time.RFC3339),
		now.Add(-time.Minute).Format(time.RFC3339), now.Add(5*time.Minute).Format(time.RFC3339),
		cfg.EntityID, cfg.GroupAttribute,
	)

	t.Run("XSW3 forged unsigned Assertion prepended before valid signed Assertion", func(t *testing.T) {
		xsw := fmt.Sprintf(
			`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="r-xsw3" Version="2.0" IssueInstant="%s" Destination="%s"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>%s%s</samlp:Response>`,
			now.Format(time.RFC3339), cfg.ACSURL, forgedAdminAssertion, signedGuestAssertion,
		)
		if res, err := svc.Authenticate(base64.StdEncoding.EncodeToString([]byte(xsw)), cfg); err == nil {
			t.Fatalf("CRITICAL XSW3 BYPASS: forged admin assertion accepted as %+v", res)
		}
	})

	t.Run("XSW7 signed Assertion wrapped inside Extensions alongside forged Assertion", func(t *testing.T) {
		xsw := fmt.Sprintf(
			`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="r-xsw7" Version="2.0" IssueInstant="%s" Destination="%s"><samlp:Extensions>%s</samlp:Extensions><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>%s</samlp:Response>`,
			now.Format(time.RFC3339), cfg.ACSURL, signedGuestAssertion, forgedAdminAssertion,
		)
		if res, err := svc.Authenticate(base64.StdEncoding.EncodeToString([]byte(xsw)), cfg); err == nil {
			t.Fatalf("CRITICAL XSW7 BYPASS: wrapped assertion accepted as %+v", res)
		}
	})

	t.Run("XSW8 sole signed Assertion relocated inside Extensions", func(t *testing.T) {
		xsw := fmt.Sprintf(
			`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="r-xsw8" Version="2.0" IssueInstant="%s" Destination="%s"><samlp:Extensions>%s</samlp:Extensions><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>`,
			now.Format(time.RFC3339), cfg.ACSURL, signedGuestAssertion,
		)
		if _, err := svc.Authenticate(base64.StdEncoding.EncodeToString([]byte(xsw)), cfg); err == nil {
			t.Fatal("expected Assertion inside Extensions to be rejected")
		}
	})

	t.Run("duplicate ID attribute shadowing rejected", func(t *testing.T) {
		dup := strings.Replace(string(legitSignedResp), `ID="resp-legit"`, `ID="assert-legit"`, 1)
		if _, err := svc.Authenticate(base64.StdEncoding.EncodeToString([]byte(dup)), cfg); err == nil {
			t.Fatal("expected duplicate ID attribute to be rejected")
		}
	})

	t.Run("malformed trailing XML syntax error rejected", func(t *testing.T) {
		broken := string(legitSignedResp) + "<unclosed>"
		if _, err := svc.Authenticate(base64.StdEncoding.EncodeToString([]byte(broken)), cfg); err == nil {
			t.Fatal("expected malformed XML to be rejected")
		}
	})

	t.Run("empty Reference URI rejected", func(t *testing.T) {
		emptyURI := strings.Replace(string(legitSignedResp), `URI="#assert-legit"`, `URI=""`, 1)
		if _, err := svc.Authenticate(base64.StdEncoding.EncodeToString([]byte(emptyURI)), cfg); err == nil {
			t.Fatal("expected empty Reference URI to be rejected")
		}
	})

	t.Run("weak RSA-SHA1 signature rejected", func(t *testing.T) {
		raw := buildValidSAMLResponseXML(now, "r-sha1", "a-sha1", "", cfg.ACSURL, cfg.EntityID, "alice@corp.internal", cfg.GroupAttribute)
		_, byID, _ := parseStrictDOM([]byte(raw))
		var targetBuf strings.Builder
		var cBuf []byte
		c14nBytes, _ := canonicalizeXMLStrict([]byte(raw[strings.Index(raw, "<saml:Assertion"):strings.Index(raw, "</samlp:Response>")]))
		_ = byID
		_ = targetBuf
		_ = cBuf
		d := sha1.Sum(c14nBytes)
		si := fmt.Sprintf(`<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"></ds:SignatureMethod><ds:Reference URI="#a-sha1"><ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"></ds:DigestMethod><ds:DigestValue>%s</ds:DigestValue></ds:Reference></ds:SignedInfo>`, base64.StdEncoding.EncodeToString(d[:]))
		siC14N, _ := canonicalizeXMLStrict([]byte(si))
		siHash := sha1.Sum(siC14N)
		sigRaw, _ := rsa.SignPKCS1v15(rand.Reader, idpKey, crypto.SHA1, siHash[:])
		sigBlock := fmt.Sprintf(`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">%s<ds:SignatureValue>%s</ds:SignatureValue></ds:Signature>`, si, base64.StdEncoding.EncodeToString(sigRaw))
		idx := strings.Index(raw, `ID="a-sha1"`)
		pos := idx + strings.IndexByte(raw[idx:], '>') + 1
		sha1Signed := raw[:pos] + sigBlock + raw[pos:]
		if _, err := svc.Authenticate(base64.StdEncoding.EncodeToString([]byte(sha1Signed)), cfg); err == nil {
			t.Fatal("expected weak RSA-SHA1 / SHA-1 XMLDSig to be rejected")
		}
	})

	t.Run("XML comment inside NameID rejected", func(t *testing.T) {
		raw := buildValidSAMLResponseXML(now, "r-cmt", "a-cmt", "", cfg.ACSURL, cfg.EntityID, "admin@corp.internal<!-- comment -->.evil.com", cfg.GroupAttribute)
		if _, err := SignXMLForTest([]byte(raw), "a-cmt", idpKey); err == nil {
			t.Fatal("expected XML comment inside NameID to be rejected")
		}
	})

	t.Run("missing Conditions or AudienceRestriction or mismatched Destination/Recipient rejected", func(t *testing.T) {
		badDest := buildValidSAMLResponseXML(now, "r-dest", "a-dest", "", "https://other-sp.example/acs", cfg.EntityID, "alice@corp.internal", cfg.GroupAttribute)
		signedBadDest, _ := SignXMLForTest([]byte(badDest), "a-dest", idpKey)
		if _, err := svc.Authenticate(base64.StdEncoding.EncodeToString(signedBadDest), cfg); err == nil {
			t.Fatal("expected wrong Destination/Recipient to be rejected")
		}

		noCond := strings.Replace(
			buildValidSAMLResponseXML(now, "r-nocond", "a-nocond", "", cfg.ACSURL, cfg.EntityID, "alice@corp.internal", cfg.GroupAttribute),
			fmt.Sprintf(`<saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions>`,
				now.Add(-time.Minute).Format(time.RFC3339), now.Add(5*time.Minute).Format(time.RFC3339), cfg.EntityID),
			"", 1,
		)
		signedNoCond, _ := SignXMLForTest([]byte(noCond), "a-nocond", idpKey)
		if _, err := svc.Authenticate(base64.StdEncoding.EncodeToString(signedNoCond), cfg); err == nil {
			t.Fatal("expected missing <Conditions> to be rejected")
		}
	})

	t.Run("IdP-initiated Assertion ID replay cache blocks second use", func(t *testing.T) {
		if _, err := svc.Authenticate(base64.StdEncoding.EncodeToString(legitSignedResp), cfg); err != nil {
			t.Fatalf("expected first IdP-initiated assertion to succeed: %v", err)
		}
		if _, err := svc.Authenticate(base64.StdEncoding.EncodeToString(legitSignedResp), cfg); err == nil {
			t.Fatal("expected second use of same IdP-initiated Assertion ID to be rejected by replay cache")
		}
	})
}
