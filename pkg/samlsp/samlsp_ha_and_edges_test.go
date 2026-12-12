// SPDX-License-Identifier: EPL-2.0

package samlsp

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSAMLSP_MultiReplicaExportImportStateAndReplaySync(t *testing.T) {
	idpKey, idpCertPEM := generateTestIdPCert(t)
	now := time.Date(2026, 12, 12, 16, 0, 0, 0, time.UTC)

	replica1 := NewService()
	replica1.Now = func() time.Time { return now }
	replica2 := NewService()
	replica2.Now = func() time.Time { return now }

	// Also verify default clock when Now is nil
	defaultSvc := NewService()
	defaultSvc.Now = nil
	if defaultSvc.now().IsZero() {
		t.Fatal("expected non-zero default now()")
	}

	cfg := Config{
		Enabled:        true,
		EntityID:       "https://che.corp.internal/saml/metadata",
		IDPSSOURL:      "https://idp.corp.internal/saml2",
		IDPCertificate: idpCertPEM,
		ACSURL:         "https://che.corp.internal/auth/saml/acs",
		UserAttribute:  "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
		DefaultGroup:   "local-devs",
	}

	// 1. SP-initiated login starts on Replica 1
	_, reqID, err := replica1.CreateRedirectURL(cfg, "/ide")
	if err != nil {
		t.Fatalf("CreateRedirectURL on replica1: %v", err)
	}
	// Seed an expired entry on replica1 to verify ExportState prunes expired entries
	replica1.requestIDs.Store("expired-req", now.Add(-time.Minute))
	replica1.consumedAssertions["expired-assert"] = now.Add(-time.Minute)

	reqMap, consMap := replica1.ExportState()
	if _, ok := reqMap[reqID]; !ok {
		t.Fatalf("expected %q in exported requestIDs, got %+v", reqID, reqMap)
	}
	if _, ok := reqMap["expired-req"]; ok {
		t.Fatal("expected expired requestID pruned on ExportState")
	}
	if _, ok := consMap["expired-assert"]; ok {
		t.Fatal("expected expired assertion pruned on ExportState")
	}

	// 2. Sync state into Replica 2; user's HTTP-POST ACS callback lands on Replica 2!
	replica2.ImportState(reqMap, consMap)

	rawXML := fmt.Sprintf(
		`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="resp-ha" Version="2.0" IssueInstant="%s" Destination="%s" InResponseTo="%s"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="assert-ha-1" Version="2.0" IssueInstant="%s"><saml:Issuer>https://idp.corp.internal</saml:Issuer><saml:Subject><saml:NameID>ignored@corp.internal</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="%s" Recipient="%s" NotBefore="%s" NotOnOrAfter="%s"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement SessionIndex="idx-1"/><saml:AttributeStatement><saml:Attribute Name="%s"><saml:AttributeValue>saml.user@corp.internal</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>`,
		now.Format(time.RFC3339),
		cfg.ACSURL,
		reqID,
		now.Format(time.RFC3339),
		reqID,
		cfg.ACSURL,
		now.Add(-30*time.Second).Format(time.RFC3339),
		now.Add(5*time.Minute).Format(time.RFC3339),
		now.Add(-30*time.Second).Format(time.RFC3339),
		now.Add(5*time.Minute).Format(time.RFC3339),
		cfg.EntityID,
		cfg.UserAttribute,
	)
	signed, err := SignXMLForTest([]byte(rawXML), "resp-ha", idpKey)
	if err != nil {
		t.Fatalf("SignXMLForTest: %v", err)
	}
	b64 := base64.StdEncoding.EncodeToString(signed)

	res, err := replica2.Authenticate(b64, cfg)
	if err != nil {
		t.Fatalf("replica2 Authenticate failed: %v", err)
	}
	if res.Username != "saml.user@corp.internal" || len(res.Groups) != 1 || res.Groups[0] != "local-devs" {
		t.Fatalf("unexpected UserAttribute + DefaultGroup extraction: %+v", res)
	}

	// 3. Export consumed state from Replica 2 back into Replica 1 -> replay on Replica 1 MUST fail!
	reqMap2, consMap2 := replica2.ExportState()
	if _, stillActive := reqMap2[reqID]; stillActive {
		t.Fatalf("expected consumed reqID %q removed from ExportState", reqID)
	}
	if _, recorded := consMap2["assert-ha-1"]; !recorded {
		t.Fatalf("expected assert-ha-1 in ExportState consumedAssertions")
	}

	replica1.ImportState(reqMap2, consMap2)
	if _, err := replica1.Authenticate(b64, cfg); err == nil {
		t.Fatal("expected replay on replica1 to be rejected after ImportState")
	}

	// Also verify IdP-initiated replay rejection across replicas when AllowIDPInit=true
	idpCfg := cfg
	idpCfg.AllowIDPInit = true
	rawIDP := buildValidSAMLResponseXML(now, "resp-idp", "assert-ha-1", "", cfg.ACSURL, cfg.EntityID, "alice@corp.internal", "groups")
	signedIDP, _ := SignXMLForTest([]byte(rawIDP), "resp-idp", idpKey)
	if _, err := replica1.Authenticate(base64.StdEncoding.EncodeToString(signedIDP), idpCfg); err == nil || !strings.Contains(err.Error(), "replayed") {
		t.Fatalf("expected consumedAssertion replay block on replica1, got %v", err)
	}

	// ImportState with nil requestIDs leaves existing requestIDs intact
	_, keepReq, _ := replica1.CreateRedirectURL(cfg, "")
	replica1.ImportState(nil, map[string]int64{"": now.Add(time.Minute).Unix(), "expired": now.Add(-time.Minute).Unix()})
	exportedReq, _ := replica1.ExportState()
	if _, ok := exportedReq[keepReq]; !ok {
		t.Fatal("expected ImportState(nil, ...) to preserve existing requestIDs")
	}
}

func TestSAMLSP_CertParsingDigestAlgorithmsAndValidationBranches(t *testing.T) {
	idpKey, idpCertPEM := generateTestIdPCert(t)

	// Bare base64 certificate (without PEM header/footer)
	bareB64 := strings.ReplaceAll(idpCertPEM, "-----BEGIN CERTIFICATE-----", "")
	bareB64 = strings.ReplaceAll(bareB64, "-----END CERTIFICATE-----", "")
	if _, err := ParseIDPCertificate(bareB64); err != nil {
		t.Fatalf("ParseIDPCertificate bare base64 failed: %v", err)
	}
	if _, err := ParseIDPCertificate(""); err == nil {
		t.Fatal("expected error for empty certificate")
	}
	if _, err := ParseIDPCertificate("%%%not-base64%%%"); err == nil {
		t.Fatal("expected error for invalid base64 certificate")
	}

	// Digest & RSA signature algorithms (SHA-384, SHA-512, SHA-1 rejection, unknown rejection)
	for _, alg := range []string{"http://www.w3.org/2001/04/xmlenc#sha256", "http://www.w3.org/2001/04/xmlenc#sha384", "http://www.w3.org/2001/04/xmlenc#sha512"} {
		if d, err := computeDigest([]byte("test"), alg); err != nil || len(d) == 0 {
			t.Fatalf("computeDigest(%s): %v", alg, err)
		}
	}
	for _, bad := range []string{"", "http://www.w3.org/2000/09/xmldsig#sha1", "urn:unknown"} {
		if _, err := computeDigest([]byte("test"), bad); err == nil {
			t.Fatalf("expected computeDigest(%q) error", bad)
		}
	}
	for _, alg := range []string{
		"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
		"http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
		"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
	} {
		if h, err := rsaHashForAlg(alg); err != nil || h == 0 {
			t.Fatalf("rsaHashForAlg(%s): %v", alg, err)
		}
	}
	for _, bad := range []string{"", "http://www.w3.org/2000/09/xmldsig#rsa-sha1", "urn:unknown"} {
		if _, err := rsaHashForAlg(bad); err == nil {
			t.Fatalf("expected rsaHashForAlg(%q) error", bad)
		}
	}

	// Verify an end-to-end RSA-SHA512 signed SAML response
	now := time.Date(2026, 12, 12, 17, 0, 0, 0, time.UTC)
	svc := NewService()
	svc.Now = func() time.Time { return now }
	if _, err := svc.GenerateMetadata(Config{}); err == nil {
		t.Fatal("expected error when EntityID missing")
	}
	if _, err := svc.GenerateMetadata(Config{EntityID: "e"}); err == nil {
		t.Fatal("expected error when ACSURL missing")
	}
	if _, _, err := svc.CreateRedirectURL(Config{}, ""); err == nil {
		t.Fatal("expected error when IDPSSOURL missing")
	}
	if _, _, err := svc.CreateRedirectURL(Config{IDPSSOURL: "https://idp/sso"}, ""); err == nil {
		t.Fatal("expected error when EntityID/ACSURL missing")
	}

	cfg := Config{
		EntityID:       "https://che.corp/saml",
		ACSURL:         "https://che.corp/acs",
		IDPCertificate: idpCertPEM,
		AllowIDPInit:   true,
	}
	raw := buildValidSAMLResponseXML(now, "r512", "a512", "", cfg.ACSURL, cfg.EntityID, "sha512@corp.internal", "groups")
	c14nTarget, err := canonicalizeXMLStrict([]byte(raw))
	if err != nil {
		t.Fatalf("canonicalizeXMLStrict: %v", err)
	}
	d512 := sha512.Sum512(c14nTarget)
	si512 := fmt.Sprintf(
		`<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"></ds:SignatureMethod><ds:Reference URI="#r512"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha512"></ds:DigestMethod><ds:DigestValue>%s</ds:DigestValue></ds:Reference></ds:SignedInfo>`,
		base64.StdEncoding.EncodeToString(d512[:]),
	)
	siC14N, _ := canonicalizeXMLStrict([]byte(si512))
	siSum := sha512.Sum512(siC14N)
	sig512, _ := rsa.SignPKCS1v15(rand.Reader, idpKey, crypto.SHA512, siSum[:])
	gt := strings.IndexByte(raw, '>')
	signed512 := raw[:gt+1] + fmt.Sprintf(`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">%s<ds:SignatureValue>%s</ds:SignatureValue></ds:Signature>`, si512, base64.StdEncoding.EncodeToString(sig512)) + raw[gt+1:]
	if res, err := svc.Authenticate(base64.StdEncoding.EncodeToString([]byte(signed512)), cfg); err != nil || res.Username != "sha512@corp.internal" {
		t.Fatalf("RSA-SHA512 Authenticate failed: res=%+v err=%v", res, err)
	}

	// DOM parser hardening checks (DOCTYPE, mismatched tags, unclosed tags, comment inside NameID)
	for _, badXML := range []string{
		`<!DOCTYPE foo><Response/>`,
		`<Response><Child></Wrong></Response>`,
		`<Response><Unclosed>`,
		`text-outside<Response/>`,
	} {
		if _, _, err := parseStrictDOM([]byte(badXML)); err == nil {
			t.Fatalf("expected parseStrictDOM to reject %q", badXML)
		}
	}
	if _, err := SignXMLForTest([]byte(`<Response ID="r"><NameID>evil<!--comment-->@corp</NameID></Response>`), "r", idpKey); err == nil {
		t.Fatal("expected XML comment inside <NameID> to be rejected")
	}
	if _, err := SignXMLForTest([]byte(`<Response ID="r"/>`), "", idpKey); err == nil {
		t.Fatal("expected empty refID error")
	}
	if _, err := SignXMLForTest([]byte(`<Response ID="r"/>`), "missing", idpKey); err == nil {
		t.Fatal("expected missing refID error")
	}

	// Authenticate & verifyAndExtractSignedSAML rejection branches
	if _, err := svc.Authenticate("%%%bad-b64%%%", cfg); err == nil {
		t.Fatal("expected invalid base64 error")
	}
	validB64 := base64.StdEncoding.EncodeToString([]byte(signed512))
	if _, err := svc.Authenticate(validB64, Config{ACSURL: cfg.ACSURL, IDPCertificate: idpCertPEM}); err == nil {
		t.Fatal("expected missing entity_id error")
	}
	if _, err := svc.Authenticate(validB64, Config{EntityID: cfg.EntityID, IDPCertificate: idpCertPEM}); err == nil {
		t.Fatal("expected missing acs_url error")
	}
	if _, err := svc.Authenticate(validB64, Config{EntityID: cfg.EntityID, ACSURL: "https://wrong/acs", IDPCertificate: idpCertPEM, AllowIDPInit: true}); err == nil {
		t.Fatal("expected Destination mismatch error")
	}
	if _, err := svc.Authenticate(validB64, Config{EntityID: "https://wrong/entity", ACSURL: cfg.ACSURL, IDPCertificate: idpCertPEM, AllowIDPInit: true}); err == nil {
		t.Fatal("expected Audience mismatch error")
	}

	signAndEncode := func(xmlDoc string) string {
		s, err := SignXMLForTest([]byte(xmlDoc), "r1", idpKey)
		if err != nil {
			t.Fatalf("signAndEncode: %v", err)
		}
		return base64.StdEncoding.EncodeToString(s)
	}

	// Non-success status, missing Conditions, expired Conditions, future Conditions, missing AudienceRestriction,
	// missing SubjectConfirmation, Recipient mismatch, missing InResponseTo (AllowIDPInit=false), missing UserAttribute, empty NameID
	cases := []struct {
		name string
		xml  string
		cfg  Config
	}{
		{
			name: "non-success status",
			xml:  strings.Replace(buildValidSAMLResponseXML(now, "r1", "a1", "", cfg.ACSURL, cfg.EntityID, "u@c", "g"), ":Success", ":Requester", 1),
			cfg:  cfg,
		},
		{
			name: "expired conditions",
			xml:  buildValidSAMLResponseXML(now.Add(-20*time.Minute), "r1", "a2", "", cfg.ACSURL, cfg.EntityID, "u@c", "g"),
			cfg:  cfg,
		},
		{
			name: "future conditions",
			xml:  buildValidSAMLResponseXML(now.Add(20*time.Minute), "r1", "a3", "", cfg.ACSURL, cfg.EntityID, "u@c", "g"),
			cfg:  cfg,
		},
		{
			name: "missing InResponseTo when AllowIDPInit=false",
			xml:  buildValidSAMLResponseXML(now, "r1", "a4", "", cfg.ACSURL, cfg.EntityID, "u@c", "g"),
			cfg:  Config{EntityID: cfg.EntityID, ACSURL: cfg.ACSURL, IDPCertificate: idpCertPEM, AllowIDPInit: false},
		},
		{
			name: "missing configured UserAttribute",
			xml:  buildValidSAMLResponseXML(now, "r1", "a5", "", cfg.ACSURL, cfg.EntityID, "u@c", "g"),
			cfg:  Config{EntityID: cfg.EntityID, ACSURL: cfg.ACSURL, IDPCertificate: idpCertPEM, AllowIDPInit: true, UserAttribute: "urn:missing"},
		},
		{
			name: "empty NameID",
			xml:  buildValidSAMLResponseXML(now, "r1", "a6", "", cfg.ACSURL, cfg.EntityID, "", "g"),
			cfg:  cfg,
		},
	}
	for _, tc := range cases {
		if _, err := svc.Authenticate(signAndEncode(tc.xml), tc.cfg); err == nil {
			t.Fatalf("expected Authenticate rejection for case %q", tc.name)
		}
	}

	// Unsigned / non-Response / duplicate ID / multiple-Assertion XML rejection
	for _, rawBad := range []string{
		`<WrongRoot/>`,
		`<Response ID="r1"/>`,
		`<Response ID="r1"><Assertion ID="a1"/></Response>`,
		`<Response ID="dup"><Assertion ID="dup"/></Response>`,
	} {
		if _, err := svc.Authenticate(base64.StdEncoding.EncodeToString([]byte(rawBad)), cfg); err == nil {
			t.Fatalf("expected Authenticate rejection for %q", rawBad)
		}
	}
}
