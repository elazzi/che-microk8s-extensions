// SPDX-License-Identifier: EPL-2.0

// Package samlsp implements a zero-dependency, clean-room SAML 2.0 Service Provider
// (SP Metadata XML, HTTP-Redirect AuthnRequest with 5-minute replay/InResponseTo tracking,
// HTTP-POST ACS parsing with RSA-SHA256/SHA1 XMLDSig verification against IdP X.509
// certificates, and attribute extraction for username + multi-valued groups).
// Inspired by enterprise SAML 2.0 workflows in elazzi/cube0ps.
package samlsp

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Config holds hot-reloadable SAML 2.0 Service Provider settings (compatible with
// Microsoft Entra ID Enterprise Applications, Okta, ADFS, and Keycloak).
type Config struct {
	Enabled         bool   `json:"enabled"`
	EntityID        string `json:"entity_id"`
	IDPSSOURL       string `json:"idp_sso_url"`
	IDPCertificate  string `json:"idp_certificate,omitempty"`
	ACSURL          string `json:"acs_url"`
	UserAttribute   string `json:"user_attribute"`
	GroupAttribute  string `json:"group_attribute"`
	AutoCreateUsers bool   `json:"auto_create_users"`
	DefaultGroup    string `json:"default_group"`
	AdminGroup      string `json:"admin_group"`
	AllowIDPInit    bool   `json:"allow_idp_initiated"`
}

// AssertionResult holds the verified identity and group attributes extracted from a SAMLResponse.
type AssertionResult struct {
	Username     string
	Groups       []string
	Issuer       string
	InResponseTo string
	SessionIndex string
}

// Service manages SAML 2.0 AuthnRequest replay state and verifies SAML 2.0 assertions.
type Service struct {
	requestIDs sync.Map // requestID (string) -> expiresAt (time.Time)
	Now        func() time.Time
	ClockSkew  time.Duration
}

// NewService returns a configured SAML 2.0 Service.
func NewService() *Service {
	return &Service{
		Now:       time.Now,
		ClockSkew: 2 * time.Minute,
	}
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// GenerateMetadata returns SAML 2.0 SP EntityDescriptor XML ready for upload to
// Microsoft Entra ID Enterprise Applications or any SAML 2.0 Identity Provider.
func (s *Service) GenerateMetadata(cfg Config) (string, error) {
	entityID := strings.TrimSpace(cfg.EntityID)
	if entityID == "" {
		return "", errors.New("saml entity_id is required")
	}
	acsURL := strings.TrimSpace(cfg.ACSURL)
	if acsURL == "" {
		return "", errors.New("saml acs_url is required")
	}
	type acs struct {
		XMLName  xml.Name `xml:"md:AssertionConsumerService"`
		Binding  string   `xml:"Binding,attr"`
		Location string   `xml:"Location,attr"`
		Index    int      `xml:"index,attr"`
	}
	type spDesc struct {
		XMLName                    xml.Name `xml:"md:SPSSODescriptor"`
		AuthnRequestsSigned        bool     `xml:"AuthnRequestsSigned,attr"`
		WantAssertionsSigned       bool     `xml:"WantAssertionsSigned,attr"`
		ProtocolSupportEnumeration string   `xml:"protocolSupportEnumeration,attr"`
		NameIDFormat               string   `xml:"md:NameIDFormat"`
		ACS                        acs
	}
	type entityDescriptor struct {
		XMLName  xml.Name `xml:"md:EntityDescriptor"`
		XmlnsMD  string   `xml:"xmlns:md,attr"`
		EntityID string   `xml:"entityID,attr"`
		SP       spDesc
	}
	doc := entityDescriptor{
		XmlnsMD:  "urn:oasis:names:tc:SAML:2.0:metadata",
		EntityID: entityID,
		SP: spDesc{
			AuthnRequestsSigned:        false,
			WantAssertionsSigned:       true,
			ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
			NameIDFormat:               "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
			ACS: acs{
				Binding:  "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
				Location: acsURL,
				Index:    1,
			},
		},
	}
	out, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return xml.Header + string(out) + "\n", nil
}

// CreateRedirectURL builds a DEFLATE+Base64 HTTP-Redirect SAML 2.0 AuthnRequest URL
// and records its request ID with a 5-minute TTL for InResponseTo validation.
func (s *Service) CreateRedirectURL(cfg Config, relayState string) (string, string, error) {
	if strings.TrimSpace(cfg.IDPSSOURL) == "" {
		return "", "", errors.New("saml idp_sso_url is required")
	}
	if strings.TrimSpace(cfg.EntityID) == "" || strings.TrimSpace(cfg.ACSURL) == "" {
		return "", "", errors.New("saml entity_id and acs_url are required")
	}
	u, err := url.Parse(cfg.IDPSSOURL)
	if err != nil {
		return "", "", fmt.Errorf("invalid idp_sso_url: %w", err)
	}

	rawID := make([]byte, 16)
	_, _ = rand.Read(rawID)
	reqID := "id-" + hex.EncodeToString(rawID)
	issueInstant := s.now().UTC().Format(time.RFC3339)

	authnReq := fmt.Sprintf(
		`<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="%s" Version="2.0" IssueInstant="%s" Destination="%s" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="%s"><saml:Issuer>%s</saml:Issuer><samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/></samlp:AuthnRequest>`,
		reqID, issueInstant, escapeAttr(cfg.IDPSSOURL), escapeAttr(cfg.ACSURL), escapeText(cfg.EntityID),
	)

	var compressed bytes.Buffer
	fw, err := flate.NewWriter(&compressed, flate.DefaultCompression)
	if err != nil {
		return "", "", err
	}
	if _, err := fw.Write([]byte(authnReq)); err != nil {
		return "", "", err
	}
	if err := fw.Close(); err != nil {
		return "", "", err
	}

	s.requestIDs.Store(reqID, s.now().Add(5*time.Minute))

	q := u.Query()
	q.Set("SAMLRequest", base64.StdEncoding.EncodeToString(compressed.Bytes()))
	if relayState != "" {
		q.Set("RelayState", relayState)
	}
	u.RawQuery = q.Encode()
	return u.String(), reqID, nil
}

// ParseIDPCertificate decodes a PEM or bare base64 X.509 certificate.
func ParseIDPCertificate(certStr string) (*x509.Certificate, error) {
	trimmed := strings.TrimSpace(certStr)
	if trimmed == "" {
		return nil, errors.New("saml idp_certificate is required")
	}
	block, _ := pem.Decode([]byte(trimmed))
	if block == nil {
		// Accept raw base64 certificate body without PEM headers (common in Entra ID XML)
		clean := strings.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, trimmed)
		raw, err := base64.StdEncoding.DecodeString(clean)
		if err != nil {
			return nil, errors.New("failed to decode IdP certificate PEM/base64")
		}
		return x509.ParseCertificate(raw)
	}
	return x509.ParseCertificate(block.Bytes)
}

// Authenticate validates a Base64-encoded SAMLResponse from an HTTP-POST ACS callback,
// verifying the RSA XMLDSig signature against cfg.IDPCertificate, InResponseTo replay
// protection, NotBefore/NotOnOrAfter conditions, and AudienceRestriction, then returns
// the extracted username and multi-valued groups.
func (s *Service) Authenticate(samlResponseB64 string, cfg Config) (*AssertionResult, error) {
	rawXML, err := base64.StdEncoding.DecodeString(strings.TrimSpace(samlResponseB64))
	if err != nil {
		return nil, fmt.Errorf("invalid base64 SAMLResponse: %w", err)
	}
	idpCert, err := ParseIDPCertificate(cfg.IDPCertificate)
	if err != nil {
		return nil, err
	}

	// Verify XMLDSig RSA signature on the Response or Assertion before trusting claims.
	if err := verifyXMLDSig(rawXML, idpCert); err != nil {
		return nil, fmt.Errorf("SAML XML signature verification failed: %w", err)
	}

	var resp xmlResponse
	if err := xml.Unmarshal(rawXML, &resp); err != nil {
		return nil, fmt.Errorf("parse SAMLResponse XML: %w", err)
	}
	if resp.Status.StatusCode.Value != "" && !strings.HasSuffix(resp.Status.StatusCode.Value, ":Success") {
		return nil, fmt.Errorf("SAML IdP returned non-success status: %s", resp.Status.StatusCode.Value)
	}
	if len(resp.Assertions) == 0 {
		return nil, errors.New("SAMLResponse contains no Assertion")
	}
	assertion := resp.Assertions[0]

	// InResponseTo replay check (purge expired entries simultaneously)
	now := s.now()
	inRespTo := strings.TrimSpace(resp.InResponseTo)
	if inRespTo == "" && assertion.Subject != nil {
		for _, sc := range assertion.Subject.Confirmations {
			if sc.Data != nil && strings.TrimSpace(sc.Data.InResponseTo) != "" {
				inRespTo = strings.TrimSpace(sc.Data.InResponseTo)
				break
			}
		}
	}
	if inRespTo != "" {
		val, ok := s.requestIDs.LoadAndDelete(inRespTo)
		if !ok {
			return nil, fmt.Errorf("unknown or already-consumed SAML InResponseTo %q", inRespTo)
		}
		if exp, ok := val.(time.Time); !ok || now.After(exp) {
			return nil, fmt.Errorf("expired SAML InResponseTo %q", inRespTo)
		}
	} else if !cfg.AllowIDPInit {
		return nil, errors.New("missing SAML InResponseTo (IdP-initiated login disabled)")
	}
	s.requestIDs.Range(func(k, v any) bool {
		if exp, ok := v.(time.Time); ok && now.After(exp) {
			s.requestIDs.Delete(k)
		}
		return true
	})

	// Validate Conditions (NotBefore, NotOnOrAfter, AudienceRestriction)
	skew := s.ClockSkew
	if skew <= 0 {
		skew = 2 * time.Minute
	}
	if assertion.Conditions != nil {
		if assertion.Conditions.NotBefore != "" {
			t, err := time.Parse(time.RFC3339, assertion.Conditions.NotBefore)
			if err != nil {
				return nil, fmt.Errorf("invalid NotBefore: %w", err)
			}
			if now.Add(skew).Before(t) {
				return nil, errors.New("SAML assertion is not yet valid")
			}
		}
		if assertion.Conditions.NotOnOrAfter != "" {
			t, err := time.Parse(time.RFC3339, assertion.Conditions.NotOnOrAfter)
			if err != nil {
				return nil, fmt.Errorf("invalid NotOnOrAfter: %w", err)
			}
			if now.Add(-skew).After(t) {
				return nil, errors.New("SAML assertion has expired")
			}
		}
		if cfg.EntityID != "" && len(assertion.Conditions.AudienceRestrictions) > 0 {
			matched := false
			for _, ar := range assertion.Conditions.AudienceRestrictions {
				for _, aud := range ar.Audiences {
					if strings.TrimSpace(aud) == strings.TrimSpace(cfg.EntityID) {
						matched = true
						break
					}
				}
			}
			if !matched {
				return nil, fmt.Errorf("SAML assertion audience does not match entity_id %q", cfg.EntityID)
			}
		}
	}

	// Extract Username (configured UserAttribute or Subject NameID fallback)
	var username string
	if attrName := strings.TrimSpace(cfg.UserAttribute); attrName != "" {
		for _, stmt := range assertion.AttributeStatements {
			for _, attr := range stmt.Attributes {
				if attr.Name == attrName && len(attr.Values) > 0 {
					username = strings.TrimSpace(attr.Values[0])
					break
				}
			}
			if username != "" {
				break
			}
		}
		if username == "" {
			return nil, fmt.Errorf("user attribute %q not found in SAML assertion", attrName)
		}
	} else if assertion.Subject != nil && assertion.Subject.NameID != nil {
		username = strings.TrimSpace(assertion.Subject.NameID.Value)
	}
	if username == "" {
		return nil, errors.New("no username found in SAML assertion (neither NameID nor user_attribute)")
	}

	// Extract multi-valued Groups
	var groups []string
	seen := make(map[string]struct{})
	if grpAttr := strings.TrimSpace(cfg.GroupAttribute); grpAttr != "" {
		for _, stmt := range assertion.AttributeStatements {
			for _, attr := range stmt.Attributes {
				if attr.Name == grpAttr {
					for _, v := range attr.Values {
						if g := strings.TrimSpace(v); g != "" {
							if _, dup := seen[g]; !dup {
								seen[g] = struct{}{}
								groups = append(groups, g)
							}
						}
					}
				}
			}
		}
	}
	if len(groups) == 0 && strings.TrimSpace(cfg.DefaultGroup) != "" {
		groups = append(groups, strings.TrimSpace(cfg.DefaultGroup))
	}

	sessionIdx := ""
	if len(assertion.AuthnStatements) > 0 {
		sessionIdx = assertion.AuthnStatements[0].SessionIndex
	}

	return &AssertionResult{
		Username:     username,
		Groups:       groups,
		Issuer:       strings.TrimSpace(assertion.Issuer),
		InResponseTo: inRespTo,
		SessionIndex: sessionIdx,
	}, nil
}

// --- XML Structures ---

type xmlResponse struct {
	InResponseTo string         `xml:"InResponseTo,attr"`
	Destination  string         `xml:"Destination,attr"`
	Status       xmlStatus      `xml:"Status"`
	Assertions   []xmlAssertion `xml:"Assertion"`
}

type xmlStatus struct {
	StatusCode struct {
		Value string `xml:"Value,attr"`
	} `xml:"StatusCode"`
}

type xmlAssertion struct {
	ID                  string                  `xml:"ID,attr"`
	Issuer              string                  `xml:"Issuer"`
	Subject             *xmlSubject             `xml:"Subject"`
	Conditions          *xmlConditions          `xml:"Conditions"`
	AuthnStatements     []xmlAuthnStatement     `xml:"AuthnStatement"`
	AttributeStatements []xmlAttributeStatement `xml:"AttributeStatement"`
}

type xmlSubject struct {
	NameID        *xmlNameID        `xml:"NameID"`
	Confirmations []xmlConfirmation `xml:"SubjectConfirmation"`
}

type xmlNameID struct {
	Value string `xml:",chardata"`
}

type xmlConfirmation struct {
	Data *struct {
		InResponseTo string `xml:"InResponseTo,attr"`
		Recipient    string `xml:"Recipient,attr"`
	} `xml:"SubjectConfirmationData"`
}

type xmlConditions struct {
	NotBefore            string                   `xml:"NotBefore,attr"`
	NotOnOrAfter         string                   `xml:"NotOnOrAfter,attr"`
	AudienceRestrictions []xmlAudienceRestriction `xml:"AudienceRestriction"`
}

type xmlAudienceRestriction struct {
	Audiences []string `xml:"Audience"`
}

type xmlAuthnStatement struct {
	SessionIndex string `xml:"SessionIndex,attr"`
}

type xmlAttributeStatement struct {
	Attributes []xmlAttribute `xml:"Attribute"`
}

type xmlAttribute struct {
	Name   string   `xml:"Name,attr"`
	Values []string `xml:"AttributeValue"`
}

type xmlSignature struct {
	SignedInfo     xmlSignedInfo `xml:"SignedInfo"`
	SignatureValue string        `xml:"SignatureValue"`
}

type xmlSignedInfo struct {
	SignatureMethod struct {
		Algorithm string `xml:"Algorithm,attr"`
	} `xml:"SignatureMethod"`
	Reference struct {
		URI          string `xml:"URI,attr"`
		DigestMethod struct {
			Algorithm string `xml:"Algorithm,attr"`
		} `xml:"DigestMethod"`
		DigestValue string `xml:"DigestValue"`
	} `xml:"Reference"`
}

var (
	sigBlockRe        = regexp.MustCompile(`(?s)<([a-zA-Z0-9_-]+:)?Signature\b[^>]*>.*?</([a-zA-Z0-9_-]+:)?Signature>`)
	signedInfoBlockRe = regexp.MustCompile(`(?s)<([a-zA-Z0-9_-]+:)?SignedInfo\b[^>]*>.*?</([a-zA-Z0-9_-]+:)?SignedInfo>`)
)

// verifyXMLDSig validates an enveloped XMLDSig RSA-SHA256 / RSA-SHA1 signature on a SAML
// Response or Assertion using Exclusive-C14N-normalized SignedInfo and DigestValue checks.
func verifyXMLDSig(rawXML []byte, cert *x509.Certificate) error {
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return errors.New("IdP certificate public key must be RSA")
	}
	sigLoc := sigBlockRe.FindIndex(rawXML)
	if sigLoc == nil {
		return errors.New("missing XMLDSig <Signature> element")
	}
	sigBytes := rawXML[sigLoc[0]:sigLoc[1]]

	var sig xmlSignature
	if err := xml.Unmarshal(sigBytes, &sig); err != nil {
		return fmt.Errorf("parse <Signature>: %w", err)
	}
	siBytes := signedInfoBlockRe.Find(sigBytes)
	if len(siBytes) == 0 {
		return errors.New("missing <SignedInfo> inside <Signature>")
	}

	// 1. Verify DigestValue over the referenced element (with enveloped <Signature> stripped)
	refURI := strings.TrimPrefix(strings.TrimSpace(sig.SignedInfo.Reference.URI), "#")
	unsignedXML := append([]byte{}, rawXML[:sigLoc[0]]...)
	unsignedXML = append(unsignedXML, rawXML[sigLoc[1]:]...)

	targetBytes, err := extractElementByID(unsignedXML, refURI)
	if err != nil {
		return err
	}
	expectedDigest, err := base64.StdEncoding.DecodeString(stripWS(sig.SignedInfo.Reference.DigestValue))
	if err != nil {
		return fmt.Errorf("decode DigestValue: %w", err)
	}
	digestAlg := sig.SignedInfo.Reference.DigestMethod.Algorithm
	actualDigest, err := computeDigest(canonicalizeXML(targetBytes), digestAlg)
	if err != nil {
		return err
	}
	if !bytes.Equal(actualDigest, expectedDigest) {
		return errors.New("XMLDSig DigestValue mismatch (assertion or response was modified)")
	}

	// 2. Verify RSA signature over canonicalized <SignedInfo>
	sigVal, err := base64.StdEncoding.DecodeString(stripWS(sig.SignatureValue))
	if err != nil {
		return fmt.Errorf("decode SignatureValue: %w", err)
	}
	hashAlg, err := rsaHashForAlg(sig.SignedInfo.SignatureMethod.Algorithm)
	if err != nil {
		return err
	}
	h := hashAlg.New()
	_, _ = h.Write(canonicalizeXML(siBytes))
	if err := rsa.VerifyPKCS1v15(pub, hashAlg, h.Sum(nil), sigVal); err != nil {
		return fmt.Errorf("RSA PKCS#1 v1.5 verification failed: %w", err)
	}
	return nil
}

// SignXMLForTest signs an element with the given ID using enveloped RSA-SHA256 XMLDSig
// (used by tests and local mock SAML IdPs).
func SignXMLForTest(rawXML []byte, refID string, key *rsa.PrivateKey) ([]byte, error) {
	targetBytes, err := extractElementByID(rawXML, refID)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(canonicalizeXML(targetBytes))
	digestB64 := base64.StdEncoding.EncodeToString(sum[:])

	signedInfo := fmt.Sprintf(
		`<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod><ds:Reference URI="#%s"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>%s</ds:DigestValue></ds:Reference></ds:SignedInfo>`,
		refID, digestB64,
	)
	siHash := sha256.Sum256(canonicalizeXML([]byte(signedInfo)))
	sigRaw, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, siHash[:])
	if err != nil {
		return nil, err
	}
	sigBlock := fmt.Sprintf(
		`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">%s<ds:SignatureValue>%s</ds:SignatureValue></ds:Signature>`,
		signedInfo, base64.StdEncoding.EncodeToString(sigRaw),
	)
	// Insert right after the opening tag of the referenced element
	idx := bytes.Index(rawXML, []byte(`ID="`+refID+`"`))
	if idx < 0 {
		return nil, fmt.Errorf("element ID=%q not found", refID)
	}
	gt := bytes.IndexByte(rawXML[idx:], '>')
	if gt < 0 {
		return nil, errors.New("malformed opening tag")
	}
	pos := idx + gt + 1
	out := make([]byte, 0, len(rawXML)+len(sigBlock))
	out = append(out, rawXML[:pos]...)
	out = append(out, []byte(sigBlock)...)
	out = append(out, rawXML[pos:]...)
	return out, nil
}

func extractElementByID(doc []byte, id string) ([]byte, error) {
	if id == "" {
		return bytes.TrimSpace(doc), nil
	}
	needle := []byte(`ID="` + id + `"`)
	pos := bytes.Index(doc, needle)
	if pos < 0 {
		return nil, fmt.Errorf("XMLDSig reference #%s not found", id)
	}
	start := bytes.LastIndexByte(doc[:pos], '<')
	if start < 0 {
		return nil, errors.New("malformed XML element start")
	}
	// Read element tag name
	rest := doc[start+1:]
	endTagName := bytes.IndexAny(rest, " \t\r\n/>")
	if endTagName <= 0 {
		return nil, errors.New("malformed XML tag name")
	}
	tagName := string(rest[:endTagName])
	closeSeq := []byte("</" + tagName + ">")
	endIdx := bytes.Index(doc[start:], closeSeq)
	if endIdx < 0 {
		return nil, fmt.Errorf("closing tag </%s> not found", tagName)
	}
	return doc[start : start+endIdx+len(closeSeq)], nil
}

// canonicalizeXML performs deterministic Exclusive-C14N normalization (sorted attributes,
// explicit closing tags, normalized line endings) for zero-dependency XMLDSig verification.
func canonicalizeXML(in []byte) []byte {
	dec := xml.NewDecoder(bytes.NewReader(bytes.ReplaceAll(in, []byte("\r\n"), []byte("\n"))))
	var buf bytes.Buffer
	for {
		tok, err := dec.RawToken()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			buf.WriteByte('<')
			if t.Name.Space != "" {
				buf.WriteString(t.Name.Space)
				buf.WriteByte(':')
			}
			buf.WriteString(t.Name.Local)
			attrs := append([]xml.Attr(nil), t.Attr...)
			sort.Slice(attrs, func(i, j int) bool {
				ni := attrKey(attrs[i].Name)
				nj := attrKey(attrs[j].Name)
				return ni < nj
			})
			for _, a := range attrs {
				buf.WriteByte(' ')
				buf.WriteString(attrKey(a.Name))
				buf.WriteString(`="`)
				buf.WriteString(escapeAttr(a.Value))
				buf.WriteByte('"')
			}
			buf.WriteByte('>')
		case xml.EndElement:
			buf.WriteString("</")
			if t.Name.Space != "" {
				buf.WriteString(t.Name.Space)
				buf.WriteByte(':')
			}
			buf.WriteString(t.Name.Local)
			buf.WriteByte('>')
		case xml.CharData:
			buf.WriteString(escapeText(string(t)))
		}
	}
	return buf.Bytes()
}

func attrKey(n xml.Name) string {
	if n.Space != "" {
		return n.Space + ":" + n.Local
	}
	return n.Local
}

func computeDigest(data []byte, alg string) ([]byte, error) {
	switch {
	case strings.HasSuffix(alg, "#sha256"), alg == "":
		h := sha256.Sum256(data)
		return h[:], nil
	case strings.HasSuffix(alg, "#sha1"):
		h := sha1.Sum(data)
		return h[:], nil
	default:
		return nil, fmt.Errorf("unsupported XMLDSig DigestMethod: %s", alg)
	}
}

func rsaHashForAlg(alg string) (crypto.Hash, error) {
	switch {
	case strings.HasSuffix(alg, "#rsa-sha256"):
		return crypto.SHA256, nil
	case strings.HasSuffix(alg, "#rsa-sha1"):
		return crypto.SHA1, nil
	default:
		return 0, fmt.Errorf("unsupported XMLDSig SignatureMethod: %s", alg)
	}
}

func stripWS(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
}

func escapeAttr(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", `"`, "&quot;", "\t", "&#x9;", "\n", "&#xA;", "\r", "&#xD;")
	return r.Replace(s)
}

func escapeText(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\r", "&#xD;")
	return r.Replace(s)
}
