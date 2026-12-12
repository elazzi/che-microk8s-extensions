// SPDX-License-Identifier: EPL-2.0

// Package samlsp implements a zero-dependency, clean-room SAML 2.0 Service Provider
// (SP Metadata XML, HTTP-Redirect AuthnRequest with 5-minute replay/InResponseTo tracking,
// HTTP-POST ACS parsing with strict DOM-verified RSA-SHA256/384/512 XMLDSig verification
// eliminating XML Signature Wrapping [XSW], Assertion ID replay cache, Conditions/Audience/
// Destination/Recipient enforcement, and attribute extraction for username + groups).
package samlsp

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxSAMLXMLBytes = 2 << 20 // 2 MiB
	maxXMLDepth     = 64
	bearerMethodURI = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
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

// Service manages SAML 2.0 AuthnRequest replay state, Assertion ID replay cache, and verifies SAML 2.0 assertions.
type Service struct {
	mu                 sync.Mutex
	requestIDs         sync.Map // requestID (string) -> expiresAt (time.Time)
	consumedAssertions map[string]time.Time
	Now                func() time.Time
	ClockSkew          time.Duration
}

// NewService returns a configured SAML 2.0 Service.
func NewService() *Service {
	return &Service{
		consumedAssertions: make(map[string]time.Time),
		Now:                time.Now,
		ClockSkew:          2 * time.Minute,
	}
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// ExportState returns non-expired SAML AuthnRequest IDs (for SP-initiated InResponseTo validation)
// and consumed Assertion IDs (for multi-replica replay protection) as unix-seconds expiry maps.
func (s *Service) ExportState() (requestIDs map[string]int64, consumedAssertions map[string]int64) {
	now := s.now()
	requestIDs = make(map[string]int64)
	s.requestIDs.Range(func(k, v any) bool {
		id, kOk := k.(string)
		exp, vOk := v.(time.Time)
		if !kOk || !vOk || now.After(exp) {
			s.requestIDs.Delete(k)
			return true
		}
		requestIDs[id] = exp.Unix()
		return true
	})

	s.mu.Lock()
	consumedAssertions = make(map[string]int64, len(s.consumedAssertions))
	for id, exp := range s.consumedAssertions {
		if now.After(exp) {
			delete(s.consumedAssertions, id)
			continue
		}
		consumedAssertions[id] = exp.Unix()
	}
	s.mu.Unlock()
	return requestIDs, consumedAssertions
}

// ImportState synchronizes multi-replica SAML AuthnRequest IDs and consumed Assertion IDs from
// unix-seconds expiry maps. When requestIDs is non-nil, active requestIDs are replaced with the
// non-expired entries (so consumed InResponseTo IDs are invalidated across replicas); non-expired
// consumedAssertions are merged so replay protection is monotonic across replicas.
func (s *Service) ImportState(requestIDs map[string]int64, consumedAssertions map[string]int64) {
	now := s.now()
	if requestIDs != nil {
		s.requestIDs.Range(func(k, _ any) bool {
			if id, ok := k.(string); !ok {
				s.requestIDs.Delete(k)
			} else if expUnix, keep := requestIDs[id]; !keep || !now.Before(time.Unix(expUnix, 0)) {
				s.requestIDs.Delete(k)
			}
			return true
		})
		for id, expUnix := range requestIDs {
			if strings.TrimSpace(id) == "" {
				continue
			}
			exp := time.Unix(expUnix, 0).UTC()
			if now.Before(exp) {
				s.requestIDs.Store(id, exp)
			}
		}
	}

	s.mu.Lock()
	if s.consumedAssertions == nil {
		s.consumedAssertions = make(map[string]time.Time)
	}
	for id, exp := range s.consumedAssertions {
		if now.After(exp) {
			delete(s.consumedAssertions, id)
		}
	}
	for id, expUnix := range consumedAssertions {
		if strings.TrimSpace(id) == "" {
			continue
		}
		exp := time.Unix(expUnix, 0).UTC()
		if !now.Before(exp) {
			continue
		}
		if prev, exists := s.consumedAssertions[id]; !exists || exp.After(prev) {
			s.consumedAssertions[id] = exp
		}
	}
	s.mu.Unlock()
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
// eliminating XML Signature Wrapping (XSW) by parsing a single strict DOM tree, rejecting
// >1 Assertion, >1 Signature, duplicate IDs, empty Reference.URI, or SHA-1 algorithms,
// unmarshaling the Assertion strictly from the verified signed subtree bytes, enforcing
// Destination, SubjectConfirmationData (bearer Method, Recipient == ACSURL, NotOnOrAfter),
// Conditions + AudienceRestriction == EntityID, InResponseTo, and Assertion ID replay cache.
func (s *Service) Authenticate(samlResponseB64 string, cfg Config) (*AssertionResult, error) {
	trimmedB64 := strings.TrimSpace(samlResponseB64)
	if len(trimmedB64) > maxSAMLXMLBytes*2 {
		return nil, errors.New("SAMLResponse exceeds maximum permitted size")
	}
	rawXML, err := base64.StdEncoding.DecodeString(trimmedB64)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 SAMLResponse: %w", err)
	}
	if len(rawXML) > maxSAMLXMLBytes {
		return nil, errors.New("decoded SAMLResponse exceeds maximum permitted size")
	}
	entityID := strings.TrimSpace(cfg.EntityID)
	if entityID == "" {
		return nil, errors.New("saml entity_id is required")
	}
	acsURL := strings.TrimSpace(cfg.ACSURL)
	if acsURL == "" {
		return nil, errors.New("saml acs_url is required")
	}
	idpCert, err := ParseIDPCertificate(cfg.IDPCertificate)
	if err != nil {
		return nil, err
	}

	// Parse into a single strict DOM tree and verify XMLDSig over root <Response> or sole <Assertion>.
	verifiedRespBytes, verifiedAssertionBytes, err := verifyAndExtractSignedSAML(rawXML, idpCert)
	if err != nil {
		return nil, fmt.Errorf("SAML XML signature verification failed: %w", err)
	}

	var resp xmlResponse
	if err := xml.Unmarshal(verifiedRespBytes, &resp); err != nil {
		return nil, fmt.Errorf("parse verified SAMLResponse XML: %w", err)
	}
	if resp.Status.StatusCode.Value == "" || !strings.HasSuffix(resp.Status.StatusCode.Value, ":Success") {
		return nil, fmt.Errorf("SAML IdP returned non-success status: %s", resp.Status.StatusCode.Value)
	}
	if dest := strings.TrimSpace(resp.Destination); dest != acsURL {
		return nil, fmt.Errorf("SAML Response Destination %q does not match ACS URL %q", dest, acsURL)
	}

	// Unmarshal the Assertion strictly from the verified canonicalized signed subtree bytes.
	var assertion xmlAssertion
	if err := xml.Unmarshal(verifiedAssertionBytes, &assertion); err != nil {
		return nil, fmt.Errorf("parse verified SAML Assertion XML: %w", err)
	}
	assertionID := strings.TrimSpace(assertion.ID)
	if assertionID == "" {
		return nil, errors.New("SAML Assertion missing required ID attribute")
	}

	now := s.now()
	skew := s.ClockSkew
	if skew <= 0 {
		skew = 2 * time.Minute
	}

	// Require non-nil <Conditions>, valid NotOnOrAfter/NotBefore, and <AudienceRestriction> matching EntityID.
	if assertion.Conditions == nil {
		return nil, errors.New("SAML Assertion missing required <Conditions>")
	}
	if strings.TrimSpace(assertion.Conditions.NotOnOrAfter) == "" {
		return nil, errors.New("SAML Assertion <Conditions> missing required NotOnOrAfter")
	}
	condNotOnOrAfter, err := time.Parse(time.RFC3339, strings.TrimSpace(assertion.Conditions.NotOnOrAfter))
	if err != nil {
		return nil, fmt.Errorf("invalid Conditions NotOnOrAfter: %w", err)
	}
	if !now.Add(-skew).Before(condNotOnOrAfter) {
		return nil, errors.New("SAML assertion has expired")
	}
	if nb := strings.TrimSpace(assertion.Conditions.NotBefore); nb != "" {
		condNotBefore, err := time.Parse(time.RFC3339, nb)
		if err != nil {
			return nil, fmt.Errorf("invalid Conditions NotBefore: %w", err)
		}
		if now.Add(skew).Before(condNotBefore) {
			return nil, errors.New("SAML assertion is not yet valid")
		}
	}
	if len(assertion.Conditions.AudienceRestrictions) == 0 {
		return nil, errors.New("SAML Assertion missing required <AudienceRestriction>")
	}
	for _, ar := range assertion.Conditions.AudienceRestrictions {
		matched := false
		for _, aud := range ar.Audiences {
			if strings.TrimSpace(aud) == entityID {
				matched = true
				break
			}
		}
		if !matched {
			return nil, fmt.Errorf("SAML assertion audience does not match entity_id %q", entityID)
		}
	}

	// Validate bearer SubjectConfirmation & SubjectConfirmationData (Recipient == ACSURL, NotOnOrAfter, InResponseTo).
	respInRespTo := strings.TrimSpace(resp.InResponseTo)
	if assertion.Subject == nil || len(assertion.Subject.Confirmations) == 0 {
		return nil, errors.New("SAML Assertion missing required <SubjectConfirmation>")
	}
	bearerVerified := false
	var scInRespTo string
	for _, sc := range assertion.Subject.Confirmations {
		method := strings.TrimSpace(sc.Method)
		if method != bearerMethodURI {
			continue
		}
		if sc.Data == nil {
			continue
		}
		if strings.TrimSpace(sc.Data.Recipient) != acsURL {
			return nil, fmt.Errorf("SAML SubjectConfirmationData Recipient %q does not match ACS URL %q", sc.Data.Recipient, acsURL)
		}
		scExpiryStr := strings.TrimSpace(sc.Data.NotOnOrAfter)
		if scExpiryStr == "" {
			return nil, errors.New("SAML SubjectConfirmationData missing required NotOnOrAfter")
		}
		scExpiry, err := time.Parse(time.RFC3339, scExpiryStr)
		if err != nil {
			return nil, fmt.Errorf("invalid SubjectConfirmationData NotOnOrAfter: %w", err)
		}
		if !now.Add(-skew).Before(scExpiry) {
			return nil, errors.New("SAML SubjectConfirmationData has expired")
		}
		if scNB := strings.TrimSpace(sc.Data.NotBefore); scNB != "" {
			tNB, err := time.Parse(time.RFC3339, scNB)
			if err != nil {
				return nil, fmt.Errorf("invalid SubjectConfirmationData NotBefore: %w", err)
			}
			if now.Add(skew).Before(tNB) {
				return nil, errors.New("SAML SubjectConfirmationData is not yet valid")
			}
		}
		scInRespTo = strings.TrimSpace(sc.Data.InResponseTo)
		if respInRespTo != "" && scInRespTo != "" && scInRespTo != respInRespTo {
			return nil, errors.New("SAML Response InResponseTo does not match SubjectConfirmationData InResponseTo")
		}
		bearerVerified = true
		break
	}
	if !bearerVerified {
		return nil, errors.New("SAML Assertion lacks valid bearer SubjectConfirmationData")
	}

	// InResponseTo replay check
	inRespTo := respInRespTo
	if inRespTo == "" {
		inRespTo = scInRespTo
	}
	if inRespTo != "" {
		if scInRespTo != inRespTo {
			return nil, errors.New("SAML bearer SubjectConfirmationData missing matching InResponseTo")
		}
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

	// Consumed Assertion ID replay cache (prevents replay in both SP-initiated and IdP-initiated modes).
	replayUntil := condNotOnOrAfter.Add(skew)
	if minUntil := now.Add(10 * time.Minute); replayUntil.Before(minUntil) {
		replayUntil = minUntil
	}
	if err := s.consumeAssertionID(assertionID, now, replayUntil); err != nil {
		return nil, err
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

func (s *Service) consumeAssertionID(assertionID string, now, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.consumedAssertions == nil {
		s.consumedAssertions = make(map[string]time.Time)
	}
	for id, exp := range s.consumedAssertions {
		if now.After(exp) {
			delete(s.consumedAssertions, id)
		}
	}
	if exp, exists := s.consumedAssertions[assertionID]; exists && !now.After(exp) {
		return fmt.Errorf("replayed SAML Assertion ID %q rejected", assertionID)
	}
	s.consumedAssertions[assertionID] = expiresAt
	return nil
}

// --- XML Structures ---

type xmlResponse struct {
	ID           string    `xml:"ID,attr"`
	InResponseTo string    `xml:"InResponseTo,attr"`
	Destination  string    `xml:"Destination,attr"`
	Status       xmlStatus `xml:"Status"`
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
	Method string `xml:"Method,attr"`
	Data   *struct {
		NotBefore    string `xml:"NotBefore,attr"`
		NotOnOrAfter string `xml:"NotOnOrAfter,attr"`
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
	SignedInfo     []xmlSignedInfo `xml:"SignedInfo"`
	SignatureValue string          `xml:"SignatureValue"`
}

type xmlSignedInfo struct {
	CanonicalizationMethod struct {
		Algorithm string `xml:"Algorithm,attr"`
	} `xml:"CanonicalizationMethod"`
	SignatureMethod struct {
		Algorithm string `xml:"Algorithm,attr"`
	} `xml:"SignatureMethod"`
	References []struct {
		URI          string `xml:"URI,attr"`
		DigestMethod struct {
			Algorithm string `xml:"Algorithm,attr"`
		} `xml:"DigestMethod"`
		DigestValue string `xml:"DigestValue"`
	} `xml:"Reference"`
}

// --- Strict Zero-Dependency XML DOM & Exclusive-C14N Verifier ---

type domChild struct {
	elem *domNode
	text string
}

type domNode struct {
	name       xml.Name
	attrs      []xml.Attr
	children   []domChild
	parent     *domNode
	hasComment bool
}

func (n *domNode) attrValue(local string) (string, bool) {
	for _, a := range n.attrs {
		if a.Name.Space == "" && a.Name.Local == local {
			return a.Value, true
		}
	}
	return "", false
}

func parseStrictDOM(raw []byte) (*domNode, map[string]*domNode, error) {
	normalized := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	normalized = bytes.ReplaceAll(normalized, []byte("\r"), []byte("\n"))
	dec := xml.NewDecoder(bytes.NewReader(normalized))

	var (
		roots   []*domNode
		stack   []*domNode
		byID    = make(map[string]*domNode)
	)

	for {
		tok, err := dec.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("malformed XML token: %w", err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			return nil, nil, errors.New("XML directives (DOCTYPE/ENTITY) are forbidden in SAML responses")
		case xml.ProcInst:
			if len(stack) > 0 {
				return nil, nil, errors.New("unexpected XML processing instruction inside element")
			}
		case xml.Comment:
			if len(stack) > 0 {
				stack[len(stack)-1].hasComment = true
			}
		case xml.StartElement:
			if len(stack)+1 > maxXMLDepth {
				return nil, nil, errors.New("XML nesting depth exceeds maximum limit")
			}
			node := &domNode{
				name:  t.Name,
				attrs: append([]xml.Attr(nil), t.Attr...),
			}
			// Enforce globally unique ID attributes (case-insensitive ID/Id/id detection prevents XSW ID shadowing).
			seenIDOnElem := false
			for _, a := range node.attrs {
				if a.Name.Space == "" && (a.Name.Local == "ID" || a.Name.Local == "Id" || a.Name.Local == "id") {
					if seenIDOnElem {
						return nil, nil, errors.New("element contains multiple ID attributes")
					}
					seenIDOnElem = true
					idVal := strings.TrimSpace(a.Value)
					if idVal == "" {
						return nil, nil, errors.New("empty XML ID attribute is not permitted")
					}
					if _, dup := byID[idVal]; dup {
						return nil, nil, fmt.Errorf("duplicate XML ID attribute %q rejected (XSW protection)", idVal)
					}
					if a.Name.Local == "ID" {
						byID[idVal] = node
					} else {
						// Reserve Id/id values too so no other element can shadow them.
						byID[idVal] = nil
					}
				}
			}
			if len(stack) == 0 {
				roots = append(roots, node)
			} else {
				parent := stack[len(stack)-1]
				node.parent = parent
				parent.children = append(parent.children, domChild{elem: node})
			}
			stack = append(stack, node)
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, nil, errors.New("unexpected closing XML tag")
			}
			top := stack[len(stack)-1]
			if top.name.Space != t.Name.Space || top.name.Local != t.Name.Local {
				return nil, nil, fmt.Errorf("mismatched closing XML tag </%s>, expected </%s>", attrKey(t.Name), attrKey(top.name))
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) == 0 {
				if len(bytes.TrimSpace(t)) != 0 {
					return nil, nil, errors.New("unexpected character data outside root XML element")
				}
				continue
			}
			top := stack[len(stack)-1]
			top.children = append(top.children, domChild{text: string(t)})
		}
	}

	if len(stack) != 0 {
		return nil, nil, errors.New("unclosed XML elements at EOF")
	}
	if len(roots) != 1 {
		return nil, nil, fmt.Errorf("expected exactly 1 root XML element, got %d", len(roots))
	}
	return roots[0], byID, nil
}

func collectNodesByLocalName(n *domNode, local string, out *[]*domNode) {
	if n.name.Local == local {
		*out = append(*out, n)
	}
	for _, ch := range n.children {
		if ch.elem != nil {
			collectNodesByLocalName(ch.elem, local, out)
		}
	}
}

func canonicalizeDOMNode(n *domNode, skip *domNode, buf *bytes.Buffer) error {
	if n == nil || n == skip {
		return nil
	}
	// Reject XML comments inside NameID to prevent comment-truncation confusion attacks (CVE-2018-0489).
	if n.name.Local == "NameID" && n.hasComment {
		return errors.New("XML comments inside <NameID> are forbidden")
	}
	buf.WriteByte('<')
	if n.name.Space != "" {
		buf.WriteString(n.name.Space)
		buf.WriteByte(':')
	}
	buf.WriteString(n.name.Local)

	attrs := append([]xml.Attr(nil), n.attrs...)
	sort.Slice(attrs, func(i, j int) bool {
		return attrKey(attrs[i].Name) < attrKey(attrs[j].Name)
	})
	for _, a := range attrs {
		buf.WriteByte(' ')
		buf.WriteString(attrKey(a.Name))
		buf.WriteString(`="`)
		buf.WriteString(escapeAttr(a.Value))
		buf.WriteByte('"')
	}
	buf.WriteByte('>')

	for _, ch := range n.children {
		if ch.elem != nil {
			if ch.elem == skip {
				continue
			}
			if err := canonicalizeDOMNode(ch.elem, skip, buf); err != nil {
				return err
			}
		} else if ch.text != "" {
			buf.WriteString(escapeText(ch.text))
		}
	}

	buf.WriteString("</")
	if n.name.Space != "" {
		buf.WriteString(n.name.Space)
		buf.WriteByte(':')
	}
	buf.WriteString(n.name.Local)
	buf.WriteByte('>')
	return nil
}

// verifyAndExtractSignedSAML parses rawXML once into a strict DOM tree, enforces single-Assertion
// and single-Signature structural invariants, verifies RSA-SHA256/384/512 XMLDSig over either
// root <Response> or the sole direct-child <Assertion>, and returns canonicalized verified bytes
// for <Response> and <Assertion>.
func verifyAndExtractSignedSAML(rawXML []byte, cert *x509.Certificate) ([]byte, []byte, error) {
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, nil, errors.New("IdP certificate public key must be RSA")
	}
	if pub.N.BitLen() < 2048 {
		return nil, nil, fmt.Errorf("IdP RSA key length %d bits is below 2048-bit minimum", pub.N.BitLen())
	}

	root, byID, err := parseStrictDOM(rawXML)
	if err != nil {
		return nil, nil, err
	}
	if root.name.Local != "Response" {
		return nil, nil, fmt.Errorf("root element must be Response, got %q", root.name.Local)
	}

	var assertions []*domNode
	collectNodesByLocalName(root, "Assertion", &assertions)
	if len(assertions) == 0 {
		return nil, nil, errors.New("SAMLResponse contains no Assertion")
	}
	if len(assertions) > 1 {
		return nil, nil, fmt.Errorf("SAMLResponse contains %d Assertions; multiple Assertions rejected (XSW protection)", len(assertions))
	}
	assertionNode := assertions[0]
	if assertionNode.parent != root {
		return nil, nil, errors.New("SAML Assertion must be a direct child of root Response (XSW protection)")
	}

	var signatures []*domNode
	collectNodesByLocalName(root, "Signature", &signatures)
	if len(signatures) == 0 {
		return nil, nil, errors.New("missing XMLDSig <Signature> element")
	}
	if len(signatures) > 1 {
		return nil, nil, fmt.Errorf("SAMLResponse contains %d <Signature> elements; multiple Signatures rejected (XSW protection)", len(signatures))
	}
	sigNode := signatures[0]
	sigParent := sigNode.parent
	if sigParent != root && sigParent != assertionNode {
		return nil, nil, errors.New("XMLDSig <Signature> must be a direct child of root <Response> or sole <Assertion> (XSW protection)")
	}

	var signedInfoNodes []*domNode
	for _, ch := range sigNode.children {
		if ch.elem != nil && ch.elem.name.Local == "SignedInfo" {
			signedInfoNodes = append(signedInfoNodes, ch.elem)
		}
	}
	if len(signedInfoNodes) != 1 {
		return nil, nil, errors.New("XMLDSig <Signature> must contain exactly one direct <SignedInfo> child")
	}
	signedInfoNode := signedInfoNodes[0]

	var sigBuf bytes.Buffer
	if err := canonicalizeDOMNode(sigNode, nil, &sigBuf); err != nil {
		return nil, nil, err
	}
	var sig xmlSignature
	if err := xml.Unmarshal(sigBuf.Bytes(), &sig); err != nil {
		return nil, nil, fmt.Errorf("parse <Signature>: %w", err)
	}
	if len(sig.SignedInfo) != 1 || len(sig.SignedInfo[0].References) != 1 {
		return nil, nil, errors.New("XMLDSig <SignedInfo> must contain exactly one <Reference>")
	}
	si := sig.SignedInfo[0]
	if c14nAlg := strings.TrimSpace(si.CanonicalizationMethod.Algorithm); strings.Contains(c14nAlg, "WithComments") {
		return nil, nil, fmt.Errorf("XMLDSig CanonicalizationMethod with comments (%s) is not permitted", c14nAlg)
	}

	rawURI := strings.TrimSpace(si.References[0].URI)
	if rawURI == "" || !strings.HasPrefix(rawURI, "#") || len(rawURI) < 2 {
		return nil, nil, fmt.Errorf("XMLDSig Reference URI %q must be a non-empty same-document #ID reference", rawURI)
	}
	refID := rawURI[1:]
	parentID, hasParentID := sigParent.attrValue("ID")
	if !hasParentID || strings.TrimSpace(parentID) == "" || parentID != refID || byID[refID] != sigParent {
		return nil, nil, fmt.Errorf("XMLDSig Reference URI #%s does not match immediate parent ID %q (XSW protection)", refID, parentID)
	}

	// 1. Canonicalize signed parent element (with enveloped <Signature> skipped) and verify DigestValue.
	var targetC14N bytes.Buffer
	if err := canonicalizeDOMNode(sigParent, sigNode, &targetC14N); err != nil {
		return nil, nil, err
	}
	expectedDigest, err := base64.StdEncoding.DecodeString(stripWS(si.References[0].DigestValue))
	if err != nil {
		return nil, nil, fmt.Errorf("decode DigestValue: %w", err)
	}
	actualDigest, err := computeDigest(targetC14N.Bytes(), strings.TrimSpace(si.References[0].DigestMethod.Algorithm))
	if err != nil {
		return nil, nil, err
	}
	if subtle.ConstantTimeCompare(actualDigest, expectedDigest) != 1 {
		return nil, nil, errors.New("XMLDSig DigestValue mismatch (assertion or response was modified)")
	}

	// 2. Canonicalize <SignedInfo> and verify RSA signature.
	var siC14N bytes.Buffer
	if err := canonicalizeDOMNode(signedInfoNode, nil, &siC14N); err != nil {
		return nil, nil, err
	}
	sigVal, err := base64.StdEncoding.DecodeString(stripWS(sig.SignatureValue))
	if err != nil {
		return nil, nil, fmt.Errorf("decode SignatureValue: %w", err)
	}
	hashAlg, err := rsaHashForAlg(strings.TrimSpace(si.SignatureMethod.Algorithm))
	if err != nil {
		return nil, nil, err
	}
	h := hashAlg.New()
	_, _ = h.Write(siC14N.Bytes())
	if err := rsa.VerifyPKCS1v15(pub, hashAlg, h.Sum(nil), sigVal); err != nil {
		return nil, nil, fmt.Errorf("RSA PKCS#1 v1.5 verification failed: %w", err)
	}

	// 3. Produce verified canonicalized bytes strictly from the verified DOM subtrees.
	var respC14N, assertC14N bytes.Buffer
	if err := canonicalizeDOMNode(root, sigNode, &respC14N); err != nil {
		return nil, nil, err
	}
	if err := canonicalizeDOMNode(assertionNode, sigNode, &assertC14N); err != nil {
		return nil, nil, err
	}
	return respC14N.Bytes(), assertC14N.Bytes(), nil
}

// SignXMLForTest signs an element with the given ID using enveloped RSA-SHA256 XMLDSig
// (used by tests and local mock SAML IdPs).
func SignXMLForTest(rawXML []byte, refID string, key *rsa.PrivateKey) ([]byte, error) {
	if strings.TrimSpace(refID) == "" {
		return nil, errors.New("refID is required")
	}
	_, byID, err := parseStrictDOM(rawXML)
	if err != nil {
		return nil, err
	}
	targetNode := byID[refID]
	if targetNode == nil {
		return nil, fmt.Errorf("XMLDSig reference #%s not found", refID)
	}
	var targetC14N bytes.Buffer
	if err := canonicalizeDOMNode(targetNode, nil, &targetC14N); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(targetC14N.Bytes())
	digestB64 := base64.StdEncoding.EncodeToString(sum[:])

	signedInfo := fmt.Sprintf(
		`<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod><ds:Reference URI="#%s"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>%s</ds:DigestValue></ds:Reference></ds:SignedInfo>`,
		refID, digestB64,
	)
	siC14N, err := canonicalizeXMLStrict([]byte(signedInfo))
	if err != nil {
		return nil, err
	}
	siHash := sha256.Sum256(siC14N)
	sigRaw, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, siHash[:])
	if err != nil {
		return nil, err
	}
	sigBlock := fmt.Sprintf(
		`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">%s<ds:SignatureValue>%s</ds:SignatureValue></ds:Signature>`,
		signedInfo, base64.StdEncoding.EncodeToString(sigRaw),
	)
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

func canonicalizeXMLStrict(in []byte) ([]byte, error) {
	root, _, err := parseStrictDOM(in)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := canonicalizeDOMNode(root, nil, &buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func attrKey(n xml.Name) string {
	if n.Space != "" {
		return n.Space + ":" + n.Local
	}
	return n.Local
}

func computeDigest(data []byte, alg string) ([]byte, error) {
	switch {
	case strings.HasSuffix(alg, "#sha256"):
		h := sha256.Sum256(data)
		return h[:], nil
	case strings.HasSuffix(alg, "#sha384"):
		h := sha512.Sum384(data)
		return h[:], nil
	case strings.HasSuffix(alg, "#sha512"):
		h := sha512.Sum512(data)
		return h[:], nil
	case strings.HasSuffix(alg, "#sha1"), alg == "":
		return nil, fmt.Errorf("weak or missing XMLDSig DigestMethod rejected: %q", alg)
	default:
		return nil, fmt.Errorf("unsupported XMLDSig DigestMethod: %s", alg)
	}
}

func rsaHashForAlg(alg string) (crypto.Hash, error) {
	switch {
	case strings.HasSuffix(alg, "#rsa-sha256"):
		return crypto.SHA256, nil
	case strings.HasSuffix(alg, "#rsa-sha384"):
		return crypto.SHA384, nil
	case strings.HasSuffix(alg, "#rsa-sha512"):
		return crypto.SHA512, nil
	case strings.HasSuffix(alg, "#rsa-sha1"), alg == "":
		return 0, fmt.Errorf("weak or missing XMLDSig SignatureMethod rejected: %q", alg)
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
