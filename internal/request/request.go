// Package request parses certificate requests into the subject and subject
// alternative names EJBCA is given, and keeps that model for every operation
// that builds, validates or describes an enrollment.
package request

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/cvc"
)

// Request is a parsed certificate request: the DER the CA is given and the
// identity it asks for.
type Request struct {
	DER      []byte
	Identity Identity
}

var oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

// Invalid returns an INVALID_REQUEST error with a fixed detail; a parser's
// own message is never passed on.
func Invalid(detail string) *shared.Error {
	e := *authority.ErrInvalidRequest
	e.Detail = detail
	return &e
}

// Parse decodes b64, the Base64 (or PEM) of a certificate request in format,
// and extracts its identity. A request that does not parse, or whose PKCS#10
// signature does not verify, is refused with ErrInvalidRequest. A CVC
// signature is not verified; EJBCA does that.
func Parse(b64 string, format mdl.CertificateRequestFormat) (Request, error) {
	return parse(b64, format, true)
}

// Decode decodes and checks a request as Parse does, without extracting its
// identity: for when the identity comes from elsewhere, so a subject the
// connector cannot map does not matter. It returns the DER.
func Decode(b64 string, format mdl.CertificateRequestFormat) ([]byte, error) {
	r, err := parse(b64, format, false)
	return r.DER, err
}

func parse(b64 string, format mdl.CertificateRequestFormat, identity bool) (Request, error) {
	switch format {
	case mdl.CERTIFICATEREQUESTFORMAT_PKCS10:
		return parseDecoded(b64, identity, parsePKCS10)
	case mdl.CERTIFICATEREQUESTFORMAT_CRMF:
		return parseDecoded(b64, identity, parseCRMF)
	case mdl.CERTIFICATEREQUESTFORMAT_CVC:
		return parseDecoded(b64, identity, parseCVC)
	default:
		return Request{}, Invalid("the certificate request format is not supported")
	}
}

func parseDecoded(b64 string, identity bool, parse func([]byte, bool) (Identity, error)) (Request, error) {
	der, err := decodeBase64(b64)
	if err != nil {
		return Request{}, err
	}
	id, err := parse(der, identity)
	if err != nil {
		return Request{}, err
	}
	return Request{DER: der, Identity: id}, nil
}

// parseCVC checks the structure of a CVC request, plain or authenticated, and
// when identity is set maps its holder reference to the end entity subject
// EJBCA builds the holder reference from: the mnemonic as CN, the country as C.
func parseCVC(der []byte, identity bool) (Identity, error) {
	req, err := cvc.ParseRequest(der)
	if err != nil {
		return Identity{}, Invalid("the certificate request is not a valid CVC request")
	}
	if !identity {
		return Identity{}, nil
	}
	country, mnemonic, _, err := cvc.SplitHolderReference(req.HolderReference)
	if err != nil {
		return Identity{}, Invalid("the CVC holder reference is malformed")
	}
	return Identity{DN: []Entry{{Type: "CN", Value: mnemonic}, {Type: "C", Value: country}}}, nil
}

func decodeBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "-----BEGIN") {
		block, _ := pem.Decode([]byte(s))
		if block == nil {
			return nil, Invalid("the certificate request is not valid base64")
		}
		return block.Bytes, nil
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		return nil, Invalid("the certificate request is not valid base64")
	}
	return der, nil
}

// parsePKCS10 checks a PKCS#10 request and its signature and, when identity
// is set, extracts its identity.
func parsePKCS10(der []byte, identity bool) (Identity, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return Identity{}, Invalid("the certificate request is not a valid PKCS#10 request")
	}
	if err := csr.CheckSignature(); err != nil {
		return Identity{}, Invalid("the certificate request signature is not valid")
	}
	if !identity {
		return Identity{}, nil
	}
	var rdn pkix.RDNSequence
	if rest, err := asn1.Unmarshal(csr.RawSubject, &rdn); err != nil || len(rest) > 0 {
		return Identity{}, Invalid("the certificate request is not a valid PKCS#10 request")
	}
	return identityOf(rdn, csr.Extensions)
}

// identityOf builds the identity from a subject and the requested extensions.
func identityOf(rdn pkix.RDNSequence, exts []pkix.Extension) (Identity, error) {
	dn, err := nameEntries(rdn, "the subject")
	if err != nil {
		return Identity{}, err
	}
	var san []Entry
	for _, e := range exts {
		if e.Id.Equal(oidSubjectAltName) {
			if san, err = sanEntries(e.Value); err != nil {
				return Identity{}, err
			}
		}
	}
	return Identity{DN: dn, SAN: san}, nil
}

// nameEntries flattens a name into EJBCA entries, most specific first; what
// names it in errors.
func nameEntries(rdn pkix.RDNSequence, what string) ([]Entry, error) {
	var entries []Entry
	for _, set := range rdn {
		for _, atv := range set {
			oid := atv.Type.String()
			code, ok := DNCode(oid)
			if !ok {
				return nil, Invalid(what + " contains the unsupported attribute " + oid)
			}
			value, ok := atv.Value.(string)
			if !ok || !text(value) {
				return nil, Invalid(what + " contains a value that is not text")
			}
			entries = append(entries, Entry{Type: code, Value: value})
		}
	}
	slices.Reverse(entries)
	return entries, nil
}

// GeneralName context tags (RFC 5280).
const (
	sanOtherName     = 0
	sanRFC822        = 1
	sanDNS           = 2
	sanX400          = 3
	sanDirectoryName = 4
	sanEDIParty      = 5
	sanURI           = 6
	sanIP            = 7
	sanRegisteredID  = 8
)

// otherName type ids EJBCA carries besides the UPN.
const (
	xmppAddrOID            = "1.3.6.1.5.5.7.8.5"
	srvNameOID             = "1.3.6.1.5.5.7.8.7"
	permanentIdentifierOID = "1.3.6.1.5.5.7.8.3"
	guidOID                = "1.3.6.1.4.1.311.25.1"
	krb5PrincipalOID       = "1.3.6.1.5.2.2"
)

var (
	errSANInvalid = Invalid("the subject alternative name extension is not valid")
	errSANNotText = Invalid("the subject alternative name extension holds a value that is not text")
)

// sanEntries decodes the value of a subjectAltName extension. A name type
// EJBCA does not carry is refused rather than dropped.
func sanEntries(value []byte) ([]Entry, error) {
	names, err := sequenceChildren(value)
	if err != nil {
		return nil, errSANInvalid
	}
	entries := make([]Entry, 0, len(names))
	for _, n := range names {
		e, err := sanEntry(n)
		if err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// sanEntry maps one GeneralName to its EJBCA entry.
func sanEntry(n asn1.RawValue) (Entry, error) {
	if n.Class != asn1.ClassContextSpecific {
		return Entry{}, errSANInvalid
	}
	if (n.Tag == sanRFC822 || n.Tag == sanDNS || n.Tag == sanURI) && !printableASCII(n.Bytes) {
		return Entry{}, errSANNotText
	}
	switch n.Tag {
	case sanOtherName:
		return otherNameEntry(n.Bytes)
	case sanRFC822:
		return Entry{Type: "rfc822Name", Value: string(n.Bytes)}, nil
	case sanDNS:
		return Entry{Type: "dNSName", Value: string(n.Bytes)}, nil
	case sanURI:
		return Entry{Type: "uniformResourceIdentifier", Value: string(n.Bytes)}, nil
	case sanIP:
		if len(n.Bytes) != net.IPv4len && len(n.Bytes) != net.IPv6len {
			return Entry{}, errSANInvalid
		}
		return Entry{Type: "iPAddress", Value: net.IP(n.Bytes).String()}, nil
	case sanDirectoryName:
		return directoryNameEntry(n.Bytes)
	case sanRegisteredID:
		var oid asn1.ObjectIdentifier
		if _, err := asn1.UnmarshalWithParams(n.FullBytes, &oid, "tag:8"); err != nil {
			return Entry{}, errSANInvalid
		}
		return Entry{Type: "registeredID", Value: oid.String()}, nil
	case sanX400:
		return Entry{}, Invalid("the subject alternative name type x400Address is not supported")
	case sanEDIParty:
		return Entry{}, Invalid("the subject alternative name type ediPartyName is not supported")
	}
	return Entry{}, errSANInvalid
}

// directoryNameEntry renders the Name of a directoryName as an EJBCA DN, most
// specific first. A value that would need escaping is refused: EJBCA reads
// the DN out of the subjectAltName string.
func directoryNameEntry(content []byte) (Entry, error) {
	var rdn pkix.RDNSequence
	if rest, err := asn1.Unmarshal(content, &rdn); err != nil || len(rest) > 0 {
		return Entry{}, errSANInvalid
	}
	dn, err := nameEntries(rdn, "the subject alternative name directoryName")
	if err != nil {
		return Entry{}, err
	}
	value := Identity{DN: dn}.DNString()
	if strings.Contains(value, `\`) {
		return Entry{}, Invalid("the subject alternative name directoryName contains a character that needs escaping")
	}
	return Entry{Type: "directoryName", Value: value}, nil
}

// otherNameEntry reads the content of an otherName (a type id and a [0]
// EXPLICIT value) of a type EJBCA carries: UPN, XMPP address, SRV name,
// permanent identifier, GUID or Kerberos principal.
func otherNameEntry(content []byte) (Entry, error) {
	parts, err := children(content)
	if err != nil || len(parts) != 2 {
		return Entry{}, errSANInvalid
	}
	var oid asn1.ObjectIdentifier
	if rest, err := asn1.Unmarshal(parts[0].FullBytes, &oid); err != nil || len(rest) > 0 {
		return Entry{}, errSANInvalid
	}
	if parts[1].Class != asn1.ClassContextSpecific || parts[1].Tag != 0 || !parts[1].IsCompound {
		return Entry{}, errSANInvalid
	}
	var value asn1.RawValue
	if rest, err := asn1.Unmarshal(parts[1].Bytes, &value); err != nil || len(rest) > 0 {
		return Entry{}, errSANInvalid
	}
	switch oid.String() {
	case upnOID:
		return stringOtherName("upn", value, asn1.TagUTF8String)
	case xmppAddrOID:
		return stringOtherName("xmppAddr", value, asn1.TagUTF8String)
	case srvNameOID:
		return stringOtherName("srvName", value, asn1.TagIA5String)
	case permanentIdentifierOID:
		return permanentIdentifierEntry(value)
	case guidOID:
		if value.Class != asn1.ClassUniversal || value.Tag != asn1.TagOctetString || len(value.Bytes) == 0 {
			return Entry{}, errSANInvalid
		}
		return Entry{Type: "guid", Value: hex.EncodeToString(value.Bytes)}, nil
	case krb5PrincipalOID:
		return krb5PrincipalEntry(value)
	}
	return Entry{}, Invalid("the subject alternative name otherName " + oid.String() + " is not supported")
}

// stringOtherName returns the entry of an otherName whose value is a string
// of the universal type tag.
func stringOtherName(code string, value asn1.RawValue, tag int) (Entry, error) {
	if value.Class != asn1.ClassUniversal || value.Tag != tag || !text(string(value.Bytes)) {
		return Entry{}, errSANNotText
	}
	return Entry{Type: code, Value: string(value.Bytes)}, nil
}

// krb5PrincipalEntry renders a KRB5PrincipalName (RFC 4556), a [0] realm and
// a [1] PrincipalName whose [1] holds the name components, the way EJBCA
// reads it: components joined by "/", then "@" and the realm. EJBCA splits at
// the last "@" and at every "/", so a realm with "@" or a component with "/"
// is refused.
func krb5PrincipalEntry(value asn1.RawValue) (Entry, error) {
	fields, err := rawSequenceChildren(value)
	if err != nil || len(fields) != 2 {
		return Entry{}, errSANInvalid
	}
	realm, err := explicitGeneralStrings(fields[0], 0, false)
	if err != nil {
		return Entry{}, err
	}
	principal, err := explicitChildren(fields[1], 1)
	if err != nil || len(principal) != 2 || !explicitInteger(principal[0], 0) {
		return Entry{}, errSANInvalid
	}
	names, err := explicitGeneralStrings(principal[1], 1, true)
	if err != nil {
		return Entry{}, err
	}
	if len(names) == 0 {
		return Entry{}, errSANInvalid
	}
	if strings.Contains(realm[0], "@") || slices.ContainsFunc(names, func(n string) bool { return strings.Contains(n, "/") }) {
		return Entry{}, Invalid("the subject alternative name krb5principal cannot be written for EJBCA")
	}
	return Entry{Type: "krb5principal", Value: strings.Join(names, "/") + "@" + realm[0]}, nil
}

// explicitChildren returns the elements of the SEQUENCE inside the EXPLICIT
// context tag n of v.
func explicitChildren(v asn1.RawValue, n int) ([]asn1.RawValue, error) {
	if v.Class != asn1.ClassContextSpecific || v.Tag != n || !v.IsCompound {
		return nil, errSANInvalid
	}
	items, err := sequenceChildren(v.Bytes)
	if err != nil {
		return nil, errSANInvalid
	}
	return items, nil
}

// explicitInteger reports whether v is an INTEGER inside the EXPLICIT context
// tag n.
func explicitInteger(v asn1.RawValue, n int) bool {
	var i int64
	if v.Class != asn1.ClassContextSpecific || v.Tag != n || !v.IsCompound {
		return false
	}
	rest, err := asn1.Unmarshal(v.Bytes, &i)
	return err == nil && len(rest) == 0
}

// explicitGeneralStrings reads the GeneralString, or with seq the SEQUENCE OF
// GeneralString, inside the EXPLICIT context tag n of v.
func explicitGeneralStrings(v asn1.RawValue, n int, seq bool) ([]string, error) {
	var items []asn1.RawValue
	if seq {
		var err error
		if items, err = explicitChildren(v, n); err != nil {
			return nil, err
		}
	} else {
		if v.Class != asn1.ClassContextSpecific || v.Tag != n || !v.IsCompound {
			return nil, errSANInvalid
		}
		var item asn1.RawValue
		if rest, err := asn1.Unmarshal(v.Bytes, &item); err != nil || len(rest) > 0 {
			return nil, errSANInvalid
		}
		items = []asn1.RawValue{item}
	}
	out := make([]string, len(items))
	for i, item := range items {
		if item.Class != asn1.ClassUniversal || item.Tag != asn1.TagGeneralString {
			return nil, errSANInvalid
		}
		if !text(string(item.Bytes)) {
			return nil, errSANNotText
		}
		out[i] = string(item.Bytes)
	}
	return out, nil
}

// permanentIdentifierEntry renders a PermanentIdentifier (RFC 4043), an
// optional UTF8String value and an optional assigner OID, the way EJBCA
// reads it: value/assigner.
func permanentIdentifierEntry(value asn1.RawValue) (Entry, error) {
	parts, err := rawSequenceChildren(value)
	if err != nil || len(parts) > 2 {
		return Entry{}, errSANInvalid
	}
	var identifier, assigner string
	for i, p := range parts {
		switch {
		case i == 0 && p.Class == asn1.ClassUniversal && p.Tag == asn1.TagUTF8String:
			if !text(string(p.Bytes)) {
				return Entry{}, errSANNotText
			}
			identifier = string(p.Bytes)
		case assigner == "" && p.Class == asn1.ClassUniversal && p.Tag == asn1.TagOID:
			var oid asn1.ObjectIdentifier
			if _, err := asn1.Unmarshal(p.FullBytes, &oid); err != nil {
				return Entry{}, errSANInvalid
			}
			assigner = oid.String()
		default:
			return Entry{}, errSANInvalid
		}
	}
	return Entry{Type: "permanentIdentifier", Value: identifier + "/" + assigner}, nil
}

// Context tags of the CRMF CertTemplate fields that carry the identity.
const (
	templateSubject    = 5
	templateExtensions = 9
)

// parseCRMF reads the first CertReqMsg of a CertReqMessages (RFC 4211): its
// CertRequest holds the CertTemplate with the subject and the extensions.
func parseCRMF(der []byte, identity bool) (Identity, error) {
	id, err := crmfIdentity(der, identity)
	var se *shared.Error
	if err != nil && !errors.As(err, &se) {
		return Identity{}, Invalid("the certificate request is not a valid CRMF request")
	}
	return id, err
}

var errMalformedCRMF = errors.New("malformed CRMF")

func crmfIdentity(der []byte, identity bool) (Identity, error) {
	messages, err := sequenceChildren(der)
	if err != nil || len(messages) == 0 {
		return Identity{}, errMalformedCRMF
	}
	msg, err := rawSequenceChildren(messages[0])
	if err != nil || len(msg) == 0 {
		return Identity{}, errMalformedCRMF
	}
	certReq, err := rawSequenceChildren(msg[0])
	if err != nil || len(certReq) < 2 {
		return Identity{}, errMalformedCRMF
	}
	template, err := rawSequenceChildren(certReq[1])
	if err != nil {
		return Identity{}, errMalformedCRMF
	}
	if !identity {
		return Identity{}, nil
	}
	return templateIdentity(template)
}

// templateIdentity reads the subject and the extensions of a CertTemplate.
func templateIdentity(template []asn1.RawValue) (Identity, error) {
	var rdn pkix.RDNSequence
	var exts []pkix.Extension
	for _, f := range template {
		if f.Class != asn1.ClassContextSpecific {
			continue
		}
		switch f.Tag {
		case templateSubject:
			if rest, err := asn1.Unmarshal(f.Bytes, &rdn); err != nil || len(rest) > 0 {
				return Identity{}, errMalformedCRMF
			}
		case templateExtensions:
			var err error
			if exts, err = extensions(f.Bytes); err != nil {
				return Identity{}, errMalformedCRMF
			}
		}
	}
	return identityOf(rdn, exts)
}

// extensions decodes the concatenated Extension elements of an implicitly
// tagged Extensions field.
func extensions(content []byte) ([]pkix.Extension, error) {
	items, err := children(content)
	if err != nil {
		return nil, err
	}
	exts := make([]pkix.Extension, len(items))
	for n, item := range items {
		if _, err := asn1.Unmarshal(item.FullBytes, &exts[n]); err != nil {
			return nil, err
		}
	}
	return exts, nil
}

// sequenceChildren decodes der, which must be exactly one SEQUENCE, into the
// elements it holds.
func sequenceChildren(der []byte) ([]asn1.RawValue, error) {
	var v asn1.RawValue
	rest, err := asn1.Unmarshal(der, &v)
	if err != nil || len(rest) > 0 {
		return nil, fmt.Errorf("not a single element")
	}
	return rawSequenceChildren(v)
}

func rawSequenceChildren(v asn1.RawValue) ([]asn1.RawValue, error) {
	if v.Class != asn1.ClassUniversal || v.Tag != asn1.TagSequence || !v.IsCompound {
		return nil, fmt.Errorf("not a sequence")
	}
	return children(v.Bytes)
}

func children(content []byte) ([]asn1.RawValue, error) {
	var out []asn1.RawValue
	for rest := content; len(rest) > 0; {
		var v asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// printableASCII reports whether b is IA5 text without control characters,
// the only content a DNS name, e-mail address or URI SAN may have.
func printableASCII(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}
