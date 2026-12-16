package request_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"net"
	"net/url"
	"os"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k
}

func makeCSR(t *testing.T, tpl *x509.CertificateRequest) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, tpl, newKey(t))
	require.NoError(t, err)
	return der
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func requireInvalid(t *testing.T, err error) *shared.Error {
	t.Helper()
	var se *shared.Error
	require.True(t, errors.As(err, &se), "want *shared.Error, got %v", err)
	assert.Equal(t, "INVALID_REQUEST", se.ErrorCode)
	return se
}

func TestParse_PKCS10(t *testing.T) {
	u, _ := url.Parse("https://a.example/x")
	der := makeCSR(t, &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "alice", Organization: []string{"Acme"}, Country: []string{"CZ"},
			SerialNumber: "42",
		},
		DNSNames:       []string{"a.example", "b.example"},
		EmailAddresses: []string{"alice@example.com"},
		IPAddresses:    []net.IP{net.ParseIP("10.0.0.1"), net.ParseIP("2001:db8::1")},
		URIs:           []*url.URL{u},
	})

	r, err := request.Parse(b64(der), mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	require.NoError(t, err)
	assert.Equal(t, der, r.DER)
	assert.Equal(t, []request.Entry{
		{Type: "SN", Value: "42"}, {Type: "CN", Value: "alice"}, {Type: "O", Value: "Acme"}, {Type: "C", Value: "CZ"},
	}, r.Identity.DN, "entries are in RFC 4514 order, most specific first")
	assert.Equal(t, []request.Entry{
		{Type: "dNSName", Value: "a.example"}, {Type: "dNSName", Value: "b.example"},
		{Type: "rfc822Name", Value: "alice@example.com"},
		{Type: "iPAddress", Value: "10.0.0.1"}, {Type: "iPAddress", Value: "2001:db8::1"},
		{Type: "uniformResourceIdentifier", Value: "https://a.example/x"},
	}, r.Identity.SAN)
	assert.Equal(t, "alice", r.Identity.CN())
}

func TestParse_PKCS10PEMAndWhitespace(t *testing.T) {
	der := makeCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "alice"}})
	enc := b64(der)
	r, err := request.Parse(enc[:20]+"\r\n"+enc[20:]+"\n", mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	require.NoError(t, err)
	assert.Equal(t, "alice", r.Identity.CN())

	pemText := "-----BEGIN CERTIFICATE REQUEST-----\n" + enc + "\n-----END CERTIFICATE REQUEST-----\n"
	r, err = request.Parse(pemText, mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	require.NoError(t, err)
	assert.Equal(t, der, r.DER)
}

func TestParse_PKCS10EmptySubjectAndNoSAN(t *testing.T) {
	der := makeCSR(t, &x509.CertificateRequest{DNSNames: []string{"only.example"}})
	r, err := request.Parse(b64(der), mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	require.NoError(t, err)
	assert.Empty(t, r.Identity.DN)
	assert.Equal(t, "dNSName=only.example", r.Identity.SANString())
}

func TestParse_PKCS10BadSignature(t *testing.T) {
	der := makeCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "alice"}})
	der[len(der)-1] ^= 0xff
	_, err := request.Parse(b64(der), mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	se := requireInvalid(t, err)
	assert.Equal(t, "the certificate request signature is not valid", se.Detail)
}

// sanName is a GeneralName of the given context tag around content.
func sanName(tag int, compound bool, content []byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: compound, Bytes: content}
}

// parseSAN parses a request of format whose subjectAltName holds names.
func parseSAN(t *testing.T, format mdl.CertificateRequestFormat, names ...asn1.RawValue) (request.Request, error) {
	t.Helper()
	san := mustMarshal(t, names)
	if format == mdl.CERTIFICATEREQUESTFORMAT_CRMF {
		ext := mustMarshal(t, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san})
		return request.Parse(b64(crmfMessage(t, sanName(9, true, ext))), format)
	}
	der := makeCSR(t, &x509.CertificateRequest{
		Subject:         pkix.Name{CommonName: "alice"},
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san}},
	})
	return request.Parse(b64(der), format)
}

var uploadFormats = []mdl.CertificateRequestFormat{mdl.CERTIFICATEREQUESTFORMAT_PKCS10, mdl.CERTIFICATEREQUESTFORMAT_CRMF}

var (
	oidXMPP      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 8, 5}
	oidSRV       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 8, 7}
	oidPermanent = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 8, 3}
)

var (
	oidGUID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 25, 1}
	oidKRB5 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 2}
)

func octetString(b []byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagOctetString, Bytes: b}
}

// explicit wraps v in a context tag n, EXPLICIT.
func explicit(t *testing.T, n int, v any) asn1.RawValue {
	t.Helper()
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: n, IsCompound: true, Bytes: mustMarshal(t, v)}
}

// krb5Name is a KRB5PrincipalName (RFC 4556) of realm and name components,
// name type NT-PRINCIPAL.
func krb5Name(t *testing.T, realm string, names ...string) asn1.RawValue {
	t.Helper()
	general := func(s string) asn1.RawValue {
		return asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagGeneralString, Bytes: []byte(s)}
	}
	components := make([]any, len(names))
	for i, n := range names {
		components[i] = general(n)
	}
	principal := sequence(t, explicit(t, 0, 1), explicit(t, 1, sequence(t, components...)))
	return sequence(t, explicit(t, 0, general(realm)), explicit(t, 1, principal))
}

func ia5String(s string) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagIA5String, Bytes: []byte(s)}
}

func sequence(t *testing.T, parts ...any) asn1.RawValue {
	t.Helper()
	var content []byte
	for _, p := range parts {
		content = append(content, mustMarshal(t, p)...)
	}
	return asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: content}
}

func TestParse_SANTypes(t *testing.T) {
	dir := pkix.Name{CommonName: "Dir", Organization: []string{"Org"}}.ToRDNSequence()
	names := []asn1.RawValue{
		sanName(2, false, []byte("a.example")),
		sanName(4, true, mustMarshal(t, dir)),
		sanName(8, false, mustMarshal(t, asn1.ObjectIdentifier{1, 2, 3, 4})[2:]),
		otherNameGN(t, oidXMPP, utf8String("user@xmpp.example")),
		otherNameGN(t, oidSRV, ia5String("_xmpp.example.com")),
		otherNameGN(t, oidPermanent, sequence(t, utf8String("ID-123"), asn1.ObjectIdentifier{1, 2, 3, 5})),
		otherNameGN(t, oidPermanent, sequence(t, utf8String("ID-456"))),
		otherNameGN(t, oidPermanent, sequence(t, asn1.ObjectIdentifier{1, 2, 3, 6})),
		otherNameGN(t, oidGUID, octetString([]byte{0x01, 0xab, 0xcd, 0xef})),
		otherNameGN(t, oidKRB5, krb5Name(t, "CORP.EXAMPLE", "host", "dc1.corp.example")),
	}
	for _, format := range uploadFormats {
		t.Run(string(format), func(t *testing.T) {
			r, err := parseSAN(t, format, names...)
			require.NoError(t, err)
			assert.Equal(t, []request.Entry{
				{Type: "dNSName", Value: "a.example"},
				{Type: "directoryName", Value: "CN=Dir,O=Org"},
				{Type: "registeredID", Value: "1.2.3.4"},
				{Type: "xmppAddr", Value: "user@xmpp.example"},
				{Type: "srvName", Value: "_xmpp.example.com"},
				{Type: "permanentIdentifier", Value: "ID-123/1.2.3.5"},
				{Type: "permanentIdentifier", Value: "ID-456/"},
				{Type: "permanentIdentifier", Value: "/1.2.3.6"},
				{Type: "guid", Value: "01abcdef"},
				{Type: "krb5principal", Value: "host/dc1.corp.example@CORP.EXAMPLE"},
			}, r.Identity.SAN)
			assert.Equal(t, `dNSName=a.example, directoryName=CN=Dir\,O=Org, registeredID=1.2.3.4, `+
				`xmppAddr=user@xmpp.example, srvName=_xmpp.example.com, permanentIdentifier=ID-123/1.2.3.5, `+
				`permanentIdentifier=ID-456/, permanentIdentifier=/1.2.3.6, guid=01abcdef, `+
				`krb5principal=host/dc1.corp.example@CORP.EXAMPLE`, r.Identity.SANString())
		})
	}
}

func TestParse_SANTypesRefused(t *testing.T) {
	notValid := "the subject alternative name extension is not valid"
	notText := "the subject alternative name extension holds a value that is not text"
	for name, tc := range map[string]struct {
		name   asn1.RawValue
		detail string
	}{
		"x400Address":  {sanName(3, true, mustMarshal(t, sequence(t))), "the subject alternative name type x400Address is not supported"},
		"ediPartyName": {sanName(5, true, mustMarshal(t, sequence(t))), "the subject alternative name type ediPartyName is not supported"},
		"unknown tag":  {sanName(9, false, []byte{1}), "the subject alternative name extension is not valid"},
		"not tagged":   {utf8String("a.example"), notValid},
		"otherName": {otherNameGN(t, asn1.ObjectIdentifier{1, 2, 3, 4}, utf8String("x")),
			"the subject alternative name otherName 1.2.3.4 is not supported"},
		"guid not an OCTET STRING":     {otherNameGN(t, oidGUID, utf8String("01ab")), notValid},
		"guid empty":                   {otherNameGN(t, oidGUID, octetString(nil)), notValid},
		"krb5principal not a sequence": {otherNameGN(t, oidKRB5, utf8String("a@B")), notValid},
		"krb5principal no name":        {otherNameGN(t, oidKRB5, krb5Name(t, "CORP.EXAMPLE")), notValid},
		"krb5principal realm with @": {otherNameGN(t, oidKRB5, krb5Name(t, "CORP@EXAMPLE", "alice")),
			"the subject alternative name krb5principal cannot be written for EJBCA"},
		"krb5principal name with /": {otherNameGN(t, oidKRB5, krb5Name(t, "CORP.EXAMPLE", "a/b")),
			"the subject alternative name krb5principal cannot be written for EJBCA"},
		"krb5principal name-string not a sequence": {otherNameGN(t, oidKRB5, sequence(t,
			explicit(t, 0, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagGeneralString, Bytes: []byte("R")}),
			explicit(t, 1, sequence(t, explicit(t, 0, 1), explicit(t, 1, 7))))), notValid},
		"krb5principal principal not a sequence": {otherNameGN(t, oidKRB5, sequence(t,
			explicit(t, 0, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagGeneralString, Bytes: []byte("R")}),
			explicit(t, 1, 7))), notValid},
		"krb5principal name type not an INTEGER": {otherNameGN(t, oidKRB5, sequence(t,
			explicit(t, 0, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagGeneralString, Bytes: []byte("R")}),
			explicit(t, 1, sequence(t, explicit(t, 0, utf8String("x")),
				explicit(t, 1, sequence(t, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagGeneralString, Bytes: []byte("a")})))))), notValid},
		"krb5principal not text":   {otherNameGN(t, oidKRB5, krb5Name(t, "CORP.EXAMPLE", "a\nb")), notText},
		"registeredID not an OID":  {sanName(8, false, []byte{0x80}), notValid},
		"directoryName not a Name": {sanName(4, true, mustMarshal(t, 7)), notValid},
		"directoryName attribute": {sanName(4, true, mustMarshal(t, pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{1, 2, 3}, Value: "x"}}})),
			"the subject alternative name directoryName contains the unsupported attribute 1.2.3"},
		"directoryName comma": {sanName(4, true, mustMarshal(t, pkix.Name{CommonName: "a,b"}.ToRDNSequence())),
			"the subject alternative name directoryName contains a character that needs escaping"},
		"directoryName not text": {sanName(4, true, mustMarshal(t, pkix.Name{CommonName: "a\nb"}.ToRDNSequence())),
			"the subject alternative name directoryName contains a value that is not text"},
		"xmppAddr not UTF8String":            {otherNameGN(t, oidXMPP, ia5String("u@x")), notText},
		"srvName not IA5String":              {otherNameGN(t, oidSRV, utf8String("_x.example")), notText},
		"srvName not text":                   {otherNameGN(t, oidSRV, ia5String("_x\n")), notText},
		"permanentIdentifier not a sequence": {otherNameGN(t, oidPermanent, utf8String("ID")), notValid},
		"permanentIdentifier extra":          {otherNameGN(t, oidPermanent, sequence(t, utf8String("ID"), 7)), notValid},
		"permanentIdentifier not text":       {otherNameGN(t, oidPermanent, sequence(t, utf8String("I\nD"))), notText},
	} {
		for _, format := range uploadFormats {
			t.Run(name+"/"+string(format), func(t *testing.T) {
				_, err := parseSAN(t, format, sanName(2, false, []byte("a.example")), tc.name)
				assert.Equal(t, tc.detail, requireInvalid(t, err).Detail)
			})
		}
	}
}

// otherNameGN is an otherName GeneralName of type oid around value.
func otherNameGN(t *testing.T, oid asn1.ObjectIdentifier, value asn1.RawValue) asn1.RawValue {
	t.Helper()
	explicit := mustMarshal(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true,
		Bytes: mustMarshal(t, value)})
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true,
		Bytes: append(mustMarshal(t, oid), explicit...)}
}

var oidUPN = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}

func utf8String(s string) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagUTF8String, Bytes: []byte(s)}
}

func TestParse_PKCS10UPN(t *testing.T) {
	san := mustMarshal(t, []asn1.RawValue{
		{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("a.example")},
		otherNameGN(t, oidUPN, utf8String("alice@corp.example")),
	})
	der := makeCSR(t, &x509.CertificateRequest{
		Subject:         pkix.Name{CommonName: "alice"},
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san}},
	})
	r, err := request.Parse(b64(der), mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	require.NoError(t, err)
	assert.Equal(t, "dNSName=a.example, upn=alice@corp.example", r.Identity.SANString())
}

func TestParse_CRMFUPN(t *testing.T) {
	san := mustMarshal(t, []asn1.RawValue{otherNameGN(t, oidUPN, utf8String("bob@corp.example"))})
	ext := mustMarshal(t, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san})
	field := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 9, IsCompound: true, Bytes: ext}
	r, err := request.Parse(b64(crmfMessage(t, field)), mdl.CERTIFICATEREQUESTFORMAT_CRMF)
	require.NoError(t, err)
	assert.Equal(t, []request.Entry{{Type: "upn", Value: "bob@corp.example"}}, r.Identity.SAN)
}

func TestParse_MalformedOtherName(t *testing.T) {
	for name, tc := range map[string]struct {
		name   asn1.RawValue
		detail string
	}{
		"no type id": {asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true,
			Bytes: mustMarshal(t, utf8String("x"))}, "the subject alternative name extension is not valid"},
		"value not explicit": {asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true,
			Bytes: append(mustMarshal(t, oidUPN), mustMarshal(t, utf8String("x"))...)},
			"the subject alternative name extension is not valid"},
		"upn not a UTF8String": {otherNameGN(t, oidUPN,
			asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagIA5String, Bytes: []byte("x@corp")}),
			"the subject alternative name extension holds a value that is not text"},
		"upn not text": {otherNameGN(t, oidUPN, utf8String("a\nb")),
			"the subject alternative name extension holds a value that is not text"},
	} {
		t.Run(name, func(t *testing.T) {
			san := mustMarshal(t, []asn1.RawValue{tc.name})
			ext := mustMarshal(t, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san})
			field := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 9, IsCompound: true, Bytes: ext}
			_, err := request.Parse(b64(crmfMessage(t, field)), mdl.CERTIFICATEREQUESTFORMAT_CRMF)
			se := requireInvalid(t, err)
			assert.Equal(t, tc.detail, se.Detail)
		})
	}
}

// crmfMessage builds a CertReqMessages with one CertReqMsg around the template fields.
func crmfMessage(t *testing.T, templateFields ...asn1.RawValue) []byte {
	t.Helper()
	var tpl []byte
	for _, f := range templateFields {
		b, err := asn1.Marshal(f)
		require.NoError(t, err)
		tpl = append(tpl, b...)
	}
	return crmfWrap(t, tpl)
}

func crmfWrap(t *testing.T, templateContent []byte) []byte {
	t.Helper()
	seq := func(content []byte) []byte {
		b, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: content})
		require.NoError(t, err)
		return b
	}
	id, err := asn1.Marshal(0)
	require.NoError(t, err)
	certReq := seq(append(id, seq(templateContent)...))
	return seq(seq(certReq))
}

func subjectField(t *testing.T, rdn pkix.RDNSequence) asn1.RawValue {
	t.Helper()
	name, err := asn1.Marshal(rdn)
	require.NoError(t, err)
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 5, IsCompound: true, Bytes: name}
}

func sanExtensionsField(t *testing.T) asn1.RawValue {
	t.Helper()
	san, err := asn1.Marshal([]asn1.RawValue{
		{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("c.example")},
		{Class: asn1.ClassContextSpecific, Tag: 1, Bytes: []byte("c@example.com")},
	})
	require.NoError(t, err)
	ext, err := asn1.Marshal(pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san})
	require.NoError(t, err)
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 9, IsCompound: true, Bytes: ext}
}

func TestParse_CRMF(t *testing.T) {
	subject := pkix.Name{CommonName: "crmf-user", Organization: []string{"Acme"}}.ToRDNSequence()
	der := crmfMessage(t, subjectField(t, subject), sanExtensionsField(t))

	r, err := request.Parse(b64(der), mdl.CERTIFICATEREQUESTFORMAT_CRMF)
	require.NoError(t, err)
	assert.Equal(t, der, r.DER)
	assert.Equal(t, []request.Entry{{Type: "CN", Value: "crmf-user"}, {Type: "O", Value: "Acme"}}, r.Identity.DN)
	assert.Equal(t, "dNSName=c.example, rfc822Name=c@example.com", r.Identity.SANString())
}

func TestParse_CRMFWithoutSubjectOrExtensions(t *testing.T) {
	version, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: []byte{2}})
	require.NoError(t, err)
	r, err := request.Parse(b64(crmfWrap(t, version)), mdl.CERTIFICATEREQUESTFORMAT_CRMF)
	require.NoError(t, err)
	assert.Empty(t, r.Identity.DN)
	assert.Empty(t, r.Identity.SAN)
}

func TestParse_CRMFMalformed(t *testing.T) {
	for name, der := range map[string][]byte{
		"empty sequence":     mustMarshal(t, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true}),
		"message not a seq":  mustMarshal(t, []int{1}),
		"no cert request":    mustMarshal(t, [][]int{{}}),
		"template not a seq": mustMarshal(t, [][][]int{{{1}}}),
		"trailing data":      append(crmfMessage(t), 0x00),
		"truncated":          crmfMessage(t)[:6],
	} {
		t.Run(name, func(t *testing.T) {
			_, err := request.Parse(b64(der), mdl.CERTIFICATEREQUESTFORMAT_CRMF)
			se := requireInvalid(t, err)
			assert.Equal(t, "the certificate request is not a valid CRMF request", se.Detail)
		})
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	require.NoError(t, err)
	return b
}

func TestParse_Malformed(t *testing.T) {
	_, err := request.Parse("!!!not base64", mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	assert.Equal(t, "the certificate request is not valid base64", requireInvalid(t, err).Detail)

	_, err = request.Parse(b64([]byte("hello")), mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	assert.Equal(t, "the certificate request is not a valid PKCS#10 request", requireInvalid(t, err).Detail)

	_, err = request.Parse("-----BEGIN CERTIFICATE REQUEST-----\n!!!\n-----END CERTIFICATE REQUEST-----", mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	assert.Equal(t, "the certificate request is not valid base64", requireInvalid(t, err).Detail)

	_, err = request.Parse(b64([]byte("hello")), "other")
	assert.Equal(t, "the certificate request format is not supported", requireInvalid(t, err).Detail)
}

func TestParse_UnknownSubjectOID(t *testing.T) {
	der := makeCSR(t, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "alice", ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: "x"},
		}},
	})
	_, err := request.Parse(b64(der), mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	se := requireInvalid(t, err)
	assert.Equal(t, "the subject contains the unsupported attribute 1.2.3.4", se.Detail)
}

func TestParse_SubjectValueTypes(t *testing.T) {
	subject := pkix.RDNSequence{
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "plain"}},
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 10}, Value: "multi"}, {Type: asn1.ObjectIdentifier{2, 5, 4, 11}, Value: "valued"}},
	}
	r, err := request.Parse(b64(crmfMessage(t, subjectField(t, subject))), mdl.CERTIFICATEREQUESTFORMAT_CRMF)
	require.NoError(t, err)
	assert.Equal(t, "OU=valued,O=multi,CN=plain", r.Identity.DNString(), "multi-valued RDNs are flattened")

	bad := pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: 7}}}
	_, err = request.Parse(b64(crmfMessage(t, subjectField(t, bad))), mdl.CERTIFICATEREQUESTFORMAT_CRMF)
	assert.Equal(t, "the subject contains a value that is not text", requireInvalid(t, err).Detail)
}

func TestParse_SubjectValuesMustBeText(t *testing.T) {
	for name, value := range map[string]string{"NUL": "a\x00b", "newline": "a\nb", "DEL": "a\x7fb"} {
		t.Run(name, func(t *testing.T) {
			der := makeCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: value}})
			_, err := request.Parse(b64(der), mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
			se := requireInvalid(t, err)
			assert.Equal(t, "the subject contains a value that is not text", se.Detail)
		})
	}
}

func TestParse_SANValuesMustBeText(t *testing.T) {
	for name, tag := range map[string]int{"dns": 2, "email": 1, "uri": 6} {
		t.Run(name, func(t *testing.T) {
			for _, bad := range [][]byte{{'a', 0xff, 'b'}, []byte("a\nb"), []byte("é.example")} {
				san := mustMarshal(t, []asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: tag, Bytes: bad}})
				ext := mustMarshal(t, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san})
				field := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 9, IsCompound: true, Bytes: ext}
				_, err := request.Parse(b64(crmfMessage(t, field)), mdl.CERTIFICATEREQUESTFORMAT_CRMF)
				se := requireInvalid(t, err)
				assert.Equal(t, "the subject alternative name extension holds a value that is not text", se.Detail)
			}
		})
	}
}

func TestDecode(t *testing.T) {
	unmapped := makeCSR(t, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "router", ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 2}, Value: "router.example"},
		}},
	})
	_, err := request.Parse(b64(unmapped), mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	_ = requireInvalid(t, err)
	der, err := request.Decode(b64(unmapped), mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	require.NoError(t, err, "the subject is not read")
	assert.Equal(t, unmapped, der)

	crmf := crmfMessage(t, subjectField(t, pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: "x"}}}))
	der, err = request.Decode(b64(crmf), mdl.CERTIFICATEREQUESTFORMAT_CRMF)
	require.NoError(t, err)
	assert.Equal(t, crmf, der)

	bad := makeCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "alice"}})
	bad[len(bad)-1] ^= 0xff
	_, err = request.Decode(b64(bad), mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	assert.Equal(t, "the certificate request signature is not valid", requireInvalid(t, err).Detail)
	_, err = request.Decode(b64(crmfMessage(t)[:6]), mdl.CERTIFICATEREQUESTFORMAT_CRMF)
	_ = requireInvalid(t, err)
	_, err = request.Decode("!!!", mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	_ = requireInvalid(t, err)
}

func cvcFixture(t *testing.T, name string) []byte {
	t.Helper()
	der, err := os.ReadFile("../cvc/testdata/" + name)
	require.NoError(t, err)
	return der
}

func TestParse_CVC(t *testing.T) {
	for _, name := range []string{"request-00001.cvreq", "request-authenticated-00004.cvreq"} {
		der := cvcFixture(t, name)
		r, err := request.Parse(b64(der), mdl.CERTIFICATEREQUESTFORMAT_CVC)
		require.NoError(t, err)
		assert.Equal(t, der, r.DER, "the whole request, wrapper included")
		assert.Equal(t, []request.Entry{{Type: "CN", Value: "ILMTERM"}, {Type: "C", Value: "SE"}}, r.Identity.DN)
		assert.Empty(t, r.Identity.SAN)
		assert.Equal(t, "CN=ILMTERM,C=SE", r.Identity.DNString())
	}
}

func TestParse_CVCMalformed(t *testing.T) {
	_, err := request.Parse(b64([]byte("hello")), mdl.CERTIFICATEREQUESTFORMAT_CVC)
	assert.Equal(t, "the certificate request is not a valid CVC request", requireInvalid(t, err).Detail)

	_, err = request.Parse("!!!", mdl.CERTIFICATEREQUESTFORMAT_CVC)
	assert.Equal(t, "the certificate request is not valid base64", requireInvalid(t, err).Detail)

	r, err := request.Parse(b64(cvcRequestWithHolder("SEA00001")), mdl.CERTIFICATEREQUESTFORMAT_CVC)
	require.NoError(t, err, "8 characters is the shortest holder reference")
	assert.Equal(t, "CN=A,C=SE", r.Identity.DNString())

	for name, chr := range map[string]string{"too short": "SE00001", "lowercase country": "seTERM00001"} {
		der := cvcRequestWithHolder(chr)
		_, err = request.Parse(b64(der), mdl.CERTIFICATEREQUESTFORMAT_CVC)
		se := requireInvalid(t, err)
		assert.Equal(t, "the CVC holder reference is malformed", se.Detail, name)
		assert.NotContains(t, se.Detail, chr)
		_, err = request.Decode(b64(der), mdl.CERTIFICATEREQUESTFORMAT_CVC)
		require.NoError(t, err, "Decode checks the structure only: %s", name)
	}
}

// cvcRequestWithHolder builds the smallest request structure: a body holding a
// holder reference.
func cvcRequestWithHolder(chr string) []byte {
	holder := append([]byte{0x5F, 0x20, byte(len(chr))}, chr...)
	body := append([]byte{0x7F, 0x4E, byte(len(holder))}, holder...)
	return append([]byte{0x7F, 0x21, byte(len(body))}, body...)
}

func TestDecode_CVC(t *testing.T) {
	der := cvcFixture(t, "request-p384-00005.cvreq")
	out, err := request.Decode(b64(der), mdl.CERTIFICATEREQUESTFORMAT_CVC)
	require.NoError(t, err)
	assert.Equal(t, der, out)

	_, err = request.Decode(b64(der[:40]), mdl.CERTIFICATEREQUESTFORMAT_CVC)
	assert.Equal(t, "the certificate request is not a valid CVC request", requireInvalid(t, err).Detail)
}
