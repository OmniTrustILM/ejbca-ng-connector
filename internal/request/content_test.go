package request_test

import (
	"errors"
	"net/http"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
)

func san(t mdl.GeneralNameType, v string) mdl.GeneralNameEntry {
	return mdl.GeneralNameEntry{Type: t, Value: v}
}

func otherName(oid, v string, enc *mdl.ExtensionValueEncoding) mdl.GeneralNameEntry {
	return mdl.GeneralNameEntry{Type: mdl.GENERALNAMETYPE_OTHER_NAME, Value: v, OtherNameOid: &oid, ValueEncoding: enc}
}

func TestFromContent(t *testing.T) {
	utf8 := mdl.EXTENSIONVALUEENCODING_UTF8_STRING
	id, err := request.FromContent(&mdl.X509RequestContent{
		Subject: []mdl.RdnEntry{
			{Type: "CN", Value: "host, inc"},
			{Type: "ou", Value: "Eng"},
			{Type: "2.5.4.10", Value: "Acme"},
			{Type: " C ", Value: "SE"},
			{Type: "L", Value: "  "},
		},
		SubjectAltNames: []mdl.GeneralNameEntry{
			san(mdl.GENERALNAMETYPE_DNS, "a.example"),
			san(mdl.GENERALNAMETYPE_EMAIL, "a@example.com"),
			san(mdl.GENERALNAMETYPE_IP, "2001:0db8::0001"),
			san(mdl.GENERALNAMETYPE_URI, "https://a.example/x"),
			otherName("1.3.6.1.4.1.311.20.2.3", "alice@corp.example", &utf8),
			otherName("1.3.6.1.4.1.311.20.2.3", "bob@corp.example", nil),
			san(mdl.GENERALNAMETYPE_REGISTERED_ID, "1.2.3.4"),
			san(mdl.GENERALNAMETYPE_DIRECTORY_NAME, "CN=Dir,O=Acme"),
			san(mdl.GENERALNAMETYPE_DNS, ""),
		},
		KeyUsage:         []mdl.CertificateKeyUsage{mdl.CERTIFICATEKEYUSAGE_DIGITAL_SIGNATURE},
		ExtendedKeyUsage: []string{"1.3.6.1.5.5.7.3.1"},
	})
	require.NoError(t, err)
	assert.Equal(t, []request.Entry{
		{Type: "CN", Value: "host, inc"}, {Type: "OU", Value: "Eng"}, {Type: "O", Value: "Acme"}, {Type: "C", Value: "SE"},
	}, id.DN, "content order kept, blank values skipped, codes and OIDs mapped")
	assert.Equal(t, []request.Entry{
		{Type: "dNSName", Value: "a.example"},
		{Type: "rfc822Name", Value: "a@example.com"},
		{Type: "iPAddress", Value: "2001:db8::1"},
		{Type: "uniformResourceIdentifier", Value: "https://a.example/x"},
		{Type: "upn", Value: "alice@corp.example"},
		{Type: "upn", Value: "bob@corp.example"},
		{Type: "registeredID", Value: "1.2.3.4"},
		{Type: "directoryName", Value: "CN=Dir,O=Acme"},
	}, id.SAN)
	assert.Equal(t, `CN=host\, inc,OU=Eng,O=Acme,C=SE`, id.DNString())
	assert.Equal(t, `dNSName=a.example, rfc822Name=a@example.com, iPAddress=2001:db8::1, `+
		`uniformResourceIdentifier=https://a.example/x, upn=alice@corp.example, upn=bob@corp.example, `+
		`registeredID=1.2.3.4, directoryName=CN=Dir\,O=Acme`, id.SANString(),
		"a directory name keeps its own separators, only its commas are escaped")

	empty, err := request.FromContent(&mdl.X509RequestContent{})
	require.NoError(t, err)
	assert.Equal(t, request.Identity{}, empty)
}

func TestFromContent_Refused(t *testing.T) {
	octet := mdl.EXTENSIONVALUEENCODING_OCTET_STRING
	for name, tc := range map[string]struct {
		content mdl.X509RequestContent
		detail  string
	}{
		"unknown RDN code": {mdl.X509RequestContent{Subject: []mdl.RdnEntry{{Type: "PSEUDONYM", Value: "x"}}},
			"the request content subject contains the unsupported attribute PSEUDONYM"},
		"unknown RDN OID": {mdl.X509RequestContent{Subject: []mdl.RdnEntry{{Type: "2.5.4.65", Value: "x"}}},
			"the request content subject contains the unsupported attribute 2.5.4.65"},
		"control character in RDN": {mdl.X509RequestContent{Subject: []mdl.RdnEntry{{Type: "CN", Value: "a\nb"}}},
			"the request content subject contains a value that is not text"},
		"invalid UTF-8 in RDN": {mdl.X509RequestContent{Subject: []mdl.RdnEntry{{Type: "CN", Value: "a\xffb"}}},
			"the request content subject contains a value that is not text"},
		"control character in DNS": {mdl.X509RequestContent{SubjectAltNames: []mdl.GeneralNameEntry{
			san(mdl.GENERALNAMETYPE_DNS, "a\x00.example")}},
			"the request content subject alternative name dns is not text"},
		"non-ASCII e-mail": {mdl.X509RequestContent{SubjectAltNames: []mdl.GeneralNameEntry{
			san(mdl.GENERALNAMETYPE_EMAIL, "ä@example.com")}},
			"the request content subject alternative name email is not text"},
		"control character in UPN": {mdl.X509RequestContent{SubjectAltNames: []mdl.GeneralNameEntry{
			otherName("1.3.6.1.4.1.311.20.2.3", "a\tb", nil)}},
			"the request content subject alternative name otherName is not text"},
		"bad IP": {mdl.X509RequestContent{SubjectAltNames: []mdl.GeneralNameEntry{
			san(mdl.GENERALNAMETYPE_IP, "10.0.0")}},
			"the request content subject alternative name ip is not an IP address"},
		"bad registered ID": {mdl.X509RequestContent{SubjectAltNames: []mdl.GeneralNameEntry{
			san(mdl.GENERALNAMETYPE_REGISTERED_ID, "x.y")}},
			"the request content subject alternative name registeredId is not an OID"},
		"backslash in directory name": {mdl.X509RequestContent{SubjectAltNames: []mdl.GeneralNameEntry{
			san(mdl.GENERALNAMETYPE_DIRECTORY_NAME, `CN=a\,b`)}},
			"the request content subject alternative name directoryName contains a backslash or a double quote"},
		"double quote in directory name": {mdl.X509RequestContent{SubjectAltNames: []mdl.GeneralNameEntry{
			san(mdl.GENERALNAMETYPE_DIRECTORY_NAME, `CN="a"`)}},
			"the request content subject alternative name directoryName contains a backslash or a double quote"},
		"other otherName": {mdl.X509RequestContent{SubjectAltNames: []mdl.GeneralNameEntry{
			otherName("1.3.6.1.5.2.2", "x", nil)}},
			"the request content subject alternative name otherName 1.3.6.1.5.2.2 is not supported"},
		"otherName without OID": {mdl.X509RequestContent{SubjectAltNames: []mdl.GeneralNameEntry{
			san(mdl.GENERALNAMETYPE_OTHER_NAME, "x")}},
			"the request content subject alternative name otherName has no otherNameOid"},
		"UPN not UTF8String": {mdl.X509RequestContent{SubjectAltNames: []mdl.GeneralNameEntry{
			otherName("1.3.6.1.4.1.311.20.2.3", "a@b", &octet)}},
			"the request content subject alternative name otherName must be a UTF8String"},
		"unknown SAN type": {mdl.X509RequestContent{SubjectAltNames: []mdl.GeneralNameEntry{
			san("x400Address", "x")}},
			"the request content subject alternative name type x400Address is not supported"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := request.FromContent(&tc.content)
			var se *shared.Error
			require.True(t, errors.As(err, &se), "%v", err)
			assert.Equal(t, http.StatusBadRequest, se.Status)
			assert.Equal(t, "INVALID_REQUEST", se.ErrorCode)
			assert.Equal(t, tc.detail, se.Detail)
		})
	}
}
