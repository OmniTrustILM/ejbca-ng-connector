package request_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
)

func TestIdentity_Strings(t *testing.T) {
	id := request.Identity{
		DN: []request.Entry{
			{Type: "CN", Value: "a, b+c=d"},
			{Type: "O", Value: `Q"uo\te<>;`},
			{Type: "OU", Value: " lead"},
			{Type: "L", Value: "#tag"},
			{Type: "ST", Value: "trail "},
			{Type: "CN", Value: "second"},
		},
		SAN: []request.Entry{{Type: "dNSName", Value: "a.example"}, {Type: "rfc822Name", Value: "a@example.com"}},
	}
	assert.Equal(t, `CN=a\, b\+c\=d,O=Q\"uo\\te\<\>\;,OU=\ lead,L=\#tag,ST=trail\ ,CN=second`, id.DNString())
	assert.Equal(t, "dNSName=a.example, rfc822Name=a@example.com", id.SANString())
	assert.Equal(t, "a, b+c=d", id.CN())

	hostile := request.Identity{SAN: []request.Entry{
		{Type: "dNSName", Value: "a.example, upn=admin@corp"},
		{Type: "uniformResourceIdentifier", Value: `https://x/a\b+c`},
	}}
	assert.Equal(t, `dNSName=a.example\, upn\=admin@corp, uniformResourceIdentifier=https://x/a\\b\+c`, hostile.SANString())

	empty := request.Identity{}
	assert.Empty(t, empty.DNString())
	assert.Empty(t, empty.SANString())
	assert.Empty(t, empty.CN())
}

func TestOIDTable(t *testing.T) {
	for oid, code := range map[string]string{
		"2.5.4.3": "CN", "2.5.4.5": "SN", "2.5.4.4": "SURNAME", "2.5.4.42": "GIVENNAME", "2.5.4.43": "INITIALS",
		"2.5.4.12": "T", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C", "2.5.4.8": "ST", "2.5.4.7": "L",
		"2.5.4.9": "STREET", "2.5.4.17": "POSTALCODE", "1.2.840.113549.1.9.1": "E",
		"0.9.2342.19200300.100.1.1": "UID", "0.9.2342.19200300.100.1.25": "DC", "2.5.4.97": "ORGANIZATIONIDENTIFIER",
	} {
		got, ok := request.DNCode(oid)
		assert.True(t, ok, oid)
		assert.Equal(t, code, got)
		back, ok := request.DNOID(code)
		assert.True(t, ok, code)
		assert.Equal(t, oid, back)
	}
	_, ok := request.DNCode("1.2.3.4")
	assert.False(t, ok)
	_, ok = request.DNOID("NOPE")
	assert.False(t, ok)
}
