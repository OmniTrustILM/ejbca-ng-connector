package ejbca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"software.sslmate.com/src/go-pkcs12"
)

func TestParseElement_Malformed(t *testing.T) {
	for name, b := range map[string][]byte{
		"empty":                 {},
		"high tag number":       {0x1f, 0x01, 0x00},
		"primitive indefinite":  {0x04, 0x80, 0x00, 0x00},
		"length of five bytes":  {0x04, 0x85, 0, 0, 0, 0, 1, 0},
		"length past the end":   {0x04, 0x05, 0x01},
		"huge four-byte length": {0x04, 0x84, 0xff, 0xff, 0xff, 0xff, 0x01},
		"length sign bit":       {0x04, 0x84, 0x80, 0x00, 0x00, 0x00, 0x01},
		"unterminated":          {0x30, 0x80, 0x04, 0x01, 0x01},
		"bad child":             {0x30, 0x02, 0x04, 0x05},
		"trailing bytes":        {0x04, 0x01, 0x01, 0x00},
		"too deep":              nested(maxDepth + 1),
		"segment not a string":  {0x24, 0x80, 0x02, 0x01, 0x01, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseOne(b)
			require.ErrorIs(t, err, errBER)
		})
	}
}

// nested returns depth+1 indefinite SEQUENCEs, one inside the other.
func nested(depth int) []byte {
	b := []byte{0x05, 0x00}
	for range depth {
		b = append(append([]byte{0x30, 0x80}, b...), 0, 0)
	}
	return b
}

func TestParseElement_DepthLimit(t *testing.T) {
	_, err := parseOne(nested(maxDepth))
	require.NoError(t, err)
	_, err = parseOne(nested(maxDepth + 1))
	require.ErrorIs(t, err, errBER)
}

func TestOctets_OnlyOctetStringSegments(t *testing.T) {
	e := element{tag: 0xa0, children: []element{{tag: tagOctetString, content: []byte("a")}, {tag: 0x02, content: []byte{1}}}}
	_, err := e.octets()
	require.ErrorIs(t, err, errBER)
}

func TestExplicitOctets_OnlyOctetStrings(t *testing.T) {
	oid, err := asn1.Marshal(oidData)
	require.NoError(t, err)
	info := func(content element) element {
		oidElement, err := parseOne(oid)
		require.NoError(t, err)
		return element{tag: 0x30, children: []element{oidElement, {tag: 0xa0, children: []element{content}}}}
	}
	got, err := explicitOctets(info(element{tag: tagOctetString, content: []byte("ab")}))
	require.NoError(t, err)
	assert.Equal(t, []byte("ab"), got)

	for name, content := range map[string]element{
		"integer":               {tag: 0x02, content: []byte{1}},
		"sequence of octets":    {tag: 0x30, children: []element{{tag: tagOctetString, content: []byte("a")}}},
		"implicit octet string": {tag: tagImplicitOctetString, content: []byte("a")},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := explicitOctets(info(content))
			require.ErrorIs(t, err, errBER)
		})
	}
}

// TestPKCS12ToDER_MACs re-encodes keystores go-pkcs12 wrote with an HMAC-SHA-1
// (Legacy) and an HMAC-SHA-256 (Modern2023) MAC: the MAC go-pkcs12 computed
// verifies, and the resealed keystore decodes.
func TestPKCS12ToDER_MACs(t *testing.T) {
	for name, encoder := range map[string]*pkcs12.Encoder{"SHA-1": pkcs12.LegacyRC2, "SHA-256": pkcs12.Modern2023} {
		t.Run(name, func(t *testing.T) { pkcs12ToDERRoundTrip(t, encoder) })
	}
}

func pkcs12ToDERRoundTrip(t *testing.T, encoder *pkcs12.Encoder) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mac"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	for _, password := range []string{"pässwörd", ""} {
		p12, err := encoder.Encode(key, cert, nil, password)
		require.NoError(t, err)
		out, err := pkcs12ToDER(p12, password)
		require.NoError(t, err, "password %q", password)
		_, leaf, _, err := pkcs12.DecodeChain(out, password)
		require.NoError(t, err)
		assert.Equal(t, "mac", leaf.Subject.CommonName)
		_, err = pkcs12ToDER(p12, "other")
		require.ErrorIs(t, err, errBERMAC)
	}
}

func TestBMPPassword(t *testing.T) {
	b, err := bmpPassword("aé")
	require.NoError(t, err)
	assert.Equal(t, []byte{0, 'a', 0, 0xe9, 0, 0}, b)
	_, err = bmpPassword("\U0001F600")
	require.ErrorIs(t, err, errBERMAC)
}

func TestElement_DER(t *testing.T) {
	// SEQUENCE (indefinite) { OCTET STRING (constructed) { "ab", "c" } }
	e, err := parseOne([]byte{0x30, 0x80, 0x24, 0x80, 0x04, 0x02, 'a', 'b', 0x04, 0x01, 'c', 0, 0, 0, 0})
	require.NoError(t, err)
	assert.Equal(t, []byte{0x30, 0x05, 0x04, 0x03, 'a', 'b', 'c'}, e.der())

	long := make([]byte, 300)
	assert.Equal(t, []byte{0x04, 0x82, 0x01, 0x2c}, encodeTLV(tagOctetString, long)[:4])
}

func TestPKCS12ToDER_Refused(t *testing.T) {
	ks, err := os.ReadFile("testdata/keystore-ber.p12")
	require.NoError(t, err)
	seq := func(children ...[]byte) []byte {
		var c []byte
		for _, ch := range children {
			c = append(c, ch...)
		}
		return encodeTLV(asn1.TagSequence|constructedBit, c)
	}
	version := []byte{0x02, 0x01, 0x03}
	oid := func(o asn1.ObjectIdentifier) []byte { b, _ := asn1.Marshal(o); return b }
	for name, tc := range map[string]struct {
		p12  []byte
		want error
	}{
		"not BER":                {[]byte("garbage"), errBER},
		"no content info":        {seq(version), errBER},
		"not data":               {seq(version, seq(oid(oidEncryptedData), encodeTLV(0xa0, encodeTLV(tagOctetString, nil)))), errBER},
		"no MAC":                 {seq(version, seq(oid(oidData), encodeTLV(0xa0, encodeTLV(tagOctetString, nil)))), errBER},
		"wrong password":         {ks, errBERMAC},
		"unknown content":        {sealed(t, seq(seq(oid(asn1.ObjectIdentifier{1, 2, 3}), encodeTLV(0xa0, nil)))), errBER},
		"bad safe contents":      {sealed(t, seq(seq(oid(oidData), encodeTLV(0xa0, encodeTLV(tagOctetString, []byte{0x30}))))), errBER},
		"bad encrypted data":     {sealed(t, seq(seq(oid(oidEncryptedData), encodeTLV(0xa0, seq(version))))), errBER},
		"bad authenticated safe": {sealed(t, []byte{0x30}), errBER},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := pkcs12ToDER(tc.p12, "pw")
			require.ErrorIs(t, err, tc.want)
		})
	}
}

func TestMACData_UnsupportedAlgorithm(t *testing.T) {
	var m macData
	m.Mac.Algorithm = pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 3}}
	_, err := m.sum(nil, nil)
	require.ErrorIs(t, err, errBERAlgorithm)
}

// sealed returns a PFX holding authSafe with a SHA-256 MAC under "pw".
func sealed(t *testing.T, authSafe []byte) []byte {
	t.Helper()
	m := macData{Salt: []byte("salt"), Iterations: 2}
	m.Mac.Algorithm = pkix.AlgorithmIdentifier{Algorithm: oidMACSHA256, Parameters: asn1.NullRawValue}
	var err error
	pw, err := bmpPassword("pw")
	require.NoError(t, err)
	m.Mac.Digest, err = m.sum(authSafe, pw)
	require.NoError(t, err)
	mac, err := asn1.Marshal(m)
	require.NoError(t, err)
	oid, err := asn1.Marshal(oidData)
	require.NoError(t, err)
	info := encodeTLV(asn1.TagSequence|constructedBit, append(oid, encodeTLV(0xa0, encodeTLV(tagOctetString, authSafe))...))
	content := append(append([]byte{0x02, 0x01, 0x03}, info...), mac...)
	return encodeTLV(asn1.TagSequence|constructedBit, content)
}
