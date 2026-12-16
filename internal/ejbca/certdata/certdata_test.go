package certdata_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/certdata"
)

func x509DER(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "certdata test"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func TestDER(t *testing.T) {
	der := x509DER(t)
	cvcDER, err := os.ReadFile("../../cvc/testdata/terminal-00001.cvc-der")
	require.NoError(t, err)
	inner := b64(der)
	pem := "-----BEGIN CERTIFICATE-----\r\n" + inner[:40] + "\r\n" + inner[40:] + "\r\n-----END CERTIFICATE-----\r\n"

	for name, c := range map[string]struct {
		element string
		want    []byte
	}{
		"double":             {b64([]byte(inner)), der},
		"single":             {inner, der},
		"pem armoured inner": {b64([]byte(pem)), der},
		"whitespace":         {" " + b64([]byte(inner))[:20] + "\r\n\t" + b64([]byte(inner))[20:] + "\n", der},
		"cvc double":         {b64([]byte(b64(cvcDER))), cvcDER},
		"cvc single":         {b64(cvcDER), cvcDER},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := certdata.DER(c.element)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestDER_Errors(t *testing.T) {
	cvcRequest, err := os.ReadFile("../../cvc/testdata/request-00001.cvreq")
	require.NoError(t, err)
	for name, element := range map[string]string{
		"not base64":         "!!!",
		"inner not base64":   b64([]byte("!!!")),
		"not a certificate":  b64([]byte(b64([]byte("hello")))),
		"single not a cert":  b64([]byte("hello")),
		"empty":              "",
		"cvc request":        b64([]byte(b64(cvcRequest))),
		"cvc request single": b64(cvcRequest),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := certdata.DER(element)
			require.Error(t, err)
		})
	}
}

func TestStripSpace(t *testing.T) {
	assert.Equal(t, "abcd", certdata.StripSpace(" a\tb\r\nc d\n"))
}
