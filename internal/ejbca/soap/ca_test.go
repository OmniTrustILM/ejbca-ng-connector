package soap_test

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
)

func caChainBody(entries ...string) []byte {
	body := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>` +
		`<ns2:getLastCAChainResponse xmlns:ns2="http://ws.protocol.core.ejbca.org/">`
	for _, e := range entries {
		body += `<return><certificateData>` + e + `</certificateData></return>`
	}
	return []byte(body + `</ns2:getLastCAChainResponse></soap:Body></soap:Envelope>`)
}

func TestCAChain_DoubleEncodedLeafToRoot(t *testing.T) {
	c, got := server(t, http.StatusOK, fixture(t, "getLastCAChain-response.xml"))

	chain, err := c.CAChain(context.Background(), "Management CA")
	require.NoError(t, err)
	require.Len(t, chain, 2)
	sub, err := x509.ParseCertificate(chain[0])
	require.NoError(t, err)
	root, err := x509.ParseCertificate(chain[1])
	require.NoError(t, err)
	assert.Equal(t, "Fixture Sub CA", sub.Subject.CommonName)
	assert.Equal(t, "Fixture Root CA", root.Subject.CommonName)

	op := parseRequest(t, *got)
	assert.Equal(t, "getLastCAChain", op.XMLName.Local)
	require.Len(t, op.Args, 1)
	assert.Equal(t, "arg0", op.Args[0].XMLName.Local)
	assert.Equal(t, "Management CA", op.Args[0].Value)
}

// TestCAChain_LiveAnswer reads getLastCAChain as EJBCA CE answered it for a
// root CA: one certificate, with a type element beside its data.
func TestCAChain_LiveAnswer(t *testing.T) {
	c, _ := server(t, http.StatusOK, fixture(t, "getLastCAChain-live-response.xml"))
	chain, err := c.CAChain(context.Background(), "ILMIssuingCA")
	require.NoError(t, err)
	require.Len(t, chain, 1)
	ca, err := x509.ParseCertificate(chain[0])
	require.NoError(t, err)
	assert.Equal(t, "ILM Integration CA", ca.Subject.CommonName)
}

func TestCAChain_Encodings(t *testing.T) {
	der := mustDER(t, "getLastCAChain-response.xml")
	inner := base64.StdEncoding.EncodeToString(der)
	pem := "-----BEGIN CERTIFICATE-----\r\n" + inner[:40] + "\r\n" + inner[40:] + "\r\n-----END CERTIFICATE-----\r\n"
	for name, entry := range map[string]string{
		"pem armour in the inner text": base64.StdEncoding.EncodeToString([]byte(pem)),
		"single encoding":              inner,
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := server(t, http.StatusOK, caChainBody(entry))
			chain, err := c.CAChain(context.Background(), "ca")
			require.NoError(t, err)
			require.Len(t, chain, 1)
			assert.Equal(t, der, chain[0])
		})
	}
}

func TestCAChain_Malformed(t *testing.T) {
	for name, entry := range map[string]string{
		"not base64":       "!!!",
		"inner not base64": base64.StdEncoding.EncodeToString([]byte("!!!")),
		"not a certificate": base64.StdEncoding.EncodeToString(
			[]byte(base64.StdEncoding.EncodeToString([]byte("hello")))),
		"empty": "",
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := server(t, http.StatusOK, caChainBody(entry))
			_, err := c.CAChain(context.Background(), "ca")
			require.ErrorIs(t, err, soap.ErrUnknown)
		})
	}
}

func TestCAChain_CANotFound(t *testing.T) {
	c, _ := server(t, http.StatusInternalServerError, fixture(t, "fault-CADoesntExistsException.xml"))
	_, err := c.CAChain(context.Background(), "nope")
	require.ErrorIs(t, err, soap.ErrNotFound)
}

func TestLatestCRL(t *testing.T) {
	c, got := server(t, http.StatusOK, fixture(t, "getLatestCRL-response.xml"))

	der, err := c.LatestCRL(context.Background(), "Management CA", true)
	require.NoError(t, err)
	crl, err := x509.ParseRevocationList(der)
	require.NoError(t, err)
	assert.Equal(t, "Fixture Root CA", crl.Issuer.CommonName)

	op := parseRequest(t, *got)
	assert.Equal(t, "getLatestCRL", op.XMLName.Local)
	require.Len(t, op.Args, 2)
	assert.Equal(t, "arg0", op.Args[0].XMLName.Local)
	assert.Equal(t, "Management CA", op.Args[0].Value)
	assert.Equal(t, "arg1", op.Args[1].XMLName.Local)
	assert.Equal(t, "true", op.Args[1].Value)

	_, err = c.LatestCRL(context.Background(), "Management CA", false)
	require.NoError(t, err)
	assert.Equal(t, "false", parseRequest(t, *got).Args[1].Value)
}

func TestLatestCRL_Empty(t *testing.T) {
	c, _ := server(t, http.StatusOK, fixture(t, "getLatestCRL-empty-response.xml"))
	der, err := c.LatestCRL(context.Background(), "ca", true)
	require.NoError(t, err)
	assert.Empty(t, der)
}

func TestLatestCRL_CANotFound(t *testing.T) {
	c, _ := server(t, http.StatusInternalServerError, fixture(t, "fault-CADoesntExistsException.xml"))
	_, err := c.LatestCRL(context.Background(), "nope", false)
	require.ErrorIs(t, err, soap.ErrNotFound)
}

// mustDER returns the first certificate of the chain fixture as DER.
func mustDER(t *testing.T, name string) []byte {
	t.Helper()
	c, _ := server(t, http.StatusOK, fixture(t, name))
	chain, err := c.CAChain(context.Background(), "ca")
	require.NoError(t, err)
	return chain[0]
}

func TestLatestCRL_Malformed(t *testing.T) {
	for name, ret := range map[string]string{
		"not base64": "!!!",
		"not a CRL":  base64.StdEncoding.EncodeToString([]byte("hello")),
	} {
		t.Run(name, func(t *testing.T) {
			body := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>` +
				`<ns2:getLatestCRLResponse xmlns:ns2="http://ws.protocol.core.ejbca.org/"><return>` + ret +
				`</return></ns2:getLatestCRLResponse></soap:Body></soap:Envelope>`
			c, _ := server(t, http.StatusOK, []byte(body))
			_, err := c.LatestCRL(context.Background(), "ca", false)
			require.ErrorIs(t, err, soap.ErrUnknown)
		})
	}
}
