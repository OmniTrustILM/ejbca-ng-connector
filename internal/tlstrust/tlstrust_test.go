package tlstrust_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/tlstrust"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// selfSigned returns a freshly generated self-signed certificate together with
// its DER bytes, PEM encoding, base64-DER body (no PEM headers) and the
// crypto/tls.Certificate (cert + private key) usable as a TLS server identity.
func selfSigned(t *testing.T, cn string) (derBytes []byte, pemStr, b64DER string, tlsCert tls.Certificate) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		// Used both as a CA (trust anchor) and as a leaf/server cert.
		IsCA:                  true,
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	return der,
		string(pemBytes),
		base64.StdEncoding.EncodeToString(der),
		tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: mustParse(t, der)}
}

func mustParse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return c
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// makeSelfSignedServer starts an HTTPS test server presenting the supplied
// self-signed certificate as its own server identity (the cert is its own CA).
func makeSelfSignedServer(t *testing.T, tlsCert tls.Certificate) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestGlobalTrustFromPEM(t *testing.T) {
	_, pemStr, _, _ := selfSigned(t, "global-anchor")

	tr, err := tlstrust.New(pemStr, quietLogger())
	require.NoError(t, err)

	cfgNil := tr.ForAuthority(nil)
	require.NotNil(t, cfgNil)
	assert.NotNil(t, cfgNil.RootCAs)
	assert.Equal(t, uint16(tls.VersionTLS12), cfgNil.MinVersion)

	// nil and empty overlay must return the SAME cached global instance.
	cfgEmpty := tr.ForAuthority([]string{})
	assert.Same(t, cfgNil, cfgEmpty)
}

func TestPerAuthorityOverlay(t *testing.T) {
	// The authority cert is independent of the global bundle.
	_, _, authB64, authTLSCert := selfSigned(t, "authority-anchor")

	tr, err := tlstrust.New("", quietLogger())
	require.NoError(t, err)

	srv := makeSelfSignedServer(t, authTLSCert)

	overlayCfg := tr.ForAuthority([]string{authB64})
	globalCfg := tr.ForAuthority(nil)

	// Overlay must be a distinct config from the cached global one.
	assert.NotSame(t, globalCfg, overlayCfg)

	// Client using the overlay (which trusts the authority cert) connects OK.
	overlayClient := &http.Client{Transport: &http.Transport{TLSClientConfig: overlayCfg.Clone()}}
	resp, err := overlayClient.Get(srv.URL)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, "ok", string(body))

	// Client using the global config (no knowledge of the authority cert) fails.
	globalClient := &http.Client{Transport: &http.Transport{TLSClientConfig: globalCfg.Clone()}}
	_, err = globalClient.Get(srv.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "certificate")
}

func TestSkipsBadEntries(t *testing.T) {
	// A bundle that is not PEM at all -> zero extra certs, no error.
	tr, err := tlstrust.New("not a pem", quietLogger())
	require.NoError(t, err)
	require.NotNil(t, tr.ForAuthority(nil))

	// Per-authority overlay with blank / whitespace / decodable-but-not-a-cert
	// entries must be skipped, not fatal.
	junk := base64.StdEncoding.EncodeToString([]byte("not a certificate"))
	cfg := tr.ForAuthority([]string{"", "  ", junk})
	require.NotNil(t, cfg)
	assert.NotNil(t, cfg.RootCAs)
}

func TestMixedBundle(t *testing.T) {
	_, validPem, _, validTLSCert := selfSigned(t, "valid-anchor")

	corruptBlock := "-----BEGIN CERTIFICATE-----\n" +
		base64.StdEncoding.EncodeToString([]byte("not a certificate")) +
		"\n-----END CERTIFICATE-----\n"
	mixed := corruptBlock + validPem

	tr, err := tlstrust.New(mixed, quietLogger())
	require.NoError(t, err)

	// The valid cert must have been loaded into the global base: a TLS server
	// presenting it is trusted by the global config.
	srv := makeSelfSignedServer(t, validTLSCert)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tr.ForAuthority(nil).Clone()}}
	resp, err := client.Get(srv.URL)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestFingerprint(t *testing.T) {
	assert.Equal(t, "none", tlstrust.Fingerprint(nil))
	assert.Equal(t, "none", tlstrust.Fingerprint([]string{}))

	a := tlstrust.Fingerprint([]string{"cert-a", "cert-b"})
	b := tlstrust.Fingerprint([]string{"cert-b", "cert-a"})
	assert.Equal(t, a, b, "fingerprint must be order-independent")
	assert.Len(t, a, 16)
	assert.True(t, isHex(a), "fingerprint must be hex: %q", a)

	// Distinct inputs produce distinct fingerprints.
	assert.NotEqual(t, a, tlstrust.Fingerprint([]string{"cert-a", "cert-c"}))

	// Input slice must not be mutated by the sort.
	in := []string{"z", "a", "m"}
	_ = tlstrust.Fingerprint(in)
	assert.Equal(t, []string{"z", "a", "m"}, in, "input slice must not be mutated")
}

func isHex(s string) bool {
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return false
		}
	}
	return true
}

func TestNewFromEnv(t *testing.T) {
	_, pemStr, _, _ := selfSigned(t, "env-anchor")
	t.Setenv(tlstrust.EnvTrustedCertificates, pemStr)

	tr, err := tlstrust.NewFromEnv(quietLogger())
	require.NoError(t, err)
	require.NotNil(t, tr)
	assert.NotNil(t, tr.ForAuthority(nil).RootCAs)
}

func TestNewFromEnvUnset(t *testing.T) {
	t.Setenv(tlstrust.EnvTrustedCertificates, "")

	tr, err := tlstrust.NewFromEnv(quietLogger())
	require.NoError(t, err)
	require.NotNil(t, tr)
	assert.NotNil(t, tr.ForAuthority(nil))
}
