package ejbca_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"log/slog"
	"math/big"
	"net/url"
	"os"
	"testing"
	"time"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/pavlo-v-chernykh/keystore-go/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/tlstrust"
)

const keystorePassword = "s3cret-pass"

type testCert struct {
	key *ecdsa.PrivateKey
	der []byte
	crt *x509.Certificate
}

func newCert(t *testing.T, cn string) testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	crt, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return testCert{key: key, der: der, crt: crt}
}

func pkcs12Keystore(t *testing.T, c testCert) []byte {
	t.Helper()
	out, err := pkcs12.Modern.Encode(c.key, c.crt, nil, keystorePassword)
	require.NoError(t, err)
	return out
}

func jksKeystore(t *testing.T, c testCert, aliases ...string) []byte {
	t.Helper()
	pkcs8, err := x509.MarshalPKCS8PrivateKey(c.key)
	require.NoError(t, err)
	ks := keystore.New()
	for _, alias := range aliases {
		err = ks.SetPrivateKeyEntry(alias, keystore.PrivateKeyEntry{
			CreationTime:     time.Now(),
			PrivateKey:       pkcs8,
			CertificateChain: []keystore.Certificate{{Type: "X509", Content: c.der}},
		}, []byte(keystorePassword))
		require.NoError(t, err)
	}
	var buf bytes.Buffer
	require.NoError(t, ks.Store(&buf, []byte(keystorePassword)))
	return buf.Bytes()
}

func authority(t *testing.T, ksType mdl.KeyStoreType, content []byte, password string, trust ...string) attr.Authority {
	t.Helper()
	u, err := url.Parse("https://ejbca.example.com")
	require.NoError(t, err)
	return attr.Authority{
		BaseURL:  u,
		Keystore: attr.Keystore{Type: ksType, Content: content, Password: password},
		TrustDER: trust,
	}
}

func newTrust(t *testing.T) *tlstrust.Trust {
	t.Helper()
	tr, err := tlstrust.New("", slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	return tr
}

func TestClientTLS_PKCS12(t *testing.T) {
	c := newCert(t, "client")
	cfg, err := ejbca.ClientTLS(authority(t, mdl.KEYSTORETYPE_PKCS12, pkcs12Keystore(t, c), keystorePassword), newTrust(t))
	require.NoError(t, err)
	assert.Equal(t, uint16(tls.VersionTLS12), cfg.MinVersion)
	require.Len(t, cfg.Certificates, 1)
	assert.Equal(t, c.der, cfg.Certificates[0].Certificate[0])
	assert.NotNil(t, cfg.Certificates[0].PrivateKey)
}

// berKeystorePassword protects testdata/keystore-ber.p12: a throwaway key
// and self-signed certificate (CN=ber-test-client) in a BER-encoded PKCS12
// with a SHA-1 MAC, as EJBCA before 9.4 writes them.
const berKeystorePassword = "test-password"

func berKeystore(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/keystore-ber.p12")
	require.NoError(t, err)
	return b
}

func TestClientTLS_BERPKCS12(t *testing.T) {
	cfg, err := ejbca.ClientTLS(authority(t, mdl.KEYSTORETYPE_PKCS12, berKeystore(t), berKeystorePassword), newTrust(t))
	require.NoError(t, err)
	require.Len(t, cfg.Certificates, 1)
	leaf, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	require.NoError(t, err)
	assert.Equal(t, "ber-test-client", leaf.Subject.CommonName)
	assert.NotNil(t, cfg.Certificates[0].PrivateKey)
}

func TestClientTLS_BERPKCS12Refused(t *testing.T) {
	ks := berKeystore(t)
	for name, tc := range map[string]struct {
		content  []byte
		password string
		says     string
	}{
		"wrong password": {ks, "not-the-password", "cannot be opened"},
		"truncated":      {ks[:len(ks)/2], berKeystorePassword, "cannot be read"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ejbca.ClientTLS(authority(t, mdl.KEYSTORETYPE_PKCS12, tc.content, tc.password), newTrust(t))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "data_clientKeystore")
			assert.Contains(t, err.Error(), tc.says)
		})
	}
}

func TestClientTLS_JKS(t *testing.T) {
	c := newCert(t, "client")
	cfg, err := ejbca.ClientTLS(authority(t, mdl.KEYSTORETYPE_JKS, jksKeystore(t, c, "a"), keystorePassword), newTrust(t))
	require.NoError(t, err)
	assert.Equal(t, uint16(tls.VersionTLS12), cfg.MinVersion)
	require.Len(t, cfg.Certificates, 1)
	assert.Equal(t, c.der, cfg.Certificates[0].Certificate[0])
}

func TestClientTLS_JKSEmptyAlias(t *testing.T) {
	c := newCert(t, "client")
	cfg, err := ejbca.ClientTLS(authority(t, mdl.KEYSTORETYPE_JKS, jksKeystore(t, c, ""), keystorePassword), newTrust(t))
	require.NoError(t, err)
	assert.Equal(t, c.der, cfg.Certificates[0].Certificate[0])
}

func TestClientTLS_JKSNeedsExactlyOnePrivateKey(t *testing.T) {
	c := newCert(t, "client")
	for name, aliases := range map[string][]string{"none": nil, "two": {"a", "b"}, "two, one without a name": {"", "b"}} {
		t.Run(name, func(t *testing.T) {
			content := jksKeystore(t, c, aliases...)
			// Repeated because the entries are read in random order.
			for range 20 {
				_, err := ejbca.ClientTLS(authority(t, mdl.KEYSTORETYPE_JKS, content, keystorePassword), newTrust(t))
				require.ErrorContains(t, err, "exactly one private key")
			}
		})
	}
}

func TestClientTLS_WrongPassword(t *testing.T) {
	c := newCert(t, "client")
	const wrong = "not-the-password"
	for name, a := range map[string]attr.Authority{
		"pkcs12": authority(t, mdl.KEYSTORETYPE_PKCS12, pkcs12Keystore(t, c), wrong),
		"jks":    authority(t, mdl.KEYSTORETYPE_JKS, jksKeystore(t, c, "a"), wrong),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ejbca.ClientTLS(a, newTrust(t))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "data_clientKeystore")
			assert.Contains(t, err.Error(), "keystore password")
			assert.NotContains(t, err.Error(), wrong)
			assert.NotContains(t, err.Error(), keystorePassword)
		})
	}
}

func TestClientTLS_Garbage(t *testing.T) {
	for _, ksType := range []mdl.KeyStoreType{mdl.KEYSTORETYPE_PKCS12, mdl.KEYSTORETYPE_JKS} {
		_, err := ejbca.ClientTLS(authority(t, ksType, []byte("garbage"), keystorePassword), newTrust(t))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "data_clientKeystore")
		assert.NotContains(t, err.Error(), keystorePassword)
	}
}

func TestClientTLS_UnsupportedType(t *testing.T) {
	_, err := ejbca.ClientTLS(authority(t, mdl.KeyStoreType("BKS"), []byte("x"), "pw"), newTrust(t))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "data_clientKeystore")
}

func TestClientTLS_TrustFromAttributeOnly(t *testing.T) {
	client := newCert(t, "client")
	ca := newCert(t, "private-ca")
	tr := newTrust(t)
	a := authority(t, mdl.KEYSTORETYPE_PKCS12, pkcs12Keystore(t, client), keystorePassword,
		base64.StdEncoding.EncodeToString(ca.der))

	cfg, err := ejbca.ClientTLS(a, tr)
	require.NoError(t, err)

	// The attribute CA is trusted; it is a self-signed CA, so it verifies itself.
	_, err = ca.crt.Verify(x509.VerifyOptions{Roots: cfg.RootCAs})
	require.NoError(t, err)
	// The global config is untouched: no client certificate leaks into it.
	assert.Empty(t, tr.ForAuthority(nil).Certificates)
	// The client certificate is not a trust anchor.
	_, err = client.crt.Verify(x509.VerifyOptions{Roots: cfg.RootCAs})
	require.Error(t, err)
}

func TestClientTLS_GlobalConfigNotMutated(t *testing.T) {
	c := newCert(t, "client")
	tr := newTrust(t)
	_, err := ejbca.ClientTLS(authority(t, mdl.KEYSTORETYPE_PKCS12, pkcs12Keystore(t, c), keystorePassword), tr)
	require.NoError(t, err)
	assert.Empty(t, tr.ForAuthority(nil).Certificates)
}

// TestClientTLS_PKCS12Iterations: the keystore declares its own iteration
// counts, for the MAC, the certificates and the key. They are checked before
// the first derivation.
func TestClientTLS_PKCS12Iterations(t *testing.T) {
	c := newCert(t, "client")
	p12, err := pkcs12.Modern.WithIterations(70_000).Encode(c.key, c.crt, nil, keystorePassword)
	require.NoError(t, err)
	declared := []byte{0x02, 0x03, 0x01, 0x11, 0x70}
	parts := bytes.Split(p12, declared)
	require.Len(t, parts, 4)

	// patched returns the keystore with the i-th count, or every count for
	// i < 0, replaced.
	patched := func(i int, count ...byte) []byte {
		out := bytes.Clone(parts[0])
		for j, part := range parts[1:] {
			if i < 0 || i == j {
				out = append(append(out, 0x02, 0x03), count...)
			} else {
				out = append(out, declared...)
			}
			out = append(out, part...)
		}
		return out
	}
	load := func(content []byte) error {
		_, err := ejbca.ClientTLS(authority(t, mdl.KEYSTORETYPE_PKCS12, content, keystorePassword), newTrust(t))
		return err
	}

	require.NoError(t, load(p12))
	for i := range 3 {
		require.ErrorContains(t, load(patched(i, 0x7f, 0xff, 0xff)), "iteration counts", "count %d above the maximum", i)
		require.ErrorContains(t, load(patched(i, 0x80, 0x00, 0x00)), "iteration counts", "negative count %d", i)
	}
	require.ErrorContains(t, load(patched(-1, 0x2f, 0xff, 0xff)), "iteration counts", "sum of the counts above the maximum")

	// The BER fixture ends with its MAC iteration count, 2048, and the
	// end-of-contents octets.
	ber, ok := bytes.CutSuffix(berKeystore(t), []byte{0x02, 0x02, 0x08, 0x00, 0x00, 0x00})
	require.True(t, ok)
	ber = append(ber, 0x02, 0x02, 0x80, 0x00, 0x00, 0x00)
	_, err = ejbca.ClientTLS(authority(t, mdl.KEYSTORETYPE_PKCS12, ber, berKeystorePassword), newTrust(t))
	require.ErrorContains(t, err, "iteration counts", "BER keystore")
}
