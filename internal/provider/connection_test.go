package provider

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr/attrtest"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/config"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/tlstrust"
)

const testKeystorePassword = "ks-pass"

type pki struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
}

func issue(t *testing.T, cn string, parent *pki, isCA bool) *pki {
	t.Helper()
	return issueUntil(t, cn, parent, isCA, time.Now().Add(time.Hour))
}

func issueUntil(t *testing.T, cn string, parent *pki, isCA bool, notAfter time.Time) *pki {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notAfter.Add(-2 * time.Hour),
		NotAfter:              notAfter,
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &pki{key: key, cert: cert}
}

func versionResponse(v string) string {
	return `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>` +
		`<ns2:getEjbcaVersionResponse xmlns:ns2="http://ws.protocol.core.ejbca.org/"><return>` + v +
		`</return></ns2:getEjbcaVersionResponse></soap:Body></soap:Envelope>`
}

type ejbcaEnv struct {
	serverCA, clientCA, client *pki
	srv                        *httptest.Server
}

// oneProfile is the getAuthorizedEndEntityProfiles answer of a client
// certificate that may use one end entity profile.
var oneProfile = soapBody("getAuthorizedEndEntityProfiles", "<return><id>1</id><name>EMPTY</name></return>")

// startEJBCA serves getEjbcaVersion, and getAuthorizedEndEntityProfiles with
// one profile, over mTLS: the server certificate is issued by serverCA, and
// only client certificates issued by acceptedClientCA pass.
func startEJBCA(t *testing.T, version string, acceptedClientCA func(e *ejbcaEnv) *pki, tweaks ...func(*tls.Config)) *ejbcaEnv {
	t.Helper()
	return startConnectionEJBCA(t, version, oneProfile, acceptedClientCA, tweaks...)
}

// startConnectionEJBCA is startEJBCA answering getAuthorizedEndEntityProfiles
// with profiles.
func startConnectionEJBCA(t *testing.T, version, profiles string, acceptedClientCA func(e *ejbcaEnv) *pki,
	tweaks ...func(*tls.Config)) *ejbcaEnv {
	t.Helper()
	return startEJBCAHandler(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if strings.Contains(string(raw), "getAuthorizedEndEntityProfiles") {
			_, _ = io.WriteString(w, profiles)
			return
		}
		_, _ = io.WriteString(w, versionResponse(version))
	}), acceptedClientCA, tweaks...)
}

// startEJBCAHandler is startEJBCA answering with handler.
func startEJBCAHandler(t *testing.T, handler http.Handler, acceptedClientCA func(e *ejbcaEnv) *pki, tweaks ...func(*tls.Config)) *ejbcaEnv {
	t.Helper()
	e := &ejbcaEnv{serverCA: issue(t, "server-ca", nil, true), clientCA: issue(t, "client-ca", nil, true)}
	e.client = issue(t, "ra-client", e.clientCA, false)
	leaf := issue(t, "ejbca", e.serverCA, false)

	pool := x509.NewCertPool()
	pool.AddCert(acceptedClientCA(e).cert)
	e.srv = httptest.NewUnstartedServer(handler)
	e.srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.cert.Raw}, PrivateKey: leaf.key}},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS12,
	}
	for _, tweak := range tweaks {
		tweak(e.srv.TLS)
	}
	e.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	e.srv.StartTLS()
	t.Cleanup(e.srv.Close)
	return e
}

func acceptOwnClientCA(e *ejbcaEnv) *pki { return e.clientCA }

func (e *ejbcaEnv) attrs(t *testing.T, trust ...*pki) []mdl.RequestAttribute {
	t.Helper()
	p12, err := pkcs12.Modern.Encode(e.client.key, e.client.cert, []*x509.Certificate{e.clientCA.cert}, testKeystorePassword)
	require.NoError(t, err)
	var ders []string
	for _, c := range trust {
		ders = append(ders, base64.StdEncoding.EncodeToString(c.cert.Raw))
	}
	return []mdl.RequestAttribute{
		attrtest.String(attr.NameEjbcaURL, e.srv.URL),
		attrtest.Keystore(p12, testKeystorePassword),
		attrtest.Certificates(ders...),
	}
}

func newProvider(t *testing.T) *Provider {
	t.Helper()
	return newProviderWithTimeout(t, 5*time.Second)
}

func newProviderWithTimeout(t *testing.T, timeout time.Duration) *Provider {
	t.Helper()
	tr, err := tlstrust.New("", slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	return New(tr, config.Config{HTTPTimeout: timeout})
}

func requireProblem(t *testing.T, err error, status int, code string) *shared.Error {
	t.Helper()
	var se *shared.Error
	require.True(t, errors.As(err, &se), "want *shared.Error, got %v", err)
	assert.Equal(t, status, se.Status)
	assert.Equal(t, code, se.ErrorCode)
	return se
}

func metadataValue(t *testing.T, meta []mdl.MetadataAttribute, name string) string {
	t.Helper()
	for _, m := range meta {
		if m.MetadataAttributeV3 != nil && m.MetadataAttributeV3.Name == name {
			require.Len(t, m.MetadataAttributeV3.Content, 1)
			return m.MetadataAttributeV3.Content[0].StringAttributeContentV3.Data
		}
	}
	t.Fatalf("metadata %s missing", name)
	return ""
}

func TestConnection_OK(t *testing.T) {
	e := startEJBCA(t, "EJBCA 9.1.1 Community (5045c834d0c99315db96d88d32cc449ff334b07f)", acceptOwnClientCA)
	p := newProvider(t)

	meta, err := p.CheckAuthorityConnectionWithMetadata(context.Background(), e.attrs(t, e.serverCA))
	require.NoError(t, err)
	assert.Equal(t, "9.1.1 Community", metadataValue(t, meta, attr.NameMetaEjbcaVersion))

	require.NoError(t, p.CheckAuthorityConnection(context.Background(), e.attrs(t, e.serverCA)))
}

func TestConnection_ClientCertificateNotAuthorized(t *testing.T) {
	e := startConnectionEJBCA(t, "EJBCA 9.3.7 Community (abc)", soapFault(t, "AuthorizationDeniedException-unknown-client"),
		acceptOwnClientCA)
	_, err := newProvider(t).CheckAuthorityConnectionWithMetadata(context.Background(), e.attrs(t, e.serverCA))
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Contains(t, se.Detail, attr.NameClientKeystore)
	assert.Contains(t, se.Detail, "EJBCA does not authorize the client certificate")
	assert.NotContains(t, se.Detail, "OAuth")
}

func TestConnection_NoEndEntityProfile(t *testing.T) {
	e := startConnectionEJBCA(t, "EJBCA 9.6.3 Community (abc)", soapBody("getAuthorizedEndEntityProfiles", ""),
		acceptOwnClientCA)
	_, err := newProvider(t).CheckAuthorityConnectionWithMetadata(context.Background(), e.attrs(t, e.serverCA))
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Contains(t, se.Detail, attr.NameClientKeystore)
	assert.Contains(t, se.Detail, "end entity profile")
}

func TestConnection_ProfilesUnexpectedAnswer(t *testing.T) {
	e := startConnectionEJBCA(t, "EJBCA 9.6.3 Community (abc)", soapFault(t, "EjbcaException-INTERNAL_SOMETHING_NEW"),
		acceptOwnClientCA)
	_, err := newProvider(t).CheckAuthorityConnectionWithMetadata(context.Background(), e.attrs(t, e.serverCA))
	_ = requireProblem(t, err, http.StatusBadGateway, "UPSTREAM_ERROR")
}

func TestConnection_TooOld(t *testing.T) {
	e := startEJBCA(t, "EJBCA 7.11.0 Community (abc)", acceptOwnClientCA)
	_, err := newProvider(t).CheckAuthorityConnectionWithMetadata(context.Background(), e.attrs(t, e.serverCA))
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Equal(t, "EJBCA 8.0 or newer is required", se.Detail)
}

func TestConnection_UnparseableVersion(t *testing.T) {
	e := startEJBCA(t, "Something else", acceptOwnClientCA)
	_, err := newProvider(t).CheckAuthorityConnectionWithMetadata(context.Background(), e.attrs(t, e.serverCA))
	se := requireProblem(t, err, http.StatusBadGateway, "UPSTREAM_ERROR")
	assert.NotContains(t, se.Detail, "Something else")
}

func TestConnection_TLSUnknownAuthority(t *testing.T) {
	e := startEJBCA(t, "EJBCA 9.1.1 Community", acceptOwnClientCA)
	// No trust attribute: the server's private CA is in no pool.
	_, err := newProvider(t).CheckAuthorityConnectionWithMetadata(context.Background(), e.attrs(t))
	se := requireProblem(t, err, http.StatusServiceUnavailable, "CONNECTION_FAILED")
	assert.Contains(t, se.Detail, attr.NameTrustedCertificates)
	assert.Contains(t, se.Detail, "server certificate")
	assert.NotContains(t, se.Detail, "x509")
	assert.NotContains(t, se.Detail, attr.NameClientKeystore)
}

func TestConnection_TLSUnknownAuthorityWithUnresolvedTrust(t *testing.T) {
	e := startEJBCA(t, "EJBCA 9.1.1 Community", acceptOwnClientCA)
	attrs := e.attrs(t, e.serverCA)
	attrs[2].RequestAttributeV3.Content[0].ResourceObjectContent.Data.ResourceCertificateContentData.Content = nil
	_, err := newProvider(t).CheckAuthorityConnectionWithMetadata(context.Background(), attrs)
	se := requireProblem(t, err, http.StatusServiceUnavailable, "CONNECTION_FAILED")
	assert.Contains(t, se.Detail, attr.NameTrustedCertificates)
	assert.Contains(t, se.Detail, "without its content")
	assert.NotContains(t, se.Detail, "x509")
}

func TestConnection_ClientCertRejected(t *testing.T) {
	other := issue(t, "other-client-ca", nil, true)
	e := startEJBCA(t, "EJBCA 9.1.1 Community", func(*ejbcaEnv) *pki { return other })
	_, err := newProvider(t).CheckAuthorityConnectionWithMetadata(context.Background(), e.attrs(t, e.serverCA))
	se := requireProblem(t, err, http.StatusServiceUnavailable, "CONNECTION_FAILED")
	assert.Contains(t, se.Detail, attr.NameClientKeystore)
	assert.Contains(t, se.Detail, "client certificate")
	assert.NotContains(t, se.Detail, "remote error")
	assert.NotContains(t, se.Detail, attr.NameTrustedCertificates)
}

func TestConnection_Unreachable(t *testing.T) {
	e := startEJBCA(t, "EJBCA 9.1.1 Community", acceptOwnClientCA)
	attrs := e.attrs(t, e.serverCA)
	e.srv.Close()
	_, err := newProvider(t).CheckAuthorityConnectionWithMetadata(context.Background(), attrs)
	se := requireProblem(t, err, http.StatusServiceUnavailable, "CONNECTION_FAILED")
	assert.Contains(t, se.Detail, "EJBCA is unreachable")
	assert.NotContains(t, se.Detail, "127.0.0.1")
}

func TestConnection_InvalidAttributes(t *testing.T) {
	_, err := newProvider(t).CheckAuthorityConnectionWithMetadata(context.Background(), nil)
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Contains(t, se.Detail, attr.NameEjbcaURL)
}

func TestConnection_BadKeystore(t *testing.T) {
	e := startEJBCA(t, "EJBCA 9.1.1 Community", acceptOwnClientCA)
	attrs := e.attrs(t, e.serverCA)
	attrs[1] = attrtest.Keystore([]byte("garbage"), testKeystorePassword)
	_, err := newProvider(t).CheckAuthorityConnectionWithMetadata(context.Background(), attrs)
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Contains(t, se.Detail, attr.NameClientKeystore)
	assert.NotContains(t, se.Detail, fmt.Sprint(testKeystorePassword))
}

func requireClientCertProblem(t *testing.T, err error) {
	t.Helper()
	se := requireProblem(t, err, http.StatusServiceUnavailable, "CONNECTION_FAILED")
	assert.Contains(t, se.Detail, attr.NameClientKeystore)
	assert.NotContains(t, se.Detail, attr.NameTrustedCertificates)
}

// TestConnection_ClientCertExpired: the client certificate is sent and its
// issuer is accepted, but it has expired.
func TestConnection_ClientCertExpired(t *testing.T) {
	e := startEJBCA(t, "EJBCA 9.1.1 Community", acceptOwnClientCA)
	e.client = issueUntil(t, "ra-client", e.clientCA, false, time.Now().Add(-time.Hour))
	_, err := newProvider(t).CheckAuthorityConnectionWithMetadata(context.Background(), e.attrs(t, e.serverCA))
	requireClientCertProblem(t, err)
}

// TestConnection_ClientCertRefusedAfterVerification: the client's CA is
// advertised and its certificate verifies, but the server still refuses it.
func TestConnection_ClientCertRefusedAfterVerification(t *testing.T) {
	e := startEJBCA(t, "EJBCA 9.1.1 Community", acceptOwnClientCA, func(c *tls.Config) {
		c.VerifyPeerCertificate = func([][]byte, [][]*x509.Certificate) error {
			return errors.New("client certificate not registered")
		}
	})
	_, err := newProvider(t).CheckAuthorityConnectionWithMetadata(context.Background(), e.attrs(t, e.serverCA))
	requireClientCertProblem(t, err)
}

func TestConnection_NoAnswerInTime(t *testing.T) {
	e := startEJBCA(t, "EJBCA 9.1.1 Community", acceptOwnClientCA)
	release := make(chan struct{})
	slow := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	slow.TLS = e.srv.TLS
	slow.StartTLS()
	t.Cleanup(slow.Close)
	t.Cleanup(func() { close(release) })
	e.srv = slow

	_, err := newProviderWithTimeout(t, 100*time.Millisecond).CheckAuthorityConnectionWithMetadata(context.Background(), e.attrs(t, e.serverCA))
	se := requireProblem(t, err, http.StatusServiceUnavailable, "CONNECTION_FAILED")
	assert.Contains(t, se.Detail, "did not answer in time")
}
