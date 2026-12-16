package ejbca_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync/atomic"
	"testing"
	"time"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/config"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca"
)

// tlsAuthority points at srv, trusting its certificate, with a PKCS#12 client keystore.
func tlsAuthority(t *testing.T, srv *httptest.Server) attr.Authority {
	t.Helper()
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	client := newCert(t, "client")
	return attr.Authority{
		BaseURL:  u,
		Keystore: attr.Keystore{Type: mdl.KEYSTORETYPE_PKCS12, Content: pkcs12Keystore(t, client), Password: keystorePassword},
		TrustDER: []string{base64.StdEncoding.EncodeToString(srv.Certificate().Raw)},
	}
}

func testConfig() config.Config { return config.Config{HTTPTimeout: 5 * time.Second} }

func TestNew_SOAPEndpoint(t *testing.T) {
	body, err := os.ReadFile("soap/testdata/getEjbcaVersion-response.xml")
	require.NoError(t, err)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/ejbca/ejbcaws/ejbcaws", r.URL.Path)
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	c, err := ejbca.New(tlsAuthority(t, srv), newTrust(t), testConfig())
	require.NoError(t, err)
	v, err := c.SOAP.Version(context.Background())
	require.NoError(t, err)
	assert.Contains(t, v, "EJBCA 9.1.1")
}

func TestNew_RESTBasePath(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/ejbca/ejbca-rest-api/v1/certificate/status", r.URL.Path)
		_, _ = w.Write([]byte(`{"status":"OK"}`))
	}))
	defer srv.Close()

	c, err := ejbca.New(tlsAuthority(t, srv), newTrust(t), testConfig())
	require.NoError(t, err)
	var out struct{ Status string }
	require.NoError(t, c.REST.Do(context.Background(), http.MethodGet, "/v1/certificate/status", nil, &out))
	assert.Equal(t, "OK", out.Status)
}

func TestNew_RedirectIsNotFollowed(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		elsewhere.Add(1)
	}))
	defer other.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()

	c, err := ejbca.New(tlsAuthority(t, srv), newTrust(t), testConfig())
	require.NoError(t, err)
	_, err = c.SOAP.Version(context.Background())
	require.Error(t, err)
	err = c.REST.Do(context.Background(), http.MethodGet, "/v1/x", nil, nil)
	require.Error(t, err)
	assert.Zero(t, elsewhere.Load(), "the client certificate must reach only the ejbcaUrl host")
}

func TestNew_Timeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-release
	}))
	defer srv.Close()
	defer close(release)

	cfg := testConfig()
	cfg.HTTPTimeout = 50 * time.Millisecond
	c, err := ejbca.New(tlsAuthority(t, srv), newTrust(t), cfg)
	require.NoError(t, err)
	_, err = c.SOAP.Version(context.Background())
	require.Error(t, err)
	var timeout interface{ Timeout() bool }
	require.True(t, errors.As(err, &timeout) && timeout.Timeout(), "want a timeout, got %v", err)
}

func TestNew_KeystoreError(t *testing.T) {
	a := authority(t, mdl.KEYSTORETYPE_PKCS12, []byte("garbage"), keystorePassword)
	_, err := ejbca.New(a, newTrust(t), testConfig())
	var ke *ejbca.KeystoreError
	require.ErrorAs(t, err, &ke)
	assert.Contains(t, ke.Error(), attr.NameClientKeystore)
}

func TestClients_Close(t *testing.T) {
	var opened atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			opened.Add(1)
		}
	}
	srv.StartTLS()
	defer srv.Close()

	c, err := ejbca.New(tlsAuthority(t, srv), newTrust(t), testConfig())
	require.NoError(t, err)
	require.NoError(t, c.REST.Do(context.Background(), http.MethodGet, "/v1/x", nil, nil))
	require.NoError(t, c.REST.Do(context.Background(), http.MethodGet, "/v1/x", nil, nil))
	assert.Equal(t, int32(1), opened.Load(), "keep-alive reuses the connection")

	c.Close()
	c.Close()
	require.NoError(t, c.REST.Do(context.Background(), http.MethodGet, "/v1/x", nil, nil))
	assert.Equal(t, int32(2), opened.Load(), "Close dropped the idle connection")
}

func TestNew_RefusesHTTPSProxy(t *testing.T) {
	base := http.DefaultTransport.(*http.Transport)
	proxy := base.Proxy
	t.Cleanup(func() { base.Proxy = proxy })
	base.Proxy = http.ProxyURL(&url.URL{Scheme: "https", Host: "proxy.example.com"})
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()

	c, err := ejbca.New(tlsAuthority(t, srv), newTrust(t), testConfig())
	require.NoError(t, err)
	_, err = c.SOAP.Version(context.Background())
	assert.ErrorIs(t, err, ejbca.ErrHTTPSProxy)
}
