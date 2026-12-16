package ejbca

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWithoutHTTPSProxy(t *testing.T) {
	var seen atomic.Int32
	proxy := httptest.NewUnstartedServer(http.NotFoundHandler())
	proxy.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, VerifyConnection: func(cs tls.ConnectionState) error {
		seen.Add(int32(len(cs.PeerCertificates))) //nolint:gosec // at most one certificate
		return nil
	}}
	proxy.StartTLS()
	defer proxy.Close()
	client := proxy.TLS.Certificates[0]
	proxyURL, err := url.Parse(proxy.URL)
	require.NoError(t, err)

	get := func(p func(*http.Request) (*url.URL, error)) error {
		tr := proxy.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &client, nil }
		tr.Proxy = p
		defer tr.CloseIdleConnections()
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://ejbca.example.com/", nil)
		require.NoError(t, err)
		resp, err := (&http.Client{Transport: tr}).Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}

	require.Error(t, get(http.ProxyURL(proxyURL)))
	require.Positive(t, seen.Load(), "Go presents the client certificate to an https proxy")
	seen.Store(0)

	require.ErrorIs(t, get(withoutHTTPSProxy(http.ProxyURL(proxyURL))), ErrHTTPSProxy)
	assert.Zero(t, seen.Load())
}

func TestWithoutHTTPSProxy_KeepsOthers(t *testing.T) {
	for _, raw := range []string{"http://proxy.example.com:3128", "socks5://proxy.example.com:1080"} {
		want, err := url.Parse(raw)
		require.NoError(t, err)
		got, err := withoutHTTPSProxy(http.ProxyURL(want))(nil)
		require.NoError(t, err, raw)
		assert.Equal(t, want, got)
	}
	got, err := withoutHTTPSProxy(http.ProxyURL(nil))(nil)
	require.NoError(t, err)
	assert.Nil(t, got)
}
