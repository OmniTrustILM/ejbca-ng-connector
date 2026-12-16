package ejbca

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTrustUnresolvedTransport_TagsOnlyUntrustedIssuer(t *testing.T) {
	cases := map[string]struct {
		err    error
		tagged bool
	}{
		"unknown authority": {&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, true},
		"opaque platform":   {&tls.CertificateVerificationError{Err: errors.New("certificate is not trusted")}, true},
		"hostname":          {&tls.CertificateVerificationError{Err: x509.HostnameError{Host: "x"}}, false},
		"expired":           {&tls.CertificateVerificationError{Err: x509.CertificateInvalidError{Reason: x509.Expired}}, false},
		"network":           {io.ErrUnexpectedEOF, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rt := trustUnresolvedTransport{roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, tc.err })}
			_, err := rt.RoundTrip(httptest.NewRequest(http.MethodGet, "https://ejbca.example.com", nil))
			require.Error(t, err)
			assert.Equal(t, tc.tagged, errors.Is(err, ErrTrustUnresolved))
			assert.ErrorIs(t, err, tc.err)
		})
	}
}
