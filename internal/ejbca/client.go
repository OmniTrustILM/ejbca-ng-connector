package ejbca

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/config"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/rest"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/tlstrust"
)

const (
	soapPath = "/ejbca/ejbcaws/ejbcaws"
	restPath = "/ejbca/ejbca-rest-api"
)

// Clients are the SOAP and REST clients of one authority. They share one
// HTTP client presenting the authority's client certificate.
type Clients struct {
	SOAP *soap.Client
	REST *rest.Client

	transport *http.Transport
}

// Close drops the idle connections of the clients. Clients are built per
// call, so the caller closes them when the call is done.
func (c *Clients) Close() {
	c.transport.CloseIdleConnections()
}

// New builds the clients for authority a. They are built per call from the
// replayed attributes and hold no state between calls.
func New(a attr.Authority, trust *tlstrust.Trust, cfg config.Config) (*Clients, error) {
	tlsConfig, err := ClientTLS(a, trust)
	if err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	transport.Proxy = withoutHTTPSProxy(transport.Proxy)
	var rt http.RoundTripper = transport
	if a.TrustUnresolved {
		rt = trustUnresolvedTransport{transport}
	}
	hc := &http.Client{
		Transport: rt,
		Timeout:   cfg.HTTPTimeout,
		// The client certificate goes to the ejbcaUrl host only: a redirect
		// is answered as is, never followed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	base := a.BaseURL.String()
	return &Clients{
		SOAP:      soap.New(hc, base+soapPath),
		REST:      rest.New(hc, base+restPath),
		transport: transport,
	}, nil
}

// ErrHTTPSProxy marks a call refused because the configured proxy is itself
// reached over TLS.
var ErrHTTPSProxy = errors.New("the outbound proxy URL uses https")

// withoutHTTPSProxy refuses the https proxies next selects: the transport
// would present the client certificate to such a proxy too.
func withoutHTTPSProxy(next func(*http.Request) (*url.URL, error)) func(*http.Request) (*url.URL, error) {
	return func(req *http.Request) (*url.URL, error) {
		u, err := next(req)
		if err == nil && u != nil && u.Scheme == "https" {
			return nil, ErrHTTPSProxy
		}
		return u, err
	}
}

// ErrTrustUnresolved marks a failed TLS handshake with an unknown authority
// for a request that carried trusted certificates without their content.
var ErrTrustUnresolved = errors.New("server certificate is not trusted and the request carried trusted certificates without content")

// trustUnresolvedTransport tags an unknown-authority failure with
// ErrTrustUnresolved, so the answer can say what was missing.
type trustUnresolvedTransport struct {
	next http.RoundTripper
}

func (t trustUnresolvedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(req)
	if err != nil && untrustedIssuer(err) {
		return resp, fmt.Errorf("%w: %w", ErrTrustUnresolved, err)
	}
	return resp, err
}

// untrustedIssuer reports a server certificate that no trust anchor vouches
// for. Platform verifiers report it as an opaque verification error, so any
// verification failure other than a bad host name or an invalid certificate
// counts.
func untrustedIssuer(err error) bool {
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	var verification *tls.CertificateVerificationError
	switch {
	case errors.As(err, &unknown):
		return true
	case errors.As(err, &invalid), errors.As(err, &hostname):
		return false
	}
	return errors.As(err, &verification)
}
