// Package problem maps EJBCA client errors to go-sdk problem errors with fixed
// messages. EJBCA's own text never reaches a response.
package problem

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"reflect"
	"syscall"

	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/rest"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
)

// Fixed details. Each names the attribute to check where one is at fault.
const (
	detailNotFound        = "EJBCA reported that the requested object was not found"
	detailAlreadyExists   = "EJBCA reported that the object already exists"
	detailAlreadyRevoked  = "EJBCA reported that the certificate is already revoked"
	detailWaiting         = "EJBCA is waiting for an approval of this request"
	detailApprovalDenied  = "EJBCA reported that the approval was denied or has expired"
	detailApprovalExists  = "An EJBCA approval request for this change is already waiting for a decision"
	detailApprovalExpired = "The EJBCA approval request has expired"
	detailAuthzDenied     = "EJBCA denied the request: the client certificate in " + attr.NameClientKeystore +
		" lacks the access rules it needs"
	detailProfile   = "The request does not satisfy the EJBCA end entity profile"
	detailExtension = "The EJBCA certificate profile does not allow an extension of " + attr.NameExtensionData +
		": add a matching custom certificate extension to the certificate profile or remove the extension"
	detailSignature   = "EJBCA refused the certificate request: its signature (proof of possession) is invalid"
	detailSubjectDN   = "The CA requires a unique subject DN and another end entity already holds a certificate with this subject DN"
	detailPublicKey   = "The CA requires unique public keys and another end entity already holds a certificate for this key: use a new key pair"
	detailOvertaken   = "Another request or an administrator changed the EJBCA end entity while this request was enrolling, so no certificate was issued: retry the request"
	detailRefused     = "EJBCA refused the request as invalid"
	detailCAOffline   = "The EJBCA certificate authority is offline"
	detailUnavailable = "EJBCA is unavailable"
	detailUnexpected  = "EJBCA returned an unexpected answer"
	detailServerTrust = "The EJBCA server certificate is not trusted or does not match the host: check " +
		attr.NameTrustedCertificates + " and " + attr.NameEjbcaURL
	detailHTTPSProxy = "The connector's outbound proxy URL uses https, which would give the proxy the client certificate: " +
		"set HTTPS_PROXY to an http or socks5 URL, or add the EJBCA host to NO_PROXY"
	detailTrustUnresolved = "The EJBCA server certificate is not trusted: the request carried " +
		attr.NameTrustedCertificates + " without its content, so only the connector's configured trusted " +
		"certificates apply; set TRUSTED_CERTIFICATES on the connector or check " + attr.NameEjbcaURL
	detailClientCert = "EJBCA rejected the client certificate: check that the certificate in " +
		attr.NameClientKeystore + " is valid and issued by a CA EJBCA trusts"
	detailHandshake   = "The TLS handshake with EJBCA failed"
	detailUnreachable = "EJBCA is unreachable: check " + attr.NameEjbcaURL + " and the network"
	detailNoAnswer    = "EJBCA did not answer in time"
	detailClosed      = "EJBCA closed the connection: if it persists, check that EJBCA accepts the client certificate in " +
		attr.NameClientKeystore
	detailFailed = "The call to EJBCA failed"
)

// clientCertAlerts are the TLS alerts a server sends when it does not accept
// the client certificate: bad_certificate, unsupported_certificate,
// certificate_revoked, certificate_expired, certificate_unknown, unknown_ca,
// access_denied and certificate_required.
var clientCertAlerts = map[uint8]bool{42: true, 43: true, 44: true, 45: true, 46: true, 48: true, 49: true, 116: true}

// FromEJBCA maps err from the EJBCA clients to a go-sdk problem. A problem is
// returned as is; nil stays nil.
func FromEJBCA(err error) error {
	if err == nil {
		return nil
	}
	var se *shared.Error
	if errors.As(err, &se) {
		return se
	}
	var ke *ejbca.KeystoreError
	if errors.As(err, &ke) {
		return Invalid(ke.Error())
	}
	if p := fromFault(err); p != nil {
		return p
	}
	var status *rest.StatusError
	if errors.As(err, &status) {
		return fromStatus(status.Status)
	}
	if errors.Is(err, rest.ErrMalformedResponse) || errors.Is(err, rest.ErrResponseTooLarge) ||
		errors.Is(err, ejbca.ErrUnknownVersion) {
		return upstream()
	}
	if errors.Is(err, ejbca.ErrHTTPSProxy) {
		return connectionFailed(detailHTTPSProxy).WithCause(err)
	}
	if errors.Is(err, ejbca.ErrTrustUnresolved) {
		return connectionFailed(detailTrustUnresolved).WithCause(err)
	}
	// Transport failures carry no EJBCA text; the cause is kept for the log.
	return connectionFailed(transportDetail(err)).WithCause(err)
}

func fromFault(err error) *shared.Error {
	var wait *soap.ErrWaitingForApproval
	switch {
	case errors.As(err, &wait):
		return shared.Conflict("POLICY_VIOLATION", detailWaiting)
	case errors.Is(err, soap.ErrNotFound):
		return shared.NotFound("RESOURCE_NOT_FOUND", detailNotFound)
	case errors.Is(err, soap.ErrAlreadyExists):
		return shared.Conflict("RESOURCE_ALREADY_EXISTS", detailAlreadyExists)
	case errors.Is(err, soap.ErrSubjectDNNotUnique):
		return shared.Conflict("RESOURCE_ALREADY_EXISTS", detailSubjectDN)
	case errors.Is(err, soap.ErrPublicKeyNotUnique):
		return shared.Conflict("RESOURCE_ALREADY_EXISTS", detailPublicKey)
	case errors.Is(err, soap.ErrAlreadyRevoked):
		return shared.Conflict("ALREADY_REVOKED", detailAlreadyRevoked)
	case errors.Is(err, soap.ErrApprovalDenied):
		return shared.Conflict("POLICY_VIOLATION", detailApprovalDenied)
	case errors.Is(err, soap.ErrApprovalExists):
		return shared.Conflict("POLICY_VIOLATION", detailApprovalExists)
	case errors.Is(err, soap.ErrApprovalExpired):
		return shared.Conflict("POLICY_VIOLATION", detailApprovalExpired)
	case errors.Is(err, soap.ErrLoginRefused):
		return shared.Conflict("POLICY_VIOLATION", detailOvertaken)
	case errors.Is(err, soap.ErrAuthorizationDenied):
		return Invalid(detailAuthzDenied)
	case errors.Is(err, soap.ErrProfileViolation):
		return Invalid(detailProfile)
	case errors.Is(err, soap.ErrExtensionRefused):
		return Invalid(detailExtension)
	case errors.Is(err, soap.ErrBadRequestSignature):
		return Invalid(detailSignature)
	case errors.Is(err, soap.ErrCAOffline):
		return connectionFailed(detailCAOffline)
	case errors.Is(err, soap.ErrUnknown):
		return upstream()
	}
	return nil
}

func fromStatus(status int) *shared.Error {
	switch status {
	case http.StatusNotFound:
		return shared.NotFound("RESOURCE_NOT_FOUND", detailNotFound)
	case http.StatusConflict:
		return shared.Conflict("RESOURCE_ALREADY_EXISTS", detailAlreadyExists)
	case http.StatusUnauthorized, http.StatusForbidden:
		return Invalid(detailAuthzDenied)
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return Invalid(detailRefused)
	case http.StatusServiceUnavailable:
		return connectionFailed(detailUnavailable)
	}
	return upstream()
}

// transportDetail says whether the server's trust, the client certificate or
// the network failed.
func transportDetail(err error) string {
	var unknownAuthority x509.UnknownAuthorityError
	var invalidCert x509.CertificateInvalidError
	var hostname x509.HostnameError
	var verification *tls.CertificateVerificationError
	switch {
	case errors.As(err, &unknownAuthority), errors.As(err, &invalidCert),
		errors.As(err, &hostname), errors.As(err, &verification):
		return detailServerTrust
	}
	if code, ok := remoteAlert(err); ok {
		if clientCertAlerts[code] {
			return detailClientCert
		}
		return detailHandshake
	}
	var dnsErr *net.DNSError
	var opErr *net.OpError
	var netErr net.Error
	switch {
	case errors.As(err, &dnsErr), errors.As(err, &opErr) && opErr.Op == "dial":
		return detailUnreachable
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return detailNoAnswer
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		// Under TLS 1.3 a server that refuses the client certificate may
		// close the connection instead of its alert reaching the client.
		return detailClosed
	}
	return detailFailed
}

// remoteAlert returns the TLS alert the server sent. crypto/tls reports a
// received alert as a net.OpError "remote error" around an unexported uint8
// type, so its code is read by kind.
func remoteAlert(err error) (uint8, bool) {
	var alert tls.AlertError
	if errors.As(err, &alert) {
		return uint8(alert), true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "remote error" && opErr.Err != nil {
		if v := reflect.ValueOf(opErr.Err); v.Kind() == reflect.Uint8 {
			return uint8(v.Uint()), true
		}
	}
	return 0, false
}

// Invalid returns an INVALID_REQUEST problem with detail.
func Invalid(detail string) *shared.Error {
	e := *authority.ErrInvalidRequest
	e.Detail = detail
	return &e
}

func connectionFailed(detail string) *shared.Error {
	e := *authority.ErrConnectionFailed
	e.Detail = detail
	return &e
}

func upstream() *shared.Error {
	return &shared.Error{
		Status:    http.StatusBadGateway,
		ErrorCode: "UPSTREAM_ERROR",
		Title:     http.StatusText(http.StatusBadGateway),
		Detail:    detailUnexpected,
		TypeURI:   "about:blank",
	}
}
