package problem_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/rest"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/problem"
)

func asShared(t *testing.T, err error) *shared.Error {
	t.Helper()
	var se *shared.Error
	require.ErrorAs(t, err, &se)
	return se
}

func urlErr(err error) error {
	return &url.Error{Op: "Post", URL: "https://ejbca.example.com", Err: err}
}

func TestFromEJBCA(t *testing.T) {
	for name, tc := range map[string]struct {
		in       error
		status   int
		contains string
	}{
		"not found":             {fmt.Errorf("NotFoundException: %w", soap.ErrNotFound), http.StatusNotFound, "not found"},
		"already exists":        {soap.ErrAlreadyExists, http.StatusConflict, "already"},
		"waiting":               {&soap.ErrWaitingForApproval{RequestID: 7}, http.StatusConflict, "approval"},
		"approval denied":       {soap.ErrApprovalDenied, http.StatusConflict, "approval"},
		"authz denied":          {soap.ErrAuthorizationDenied, http.StatusBadRequest, attr.NameClientKeystore},
		"profile violation":     {soap.ErrProfileViolation, http.StatusBadRequest, "end entity profile"},
		"ca offline":            {soap.ErrCAOffline, http.StatusServiceUnavailable, "offline"},
		"extension refused":     {soap.ErrExtensionRefused, http.StatusBadRequest, attr.NameExtensionData},
		"bad signature":         {soap.ErrBadRequestSignature, http.StatusBadRequest, "proof of possession"},
		"subject dn not unique": {soap.ErrSubjectDNNotUnique, http.StatusConflict, "unique subject DN"},
		"public key not unique": {soap.ErrPublicKeyNotUnique, http.StatusConflict, "new key pair"},
		"login refused":         {soap.ErrLoginRefused, http.StatusConflict, "or an administrator"},
		"unknown fault":         {soap.ErrUnknown, http.StatusBadGateway, "unexpected"},
		"keystore":              {&ejbca.KeystoreError{}, http.StatusBadRequest, ""},
		"rest 404":              {&rest.StatusError{Status: 404}, http.StatusNotFound, "not found"},
		"rest 409":              {&rest.StatusError{Status: 409}, http.StatusConflict, "already"},
		"rest 403":              {&rest.StatusError{Status: 403}, http.StatusBadRequest, attr.NameClientKeystore},
		"rest 400":              {&rest.StatusError{Status: 400}, http.StatusBadRequest, "refused"},
		"rest 503":              {&rest.StatusError{Status: 503}, http.StatusServiceUnavailable, "unavailable"},
		"rest 500":              {&rest.StatusError{Status: 500}, http.StatusBadGateway, "unexpected"},
		"rest malformed":        {rest.ErrMalformedResponse, http.StatusBadGateway, "unexpected"},
		"rest too large":        {rest.ErrResponseTooLarge, http.StatusBadGateway, "unexpected"},
		"unknown version":       {ejbca.ErrUnknownVersion, http.StatusBadGateway, "unexpected"},
		"unknown authority":     {urlErr(&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}), http.StatusServiceUnavailable, attr.NameTrustedCertificates},
		"expired server":        {urlErr(x509.CertificateInvalidError{Reason: x509.Expired}), http.StatusServiceUnavailable, attr.NameTrustedCertificates},
		"hostname":              {urlErr(x509.HostnameError{Host: "x"}), http.StatusServiceUnavailable, attr.NameTrustedCertificates},
		"client cert alert":     {urlErr(&net.OpError{Op: "remote error", Err: tls.AlertError(42)}), http.StatusServiceUnavailable, attr.NameClientKeystore},
		"other alert":           {urlErr(&net.OpError{Op: "remote error", Err: tls.AlertError(70)}), http.StatusServiceUnavailable, "TLS handshake"},
		"refused":               {urlErr(&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}), http.StatusServiceUnavailable, "unreachable"},
		"dns":                   {urlErr(&net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "ejbca.example.com"}}), http.StatusServiceUnavailable, "unreachable"},
		"timeout":               {urlErr(context.DeadlineExceeded), http.StatusServiceUnavailable, "did not answer in time"},
		"dial timeout":          {urlErr(&net.OpError{Op: "dial", Err: context.DeadlineExceeded}), http.StatusServiceUnavailable, "unreachable"},
		"reset":                 {urlErr(&net.OpError{Op: "read", Err: syscall.ECONNRESET}), http.StatusServiceUnavailable, attr.NameClientKeystore},
		"eof":                   {urlErr(io.EOF), http.StatusServiceUnavailable, attr.NameClientKeystore},
		"other":                 {errors.New("something odd"), http.StatusServiceUnavailable, "EJBCA"},
	} {
		t.Run(name, func(t *testing.T) {
			se := asShared(t, problem.FromEJBCA(tc.in))
			assert.Equal(t, tc.status, se.Status)
			assert.Contains(t, se.Detail, tc.contains)
		})
	}
}

func TestProblem_ApprovalFaults(t *testing.T) {
	for name, tc := range map[string]struct {
		in     error
		detail string
	}{
		"exists":  {fmt.Errorf("editUser: ApprovalException: %w", soap.ErrApprovalExists), "An EJBCA approval request for this change is already waiting for a decision"},
		"expired": {fmt.Errorf("getRemainingNumberOfApprovals: ApprovalRequestExpiredException: %w", soap.ErrApprovalExpired), "The EJBCA approval request has expired"},
	} {
		t.Run(name, func(t *testing.T) {
			se := asShared(t, problem.FromEJBCA(tc.in))
			assert.Equal(t, http.StatusConflict, se.Status)
			assert.Equal(t, "POLICY_VIOLATION", se.ErrorCode)
			assert.Equal(t, tc.detail, se.Detail)
		})
	}
}

func TestProblem_AlreadyRevokedWording(t *testing.T) {
	se := asShared(t, problem.FromEJBCA(fmt.Errorf("revokeCert: AlreadyRevokedException: %w", soap.ErrAlreadyRevoked)))
	assert.Equal(t, http.StatusConflict, se.Status)
	assert.Equal(t, "ALREADY_REVOKED", se.ErrorCode)
	assert.Equal(t, "EJBCA reported that the certificate is already revoked", se.Detail)
	assert.NotContains(t, se.Detail, "already exists")
}

func TestFromEJBCA_PassesThroughProblemsAndNil(t *testing.T) {
	require.NoError(t, problem.FromEJBCA(nil))
	in := authority.ErrInvalidRequest
	assert.Same(t, in, problem.FromEJBCA(in))
}

func TestFromEJBCA_KeystoreDetailIsItsMessage(t *testing.T) {
	err := ejbca.NewKeystoreError("data_clientKeystore cannot be read")
	se := asShared(t, problem.FromEJBCA(err))
	assert.Equal(t, "data_clientKeystore cannot be read", se.Detail)
}

// TestProblem_NoRawFaultText runs every fault fixture through the SOAP client
// and the problem mapping: the rendered detail never carries EJBCA's text.
func TestProblem_NoRawFaultText(t *testing.T) {
	files, err := filepath.Glob("../ejbca/soap/testdata/fault-*.xml")
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			body, err := os.ReadFile(f)
			require.NoError(t, err)
			c := soap.New(&http.Client{Transport: fixedResponse(body)}, "http://ejbca.invalid/ejbca/ejbcaws/ejbcaws")
			_, err = c.Version(context.Background())
			require.Error(t, err)
			se := asShared(t, problem.FromEJBCA(err))
			for _, raw := range []string{"internal", "Internal", "authorizer", "1652389506", "198271199", "7a11cafe", "CN="} {
				assert.NotContains(t, se.Detail, raw)
			}
			assert.Nil(t, se.Cause, "a fault cause would carry EJBCA's text into the log record of every problem")
		})
	}
}

type fixedResponse []byte

func (b fixedResponse) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusInternalServerError,
		Header:     http.Header{"Content-Type": {"text/xml"}},
		Body:       io.NopCloser(bytes.NewReader(b)),
	}, nil
}

func TestFromEJBCA_HTTPSProxy(t *testing.T) {
	err := problem.FromEJBCA(&url.Error{Op: "Post", URL: "https://ejbca.example.com", Err: ejbca.ErrHTTPSProxy})
	assert.ErrorIs(t, err, ejbca.ErrHTTPSProxy)
	assert.Contains(t, err.Error(), "NO_PROXY")
}
