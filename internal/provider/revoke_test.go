package provider

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
)

func revokeRequest(e *ejbcaEnv, t *testing.T, der []byte, reason mdl.CertificateRevocationReason) *mdl.CertificateRevocationRequestDtoV3 {
	t.Helper()
	return mdl.NewCertificateRevocationRequestDtoV3(e.attrs(t, e.serverCA), enrollRAProfile(attr.UsernameCN),
		base64.StdEncoding.EncodeToString(der), reason)
}

func TestRevoke_Reasons(t *testing.T) {
	ca := issue(t, "issuing-ca", nil, true)
	cert := issue(t, "alice", ca, false).cert
	for reason, code := range map[mdl.CertificateRevocationReason]int{
		mdl.CERTIFICATEREVOCATIONREASON_UNSPECIFIED:            0,
		mdl.CERTIFICATEREVOCATIONREASON_KEY_COMPROMISE:         1,
		mdl.CERTIFICATEREVOCATIONREASON_C_A_COMPROMISE:         2,
		mdl.CERTIFICATEREVOCATIONREASON_AFFILIATION_CHANGED:    3,
		mdl.CERTIFICATEREVOCATIONREASON_SUPERSEDED:             4,
		mdl.CERTIFICATEREVOCATIONREASON_CESSATION_OF_OPERATION: 5,
		mdl.CERTIFICATEREVOCATIONREASON_CERTIFICATE_HOLD:       6,
		mdl.CERTIFICATEREVOCATIONREASON_PRIVILEGE_WITHDRAWN:    9,
		mdl.CERTIFICATEREVOCATIONREASON_A_A_COMPROMISE:         10,
	} {
		t.Run(string(reason), func(t *testing.T) {
			e, calls := enrollEnv(t, nil, nil)
			logs := captureLogs(t)

			resp, accepted, err := enrollProvider(t).Revoke(context.Background(), revokeRequest(e, t, cert.Raw, reason))
			require.NoError(t, err)
			assert.Nil(t, resp)
			assert.False(t, accepted)

			require.Equal(t, []string{"revokeCert"}, ops(*calls))
			args := parseCall(t, (*calls)[0].raw).Args
			assert.Equal(t, []string{"CN=issuing-ca", fmt.Sprintf("%X", cert.SerialNumber), strconv.Itoa(code)}, args)
			assert.Contains(t, logs.String(), "certificate revoked")
		})
	}

	t.Run("unknown reason", func(t *testing.T) {
		e, calls := enrollEnv(t, nil, nil)
		_, _, err := enrollProvider(t).Revoke(context.Background(), revokeRequest(e, t, cert.Raw, "removeFromCRL"))
		se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
		assert.Equal(t, "the revocation reason removeFromCRL is not supported", se.Detail)
		assert.Empty(t, *calls)
	})
}

func TestRevoke_AlreadyRevokedIsSuccess(t *testing.T) {
	e, calls := enrollEnv(t, nil, map[string]string{"revokeCert": soapFault(t, "AlreadyRevokedException")})
	logs := captureLogs(t)

	resp, accepted, err := enrollProvider(t).Revoke(context.Background(),
		revokeRequest(e, t, issue(t, "alice", nil, false).cert.Raw, mdl.CERTIFICATEREVOCATIONREASON_SUPERSEDED))
	require.NoError(t, err)
	assert.Nil(t, resp)
	assert.False(t, accepted)
	assert.Equal(t, []string{"revokeCert"}, ops(*calls))
	assert.Contains(t, logs.String(), "certificate already revoked")
}

func TestRevoke_NotFound(t *testing.T) {
	e, _ := enrollEnv(t, nil, map[string]string{"revokeCert": soapFault(t, "NotFoundException")})

	_, _, err := enrollProvider(t).Revoke(context.Background(),
		revokeRequest(e, t, issue(t, "alice", nil, false).cert.Raw, mdl.CERTIFICATEREVOCATIONREASON_UNSPECIFIED))
	_ = requireProblem(t, err, http.StatusNotFound, "RESOURCE_NOT_FOUND")
}

func TestRevoke_NotX509(t *testing.T) {
	for name, mutate := range map[string]func(*mdl.CertificateRevocationRequestDtoV3){
		"garbage":    func(r *mdl.CertificateRevocationRequestDtoV3) { r.Certificate = "Zm9v" },
		"not base64": func(r *mdl.CertificateRevocationRequestDtoV3) { r.Certificate = "!!!" },
		"empty":      func(r *mdl.CertificateRevocationRequestDtoV3) { r.Certificate = "" },
	} {
		t.Run(name, func(t *testing.T) {
			e, calls := enrollEnv(t, nil, nil)
			req := revokeRequest(e, t, issue(t, "alice", nil, false).cert.Raw, mdl.CERTIFICATEREVOCATIONREASON_UNSPECIFIED)
			mutate(req)
			_, _, err := enrollProvider(t).Revoke(context.Background(), req)
			_ = requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
			assert.Empty(t, *calls)
		})
	}
}

func TestRevoke_InvalidAuthority(t *testing.T) {
	e, calls := enrollEnv(t, nil, nil)
	req := revokeRequest(e, t, issue(t, "alice", nil, false).cert.Raw, mdl.CERTIFICATEREVOCATIONREASON_UNSPECIFIED)
	req.AuthorityAttributes = nil

	_, _, err := enrollProvider(t).Revoke(context.Background(), req)
	_ = requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Empty(t, *calls)
}

// leafUnder issues a certificate of serial under a CA whose subject is
// encoded exactly as issuer.
func leafUnder(t *testing.T, issuer pkix.RDNSequence, serial int64) *x509.Certificate {
	t.Helper()
	raw, err := asn1.Marshal(issuer)
	require.NoError(t, err)
	ca := issue(t, "unused", nil, true)
	tmpl := *ca.cert
	tmpl.RawSubject = raw
	caDER, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &ca.key.PublicKey, ca.key)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "alice"},
		NotBefore: caCert.NotBefore, NotAfter: caCert.NotAfter,
	}, caCert, &ca.key.PublicKey, ca.key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func TestRevoke_IssuerDNAsEncoded(t *testing.T) {
	atv := func(oid asn1.ObjectIdentifier, v string) []pkix.AttributeTypeAndValue {
		return []pkix.AttributeTypeAndValue{{Type: oid, Value: v}}
	}
	cert := leafUnder(t, pkix.RDNSequence{
		atv(asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}, "com"),
		atv(asn1.ObjectIdentifier{2, 5, 4, 10}, "Acme"),
		atv(asn1.ObjectIdentifier{2, 5, 4, 11}, "PKI"),
		atv(asn1.ObjectIdentifier{2, 5, 4, 11}, "Issuing"),
		atv(asn1.ObjectIdentifier{2, 5, 4, 3}, "Issuing CA"),
	}, 0x1a)
	e, calls := enrollEnv(t, nil, nil)

	_, _, err := enrollProvider(t).Revoke(context.Background(),
		revokeRequest(e, t, cert.Raw, mdl.CERTIFICATEREVOCATIONREASON_UNSPECIFIED))
	require.NoError(t, err)
	args := parseCall(t, find(t, *calls, "revokeCert").raw).Args
	assert.Equal(t, []string{"CN=Issuing CA,OU=Issuing,OU=PKI,O=Acme,0.9.2342.19200300.100.1.25=com", "1A", "0"}, args,
		"one RDN per OU, in encoded order")
}

func TestRevoke_WaitingForApproval(t *testing.T) {
	cert := issue(t, "alice", issue(t, "issuing-ca", nil, true), false).cert
	e, calls := enrollEnv(t, nil, map[string]string{"revokeCert": soapFault(t, "WaitingForApprovalException")})
	logs := captureLogs(t)

	resp, accepted, err := enrollProvider(t).Revoke(context.Background(),
		revokeRequest(e, t, cert.Raw, mdl.CERTIFICATEREVOCATIONREASON_KEY_COMPROMISE))
	serial := fmt.Sprintf("%X", cert.SerialNumber)
	requireWaiting(t, resp, accepted, err, append(attr.ApprovalMeta(attr.OperationRevoke, waitingID),
		attr.RevocationMeta("CN=issuing-ca", serial)...))
	assert.Equal(t, []string{"revokeCert"}, ops(*calls))
	assert.Contains(t, logs.String(), "waiting for EJBCA approval")
	assert.Contains(t, logs.String(), "operation=revoke")
	assert.NotContains(t, logs.String(), "certificate revoked")
}

func TestRevoke_CVC_Refused(t *testing.T) {
	e, calls := enrollEnv(t, nil, nil)
	req := revokeRequest(e, t, cvcFixture(t, "terminal-00001.cvc-der"), mdl.CERTIFICATEREVOCATIONREASON_UNSPECIFIED)

	_, _, err := enrollProvider(t).Revoke(context.Background(), req)
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Equal(t, "card verifiable certificates cannot be revoked through EJBCA by this connector", se.Detail)
	assert.Empty(t, *calls)
}
