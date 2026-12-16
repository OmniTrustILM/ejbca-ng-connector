package provider

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/problem"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
)

// revocationReasons maps the revocation reasons to their RFC 5280 codes.
var revocationReasons = map[mdl.CertificateRevocationReason]int{
	mdl.CERTIFICATEREVOCATIONREASON_UNSPECIFIED:            0,
	mdl.CERTIFICATEREVOCATIONREASON_KEY_COMPROMISE:         1,
	mdl.CERTIFICATEREVOCATIONREASON_C_A_COMPROMISE:         2,
	mdl.CERTIFICATEREVOCATIONREASON_AFFILIATION_CHANGED:    3,
	mdl.CERTIFICATEREVOCATIONREASON_SUPERSEDED:             4,
	mdl.CERTIFICATEREVOCATIONREASON_CESSATION_OF_OPERATION: 5,
	mdl.CERTIFICATEREVOCATIONREASON_CERTIFICATE_HOLD:       6,
	mdl.CERTIFICATEREVOCATIONREASON_PRIVILEGE_WITHDRAWN:    9,
	mdl.CERTIFICATEREVOCATIONREASON_A_A_COMPROMISE:         10,
}

// Revoke revokes the certificate in EJBCA by its issuer DN and serial
// number. A certificate EJBCA already revoked counts as revoked; a card
// verifiable certificate is refused. When EJBCA queues the revocation for
// approval, the answer is accepted and its meta names the approval request
// and the certificate.
func (p *Provider) Revoke(ctx context.Context, req *mdl.CertificateRevocationRequestDtoV3) (*mdl.CertificateDataResponseDtoV3, bool, error) {
	cert, err := parseCertificate(req.Certificate,
		"card verifiable certificates cannot be revoked through EJBCA by this connector")
	if err != nil {
		return nil, false, err
	}
	code, ok := revocationReasons[req.Reason]
	if !ok {
		return nil, false, request.Invalid(fmt.Sprintf("the revocation reason %s is not supported", req.Reason))
	}
	issuer, err := issuerDN(cert)
	if err != nil {
		return nil, false, err
	}
	a, clients, err := p.connect(req.AuthorityAttributes)
	if err != nil {
		return nil, false, err
	}
	defer clients.Close()
	serial := fmt.Sprintf("%X", cert.SerialNumber)
	msg := "certificate revoked"
	err = clients.SOAP.Revoke(ctx, issuer, serial, code)
	if id, waiting := approvalRequest(err); waiting {
		resp := waitingResponse(attr.ApprovalMeta(attr.OperationRevoke, id), attr.RevocationMeta(issuer, serial))
		logWaiting(ctx, a, resp.Meta, "issuer", issuer, "serialNumber", serial, "reason", req.Reason)
		return resp, true, nil
	}
	if errors.Is(err, soap.ErrAlreadyRevoked) {
		msg = "certificate already revoked"
	} else if err != nil {
		return nil, false, problem.FromEJBCA(err)
	}
	shared.LoggerFromContext(ctx).InfoContext(ctx, msg,
		"host", a.BaseURL.Host, "issuer", issuer, "serialNumber", serial, "reason", req.Reason)
	return nil, false, nil
}

// issuerDN renders the issuer as encoded, one RDN per encoded set and in its
// order: EJBCA finds the CA by the hash of this DN, so repeated attributes
// must not be merged as pkix.Name does.
func issuerDN(cert *x509.Certificate) (string, error) {
	var seq pkix.RDNSequence
	if rest, err := asn1.Unmarshal(cert.RawIssuer, &seq); err != nil || len(rest) > 0 {
		return "", request.Invalid("the certificate issuer cannot be read")
	}
	return seq.String(), nil
}
