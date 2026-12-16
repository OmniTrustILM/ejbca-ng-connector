package provider

import (
	"context"
	"encoding/base64"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/cvc"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/problem"
)

// GetCaCertificates answers the certificate chain of the CA selected in the
// RA profile, in the order EJBCA returns it: the CA's own certificate first.
// Each certificate is typed CVC or X.509 by its content.
func (p *Provider) GetCaCertificates(ctx context.Context, req *mdl.CaCertificatesRequestDtoV3) (*mdl.CaCertificatesResponseDtoV3, error) {
	caName, err := attr.CAName(req.RaProfileAttributes)
	if err != nil {
		return nil, err
	}
	a, clients, err := p.connect(req.AuthorityAttributes)
	if err != nil {
		return nil, err
	}
	defer clients.Close()
	chain, err := clients.SOAP.CAChain(ctx, caName)
	if err != nil {
		return nil, problem.FromEJBCA(err)
	}
	if len(chain) == 0 {
		return nil, shared.NotFound("RESOURCE_NOT_FOUND", "EJBCA returned no certificates for the CA")
	}
	certs := make([]mdl.CertificateDataResponseDtoV3, 0, len(chain))
	for _, der := range chain {
		c := mdl.NewCertificateDataResponseDtoV3()
		c.SetCertificateData(base64.StdEncoding.EncodeToString(der))
		c.SetCertificateType(certificateType(der))
		certs = append(certs, *c)
	}
	shared.LoggerFromContext(ctx).InfoContext(ctx, "CA certificates retrieved",
		"host", a.BaseURL.Host, "ca", caName, "certificates", len(certs))
	return mdl.NewCaCertificatesResponseDtoV3(certs), nil
}

// certificateType is the type of the certificate der.
func certificateType(der []byte) mdl.CertificateType {
	if cvc.IsCVC(der) {
		return mdl.CERTIFICATETYPE_CVC
	}
	return mdl.CERTIFICATETYPE_X_509
}

// GetCrl answers the latest CRL of the CA selected in the RA profile, or its
// delta CRL when the request asks for it. A CA that has issued none is a not
// found problem.
func (p *Provider) GetCrl(ctx context.Context, req *mdl.CrlRequestDtoV3) (*mdl.CrlResponseDtoV3, error) {
	caName, err := attr.CAName(req.RaProfileAttributes)
	if err != nil {
		return nil, err
	}
	a, clients, err := p.connect(req.AuthorityAttributes)
	if err != nil {
		return nil, err
	}
	defer clients.Close()
	delta := req.GetDelta()
	der, err := clients.SOAP.LatestCRL(ctx, caName, delta)
	if err != nil {
		return nil, problem.FromEJBCA(err)
	}
	if len(der) == 0 {
		if delta {
			return nil, shared.NotFound("RESOURCE_NOT_FOUND", "EJBCA has issued no delta CRL for the CA")
		}
		return nil, shared.NotFound("RESOURCE_NOT_FOUND", "EJBCA has issued no CRL for the CA")
	}
	shared.LoggerFromContext(ctx).InfoContext(ctx, "CRL retrieved",
		"host", a.BaseURL.Host, "ca", caName, "delta", delta, "bytes", len(der))
	return mdl.NewCrlResponseDtoV3(base64.StdEncoding.EncodeToString(der)), nil
}
