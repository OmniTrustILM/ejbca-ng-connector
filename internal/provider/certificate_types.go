package provider

import (
	"context"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/cvc"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/problem"
)

var _ authority.CertificateTypesProvider = (*Provider)(nil)

// CertificateTypes answers the certificate types of the CA selected in the RA
// profile or, without RA profile attributes, of every CA the client
// certificate may use; X.509 before CVC, each once. EJBCA does not expose a
// CA's type: the first certificate of its chain tells it. A CA without a
// chain adds no type.
func (p *Provider) CertificateTypes(ctx context.Context, req *mdl.CertificateTypesRequestDtoV3) ([]mdl.SupportedCertificateTypeDtoV3, error) {
	var names []string
	if len(req.RaProfileAttributes) > 0 {
		caName, err := attr.CAName(req.RaProfileAttributes)
		if err != nil {
			return nil, err
		}
		names = []string{caName}
	}
	a, clients, err := p.connect(req.AuthorityAttributes)
	if err != nil {
		return nil, err
	}
	defer clients.Close()
	if names == nil {
		if names, err = availableCAs(ctx, clients); err != nil {
			return nil, err
		}
	}
	var x509, cvcs bool
	for _, name := range names {
		chain, err := clients.SOAP.CAChain(ctx, name)
		if err != nil {
			return nil, problem.FromEJBCA(err)
		}
		if len(chain) > 0 {
			isCVC := cvc.IsCVC(chain[0])
			cvcs = cvcs || isCVC
			x509 = x509 || !isCVC
		}
	}
	var listed []mdl.CertificateType
	if x509 {
		listed = append(listed, mdl.CERTIFICATETYPE_X_509)
	}
	if cvcs {
		listed = append(listed, mdl.CERTIFICATETYPE_CVC)
	}
	types := make([]mdl.SupportedCertificateTypeDtoV3, 0, len(listed))
	for _, ct := range listed {
		types = append(types, *mdl.NewSupportedCertificateTypeDtoV3(ct))
	}
	shared.LoggerFromContext(ctx).InfoContext(ctx, "certificate types listed",
		"host", a.BaseURL.Host, "cas", len(names), "types", listed)
	return types, nil
}

// availableCAs returns the names of every CA the client certificate may use.
func availableCAs(ctx context.Context, clients *ejbca.Clients) ([]string, error) {
	cas, err := clients.SOAP.CAs(ctx)
	if err != nil {
		return nil, problem.FromEJBCA(err)
	}
	names := make([]string, 0, len(cas))
	for _, ca := range cas {
		names = append(names, ca.Name)
	}
	return names, nil
}
