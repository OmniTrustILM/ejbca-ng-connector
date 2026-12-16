package provider

import (
	"context"
	"errors"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/problem"
)

// Details of a client certificate EJBCA accepts at the TLS layer but does not
// let use the connector's operations.
const (
	detailClientNotAuthorized = "EJBCA does not authorize the client certificate in " + attr.NameClientKeystore +
		": add it to an EJBCA role with the access rules the connector needs"
	detailNoEndEntityProfile = "The EJBCA role of the client certificate in " + attr.NameClientKeystore +
		" grants no end entity profile: the connector cannot issue certificates without one"
)

// minMajor and minMinor are the oldest EJBCA release the connector supports.
const (
	minMajor = 8
	minMinor = 0
)

// CheckAuthorityConnection runs the connection check without returning the
// authority's metadata.
func (p *Provider) CheckAuthorityConnection(ctx context.Context, attrs []mdl.RequestAttribute) error {
	_, err := p.CheckAuthorityConnectionWithMetadata(ctx, attrs)
	return err
}

// CheckAuthorityConnectionWithMetadata reads the authority attributes,
// connects to EJBCA with the client certificate, reads its version and
// refuses a release older than the supported minimum. EJBCA answers its
// version to any client certificate its TLS accepts, so the check also lists the end entity
// profiles the certificate may use: it fails when EJBCA does not authorize
// the certificate or grants it none. It answers the version as metadata.
func (p *Provider) CheckAuthorityConnectionWithMetadata(ctx context.Context, attrs []mdl.RequestAttribute) ([]mdl.MetadataAttribute, error) {
	a, clients, err := p.connect(attrs)
	if err != nil {
		return nil, err
	}
	defer clients.Close()
	raw, err := clients.SOAP.Version(ctx)
	if err != nil {
		return nil, problem.FromEJBCA(err)
	}
	v, err := ejbca.ParseVersion(raw)
	if err != nil {
		return nil, problem.FromEJBCA(err)
	}
	if !v.AtLeast(minMajor, minMinor) {
		return nil, problem.Invalid("EJBCA 8.0 or newer is required")
	}
	if err := checkAuthorized(ctx, clients); err != nil {
		return nil, err
	}
	shared.LoggerFromContext(ctx).InfoContext(ctx, "EJBCA authority connection checked",
		"host", a.BaseURL.Host, "ejbcaVersion", v.String())
	return attr.AuthorityMeta(v.String()), nil
}

// checkAuthorized makes the client certificate list its end entity profiles.
func checkAuthorized(ctx context.Context, clients *ejbca.Clients) error {
	eeps, err := clients.SOAP.EndEntityProfiles(ctx)
	switch {
	case errors.Is(err, soap.ErrAuthorizationDenied):
		return problem.Invalid(detailClientNotAuthorized)
	case err != nil:
		return problem.FromEJBCA(err)
	case len(eeps) == 0:
		return problem.Invalid(detailNoEndEntityProfile)
	}
	return nil
}

// connect parses the authority attributes and builds the EJBCA clients for
// the call. The caller closes the clients.
func (p *Provider) connect(attrs []mdl.RequestAttribute) (attr.Authority, *ejbca.Clients, error) {
	a, err := attr.ParseAuthority(attrs)
	if err != nil {
		return attr.Authority{}, nil, err
	}
	clients, err := ejbca.New(a, p.trust, p.cfg)
	if err != nil {
		return attr.Authority{}, nil, problem.FromEJBCA(err)
	}
	return a, clients, nil
}
