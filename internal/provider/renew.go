package provider

import (
	"context"
	"strings"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
)

// Renew enrolls a new request for the end entity named in the certificate's
// metadata or, without it, for the end entity EJBCA issued the certificate
// to. The end entity keeps its email and extension data, and its subject and
// SANs unless the request has structured content, which then replaces them;
// it is set back to NEW with a new enrollment password and the certificate
// profile of the RA profile.
func (p *Provider) Renew(ctx context.Context, req *mdl.CertificateRenewRequestDtoV3) (*mdl.CertificateDataResponseDtoV3, bool, error) {
	if req.Request == nil || strings.TrimSpace(*req.Request) == "" {
		return nil, false, request.Invalid("EJBCA needs a certificate request to renew")
	}
	format := requestFormat(req.Format)
	ra, err := attr.ParseRAProfile(req.RaProfileAttributes)
	if err != nil {
		return nil, false, err
	}
	endEntity, err := renewedEndEntity(req.Meta, req.ExistingCertificate, ra)
	if err != nil {
		return nil, false, err
	}
	override, err := requestContentIdentity(ctx, req.RequestContent, format)
	if err != nil {
		return nil, false, err
	}
	der, override, err := decodeRequest(*req.Request, format, override, true)
	if err != nil {
		return nil, false, err
	}
	a, clients, err := p.connect(req.AuthorityAttributes)
	if err != nil {
		return nil, false, err
	}
	defer clients.Close()
	username, err := endEntity(ctx, clients)
	if err != nil {
		return nil, false, err
	}
	user, err := p.existingEndEntity(ctx, clients, ra, username, override, "The EJBCA end entity of this certificate no longer exists")
	if err != nil {
		return nil, false, err
	}
	resp, accepted, err := p.enroll(ctx, clients, user, false, certRequest{format, der}, ra, attr.OperationRenew)
	if err != nil {
		return nil, false, err
	}
	logEnrollment(ctx, "certificate renewed", a, user, format, resp, accepted)
	return resp, accepted, nil
}

// renewedEndEntity returns how to find the username of the end entity of the
// certificate being renewed: its metadata names it, or else EJBCA identifies
// existing, which is checked here.
func renewedEndEntity(meta []mdl.MetadataAttribute, existing string,
	ra attr.RAProfile) (func(context.Context, *ejbca.Clients) (string, error), error) {
	if username, ok := attr.MetaValue(meta, attr.NameMetaEjbcaUsername); ok {
		return func(context.Context, *ejbca.Clients) (string, error) { return username, nil }, nil
	}
	if strings.TrimSpace(existing) == "" {
		return nil, request.Invalid("renewal needs the " + attr.NameMetaEjbcaUsername + " meta or the existing certificate")
	}
	cert, err := parseIdentified(existing)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, clients *ejbca.Clients) (string, error) {
		return identify(ctx, clients, cert, ra)
	}, nil
}
