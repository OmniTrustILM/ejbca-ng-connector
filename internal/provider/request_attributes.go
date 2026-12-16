package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/eep"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/problem"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
)

var _ authority.RequestAttributeProvider = (*Provider)(nil)

// RequestAttributes answers the subject and SAN fields of the RA profile's
// end entity profile as request attributes.
func (p *Provider) RequestAttributes(ctx context.Context, req *mdl.CertificateAttributeListRequestDtoV3) ([]mdl.BaseAttributeDto, error) {
	profile, err := p.raEndEntityProfile(ctx, req)
	if err != nil {
		return nil, err
	}
	return eep.RequestAttributes(profile), nil
}

// raEndEntityProfile reads the end entity profile of the RA profile of req.
func (p *Provider) raEndEntityProfile(ctx context.Context, req *mdl.CertificateAttributeListRequestDtoV3) (eep.Profile, error) {
	ra, err := attr.ParseRAProfile(req.RaProfileAttributes)
	if err != nil {
		return eep.Profile{}, err
	}
	_, clients, err := p.connect(req.AuthorityAttributes)
	if err != nil {
		return eep.Profile{}, err
	}
	defer clients.Close()
	return endEntityProfile(ctx, clients, ra)
}

// endEntityProfile reads and parses the RA profile's end entity profile. A
// profile that cannot be read is an unexpected EJBCA answer.
func endEntityProfile(ctx context.Context, clients *ejbca.Clients, ra attr.RAProfile) (eep.Profile, error) {
	doc, err := clients.SOAP.Profile(ctx, ra.EEP.ID, "eep")
	if err != nil {
		return eep.Profile{}, problem.FromEJBCA(err)
	}
	profile, err := eep.Parse(ctx, doc)
	if err != nil {
		return eep.Profile{}, problem.FromEJBCA(fmt.Errorf("%w: end entity profile %d: %w", soap.ErrUnknown, ra.EEP.ID, err))
	}
	return profile, nil
}

// validateIdentity checks id against the end entity profile; a failure names
// the fields, never their values.
func validateIdentity(profile eep.Profile, id request.Identity) error {
	err := eep.Validate(profile, id)
	var ve *eep.ValidationError
	if errors.As(err, &ve) {
		return shared.Invalid("VALIDATION_FAILED", "The request does not satisfy the EJBCA end entity profile: %s",
			strings.Join(ve.Fields, ", "))
	}
	return err
}
