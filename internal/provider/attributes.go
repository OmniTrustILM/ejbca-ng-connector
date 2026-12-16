package provider

import (
	"context"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/version"
)

var (
	_ authority.AuthorityAttributeProvider   = (*Provider)(nil)
	_ authority.RAProfileAttributeProvider   = (*Provider)(nil)
	_ authority.AttributeDefinitionsProvider = (*Provider)(nil)
)

// AuthorityAttributes answers the authority connection attributes.
func (*Provider) AuthorityAttributes(context.Context) ([]mdl.BaseAttributeDto, error) {
	return attr.AuthorityAttributes(), nil
}

// RAProfileAttributes answers the RA profile attributes. The schema is
// static: the profile and CA lists come from the attribute callback.
func (*Provider) RAProfileAttributes(context.Context, []mdl.RequestAttribute) ([]mdl.BaseAttributeDto, error) {
	return attr.RAProfileAttributes(), nil
}

// ListDefinitions answers every attribute definition the connector publishes.
func (*Provider) ListDefinitions(context.Context) (*mdl.AttributeDefinitionsDto, error) {
	return mdl.NewAttributeDefinitionsDto(version.Version, attr.Definitions()), nil
}

// GetDefinition answers the attribute definition with uuid.
func (*Provider) GetDefinition(_ context.Context, uuid string) (*mdl.BaseAttributeDto, error) {
	for _, d := range attr.Definitions() {
		if authority.DefinitionUUID(d) == uuid {
			return &d, nil
		}
	}
	return nil, authority.ErrDefinitionNotFound.WithProperty("uuid", uuid)
}
