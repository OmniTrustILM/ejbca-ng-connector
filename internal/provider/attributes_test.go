package provider

import (
	"context"
	"net/http"
	"testing"

	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/config"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/version"
)

func TestAttributeSchemas(t *testing.T) {
	ctx, p := context.Background(), New(nil, config.Config{})

	got, err := p.AuthorityAttributes(ctx)
	require.NoError(t, err)
	assert.Equal(t, attr.AuthorityAttributes(), got)

	got, err = p.RAProfileAttributes(ctx, nil)
	require.NoError(t, err)
	assert.Equal(t, attr.RAProfileAttributes(), got)
}

func TestDefinitions_ListAndGet(t *testing.T) {
	ctx, p := context.Background(), New(nil, config.Config{})

	list, err := p.ListDefinitions(ctx)
	require.NoError(t, err)
	assert.Equal(t, version.Version, list.ConnectorVersion)

	var listed []string
	for _, d := range list.Definitions {
		listed = append(listed, authority.DefinitionUUID(d))
	}
	for _, d := range attr.Definitions() {
		uuid := authority.DefinitionUUID(d)
		require.NotEmpty(t, uuid)
		assert.Contains(t, listed, uuid)

		got, err := p.GetDefinition(ctx, uuid)
		require.NoError(t, err, uuid)
		assert.Equal(t, d, *got)
	}
	assert.Len(t, listed, len(attr.AuthorityAttributes())+len(attr.RAProfileAttributes())+len(attr.IssueAttributes(&attr.Email{}))+
		len(attr.DiscoveryAttributes()))

	_, err = p.GetDefinition(ctx, "00000000-0000-0000-0000-000000000000")
	_ = requireProblem(t, err, http.StatusNotFound, "ATTRIBUTE_DEFINITION_NOT_FOUND")
}
