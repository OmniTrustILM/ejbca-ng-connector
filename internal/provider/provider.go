// Package provider implements the Authority Provider v3 interface.
package provider

import (
	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/config"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/tlstrust"
)

// Provider is the Authority Provider v3 implementation. It is stateless:
// EJBCA clients are built per call from the replayed authority attributes.
type Provider struct {
	trust *tlstrust.Trust
	cfg   config.Config
}

var (
	_ authority.Provider                  = (*Provider)(nil)
	_ authority.AuthorityMetadataProvider = (*Provider)(nil)
)

// New returns the Provider using the global trust and configuration.
func New(trust *tlstrust.Trust, cfg config.Config) *Provider {
	return &Provider{trust: trust, cfg: cfg}
}
