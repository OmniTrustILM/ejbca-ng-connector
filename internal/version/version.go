// Package version carries build metadata injected via -ldflags.
package version

// Set at build time via:
//
//	-ldflags "-X github.com/OmniTrustILM/ejbca-ng-connector/internal/version.Version=... \
//	          -X github.com/OmniTrustILM/ejbca-ng-connector/internal/version.Commit=..."
var (
	Version = "2.0.0-SNAPSHOT"
	Commit  = "dev"
)
