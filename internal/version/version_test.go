package version_test

import (
	"testing"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/version"
)

func TestDefaultsArePlaceholders(t *testing.T) {
	// The test binary carries no -ldflags, so these literals are always what
	// is present; matching them exactly (not just non-empty) is what proves
	// the fallback values documented in the package comment are correct.
	if version.Version != "2.0.0-SNAPSHOT" {
		t.Errorf("Version = %q, want %q", version.Version, "2.0.0-SNAPSHOT")
	}
	if version.Commit != "dev" {
		t.Errorf("Commit = %q, want %q", version.Commit, "dev")
	}
}
