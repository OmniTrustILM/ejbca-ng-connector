package ejbca_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca"
)

func TestParseVersion(t *testing.T) {
	for in, want := range map[string]ejbca.Version{
		"EJBCA 9.6.3 Community (5045c834d0c99315db96d88d32cc449ff334b07f)": {Edition: "Community", Major: 9, Minor: 6, Patch: 3},
		"EJBCA 8.0.0.1 Enterprise":          {Edition: "Enterprise", Major: 8, Minor: 0, Patch: 0},
		"  EJBCA 7.11 Community":            {Edition: "Community", Major: 7, Minor: 11},
		"Keyfactor EJBCA 9.1.0 Community":   {Edition: "Community", Major: 9, Minor: 1},
		"EJBCA 10.0.0":                      {Major: 10},
		"EJBCA 9.2.0-SNAPSHOT":              {Major: 9, Minor: 2},
		"EJBCA 9.1.1 Community (abc) Extra": {Edition: "Community", Major: 9, Minor: 1, Patch: 1},
	} {
		got, err := ejbca.ParseVersion(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}

	for _, bad := range []string{
		"", "EJBCA", "EJBCA Community", "Wildfly 9.1.1", "EJBCA x.y.z", "XEJBCA 9.1.0", "EJBCA 9",
		"EJBCA 99999999999999999999.0.0", "EJBCA 9.99999999999999999999",
		"EJBCA 9.1.99999999999999999999", "\x00\xff",
	} {
		assert.NotPanics(t, func() {
			_, err := ejbca.ParseVersion(bad)
			assert.Error(t, err, "%q", bad)
		})
	}
}

func TestVersion_AtLeast(t *testing.T) {
	v := ejbca.Version{Major: 8, Minor: 0, Patch: 0}
	assert.True(t, v.AtLeast(8, 0))
	assert.True(t, v.AtLeast(7, 11))
	assert.False(t, v.AtLeast(8, 1))
	assert.False(t, ejbca.Version{Major: 7, Minor: 11}.AtLeast(8, 0))
	assert.True(t, ejbca.Version{Major: 9, Minor: 0}.AtLeast(8, 5))
}

func TestVersion_String(t *testing.T) {
	assert.Equal(t, "9.6.3 Community", ejbca.Version{Edition: "Community", Major: 9, Minor: 6, Patch: 3}.String())
	assert.Equal(t, "10.0.0", ejbca.Version{Major: 10}.String())
}
