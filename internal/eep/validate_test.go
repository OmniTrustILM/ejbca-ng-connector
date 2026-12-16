package eep_test

import (
	"errors"
	"strings"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/eep"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
)

func TestValidate(t *testing.T) {
	// CN required; OU optional; OU 2 required, one of A;B;C; O optional;
	// C fixed to SE; dNSName required; dNSName 2 optional; E and UPN
	// fixed to a domain.
	p := parseFixture(t, "eep-repeated.xml")
	p.DN = append(p.DN, parseFixture(t, "eep-basic.xml").DN[1:]...)
	p.DN = append(p.DN, eep.Field{Code: "E", Instance: 1, Allowed: []string{"example.com"}, EntityEmail: true})
	p.SAN = append(p.SAN, eep.Field{Code: "upn", SANType: mdl.GENERALNAMETYPE_OTHER_NAME, Instance: 1,
		Allowed: []string{"corp.example"}})

	dn := func(kv ...string) []request.Entry {
		var out []request.Entry
		for i := 0; i < len(kv); i += 2 {
			out = append(out, request.Entry{Type: kv[i], Value: kv[i+1]})
		}
		return out
	}
	valid := request.Identity{
		DN:  dn("CN", "host", "OU", "B", "C", "SE"),
		SAN: dn("dNSName", "host.example"),
	}
	for _, tc := range []struct {
		name string
		id   request.Identity
		want []string
	}{
		{"ok", valid, nil},
		{"ok, choice matched in any position", request.Identity{
			DN:  dn("OU", "free", "OU", "C", "CN", "host", "E", "a@example.com"),
			SAN: dn("dNSName", "a", "dNSName", "b", "upn", "u@corp.example"),
		}, nil},
		{"missing required", request.Identity{DN: dn("OU", "A")},
			[]string{"data_dn_CN", "data_san_dNSName"}},
		{"value outside allowed", request.Identity{DN: dn("CN", "h", "OU", "D"), SAN: valid.SAN},
			[]string{"data_dn_OU_2"}},
		{"changed read-only", request.Identity{DN: dn("CN", "h", "OU", "A", "C", "DE"), SAN: valid.SAN},
			[]string{"data_dn_C"}},
		{"domain outside allowed", request.Identity{
			DN:  dn("CN", "h", "OU", "A"),
			SAN: dn("dNSName", "h", "upn", "u@evil.example", "upn", "v@corp.example"),
		}, []string{"data_san_upn_2"}},
		{"E may be the entity email, left to EJBCA", request.Identity{
			DN:  dn("CN", "h", "OU", "A", "E", "a@other.example"),
			SAN: dn("dNSName", "h"),
		}, nil},
		{"undefined component", request.Identity{
			DN:  dn("CN", "h", "OU", "A", "L", "Town", "OU", "x", "OU", "y"),
			SAN: dn("dNSName", "a", "iPAddress", "10.0.0.1", "dNSName", "b", "dNSName", "c"),
		}, []string{"data_dn_OU_3", "data_dn_L", "data_san_dNSName_3", "data_san_iPAddress"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := eep.Validate(p, tc.id)
			if tc.want == nil {
				require.NoError(t, err)
				return
			}
			var ve *eep.ValidationError
			require.True(t, errors.As(err, &ve), "%v", err)
			assert.Equal(t, tc.want, ve.Fields)
			assert.Equal(t, "the request does not satisfy the end entity profile: "+strings.Join(tc.want, ", "),
				err.Error(), "names only, never values")
		})
	}
}

func TestValidate_EmptyProfileAcceptsEmptyIdentity(t *testing.T) {
	require.NoError(t, eep.Validate(eep.Profile{}, request.Identity{}))
}

// field builds a profile field for the merge and copy cases.
func field(code string, required, modifiable bool, dflt string, mutate ...func(*eep.Field)) eep.Field {
	f := eep.Field{Code: code, Instance: 1, Required: required, Modifiable: modifiable, Default: dflt}
	if !modifiable {
		f.Allowed = []string{dflt}
	}
	for _, m := range mutate {
		m(&f)
	}
	return f
}

func TestValidate_MergeFillsDefaults(t *testing.T) {
	p := eep.Profile{DN: []eep.Field{
		field("CN", true, true, ""),
		field("O", true, true, "Acme"),
		field("C", true, false, "SE"),
		field("OU", true, false, "", func(f *eep.Field) { f.Allowed = []string{"A", "B"} }),
	}}
	id := request.Identity{DN: []request.Entry{{Type: "CN", Value: "host"}}}

	err := eep.Validate(p, id)
	var ve *eep.ValidationError
	require.True(t, errors.As(err, &ve))
	assert.Equal(t, []string{"data_dn_O", "data_dn_C", "data_dn_OU"}, ve.Fields, "without merge, defaults do not count")

	p.MergeDN = true
	require.NoError(t, eep.Validate(p, id))
	err = eep.Validate(p, request.Identity{})
	require.True(t, errors.As(err, &ve))
	assert.Equal(t, []string{"data_dn_CN"}, ve.Fields, "a required field without default is still missing")
}

func TestValidate_CopyFromCN(t *testing.T) {
	copyField := func(f *eep.Field) { f.Copy = true }
	p := eep.Profile{
		DN: []eep.Field{field("CN", true, true, "")},
		SAN: []eep.Field{
			field("dNSName", true, false, "fixed.example", copyField),
			field("upn", false, false, "corp.example", copyField),
		},
	}
	cn := []request.Entry{{Type: "CN", Value: "host.example"}}

	// A fixed copy field takes the CN (CN@domain for UPN).
	require.NoError(t, eep.Validate(p, request.Identity{DN: cn, SAN: []request.Entry{
		{Type: "dNSName", Value: "host.example"}, {Type: "upn", Value: "host.example@corp.example"},
	}}))

	err := eep.Validate(p, request.Identity{DN: cn, SAN: []request.Entry{{Type: "dNSName", Value: "other.example"}}})
	var ve *eep.ValidationError
	require.True(t, errors.As(err, &ve))
	assert.Equal(t, []string{"data_san_dNSName"}, ve.Fields)

	// EJBCA copies the CN into a missing copy field, with or without merge.
	require.NoError(t, eep.Validate(p, request.Identity{DN: cn}))

	// Without a CN there is nothing to copy.
	err = eep.Validate(p, request.Identity{})
	require.True(t, errors.As(err, &ve))
	assert.Equal(t, []string{"data_dn_CN", "data_san_dNSName"}, ve.Fields)

	p.MergeDN = true
	require.NoError(t, eep.Validate(p, request.Identity{DN: cn}))
}

func TestValidate_EntityEmailLeftToEJBCA(t *testing.T) {
	email := func(f *eep.Field) { f.EntityEmail = true }
	p := eep.Profile{
		DN:  []eep.Field{field("E", true, false, "example.com", email)},
		SAN: []eep.Field{field("rfc822Name", true, true, "", email)},
	}

	err := eep.Validate(p, request.Identity{})
	var ve *eep.ValidationError
	require.True(t, errors.As(err, &ve))
	assert.Equal(t, []string{"data_dn_E", "data_san_rfc822Name"}, ve.Fields, "without merge nothing fills them")

	p.MergeDN = true
	require.NoError(t, eep.Validate(p, request.Identity{}), "EJBCA may fill them from the email")
}

func TestValidate_UnknownCodesLeftToEJBCA(t *testing.T) {
	// The parser does not publish registeredID or directoryName fields, so
	// it cannot tell whether the profile has them: EJBCA decides.
	p := eep.Profile{SAN: []eep.Field{field("dNSName", true, true, "")}}
	id := request.Identity{SAN: []request.Entry{
		{Type: "dNSName", Value: "a.example"},
		{Type: "registeredID", Value: "1.2.3.4"},
		{Type: "directoryName", Value: "CN=Dir"},
	}}
	require.NoError(t, eep.Validate(p, id))
}
