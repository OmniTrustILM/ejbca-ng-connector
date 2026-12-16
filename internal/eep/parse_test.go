package eep_test

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/eep"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return b
}

// captureDebugLogs sends the default logger to a DEBUG buffer for the test.
func captureDebugLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &logs
}

func parseFixture(t *testing.T, name string) eep.Profile {
	t.Helper()
	p, err := eep.Parse(context.Background(), fixture(t, name))
	require.NoError(t, err)
	return p
}

func TestParse_Basic(t *testing.T) {
	p := parseFixture(t, "eep-basic.xml")

	assert.Equal(t, []eep.Field{
		{Code: "CN", OID: "2.5.4.3", Instance: 1, Required: true, Modifiable: true},
		{Code: "O", OID: "2.5.4.10", Instance: 1, Modifiable: true, Default: "Acme"},
		{Code: "C", OID: "2.5.4.6", Instance: 1, Default: "SE", Allowed: []string{"SE"}},
	}, p.DN)
	assert.Equal(t, []eep.Field{
		{Code: "dNSName", SANType: mdl.GENERALNAMETYPE_DNS, Instance: 1, Modifiable: true},
	}, p.SAN)
	assert.Nil(t, p.Email, "the email field is not used")
}

// TestParse_LiveProfile reads an end entity profile as EJBCA CE 9.6.3
// exports it (root object org.cesecore.util.Base64GetHashMap): the subject DN
// and SAN fields in profile order, with their codes and flags. The
// directoryName field is not published.
func TestParse_LiveProfile(t *testing.T) {
	p := parseFixture(t, "eep-live.xml")

	assert.Equal(t, []eep.Field{
		{Code: "CN", OID: "2.5.4.3", Instance: 1, Required: true, Modifiable: true},
		{Code: "O", OID: "2.5.4.10", Instance: 1, Modifiable: true},
		{Code: "OU", OID: "2.5.4.11", Instance: 1, Modifiable: true},
		{Code: "OU", OID: "2.5.4.11", Instance: 2, Modifiable: true},
		{Code: "C", OID: "2.5.4.6", Instance: 1, Required: true, Allowed: []string{"CZ", "SK"}},
		{Code: "ORGANIZATIONIDENTIFIER", OID: "2.5.4.97", Instance: 1, Modifiable: true},
	}, p.DN)
	assert.Equal(t, []eep.Field{
		{Code: "dNSName", SANType: mdl.GENERALNAMETYPE_DNS, Instance: 1, Modifiable: true},
		{Code: "dNSName", SANType: mdl.GENERALNAMETYPE_DNS, Instance: 2, Modifiable: true},
		{Code: "rfc822Name", SANType: mdl.GENERALNAMETYPE_EMAIL, Instance: 1, Modifiable: true, EntityEmail: true},
	}, p.SAN)
	require.NotNil(t, p.Email)
	assert.Equal(t, eep.Field{Code: "EMAIL", Instance: 1, Modifiable: true}, *p.Email)
}

func TestParse_RepeatedFields(t *testing.T) {
	// The fixture uses the layout of profiles saved before the field
	// boundary grew: key 10000 is present, offsets are 10000 per kind.
	p := parseFixture(t, "eep-repeated.xml")

	require.Len(t, p.DN, 3)
	assert.Equal(t, eep.Field{Code: "CN", OID: "2.5.4.3", Instance: 1, Required: true, Modifiable: true}, p.DN[0])
	assert.Equal(t, eep.Field{Code: "OU", OID: "2.5.4.11", Instance: 1, Modifiable: true}, p.DN[1])
	assert.Equal(t, "OU", p.DN[2].Code)
	assert.Equal(t, 2, p.DN[2].Instance)
	assert.True(t, p.DN[2].Required)

	assert.Equal(t, []eep.Field{
		{Code: "dNSName", SANType: mdl.GENERALNAMETYPE_DNS, Instance: 1, Required: true, Modifiable: true},
		{Code: "dNSName", SANType: mdl.GENERALNAMETYPE_DNS, Instance: 2, Modifiable: true},
	}, p.SAN)
}

func TestParse_AllowedValues(t *testing.T) {
	p := parseFixture(t, "eep-repeated.xml")

	ou := p.DN[2]
	assert.False(t, ou.Modifiable)
	assert.Equal(t, []string{"A", "B", "C"}, ou.Allowed)
	assert.Empty(t, ou.Default, "a choice has no default")
}

func TestParse_Email(t *testing.T) {
	p := parseFixture(t, "eep-email.xml")
	require.NotNil(t, p.Email)
	assert.Equal(t, eep.Field{Code: "EMAIL", Instance: 1, Required: true, Modifiable: true, Default: "example.com"}, *p.Email)
	assert.Empty(t, p.SAN)

	assert.Nil(t, parseFixture(t, "eep-basic.xml").Email)
}

func TestParse_UnknownFieldsSkipped(t *testing.T) {
	logs := captureDebugLogs(t)

	p := parseFixture(t, "eep-unknown-fields.xml")

	var dn, san []string
	for _, f := range p.DN {
		dn = append(dn, f.Code)
	}
	for _, f := range p.SAN {
		san = append(san, f.Code)
	}
	assert.Equal(t, []string{"CN", "SURNAME"}, dn)
	assert.Equal(t, []string{"dNSName"}, san)
	for _, id := range []string{"101", "250", "25", "41", "777"} {
		assert.Contains(t, logs.String(), "fieldId="+id)
	}
	assert.Contains(t, logs.String(), "level=DEBUG")
}

func TestParse_Malformed(t *testing.T) {
	put := func(key, value string) string {
		return `<void method="put">` + key + value + `</void>`
	}
	doc := func(body string) string {
		return `<?xml version="1.0"?><java class="java.beans.XMLDecoder"><object class="java.util.LinkedHashMap">` +
			body + `</object></java>`
	}
	order := put(`<string>SUBJECTDNFIELDORDER</string>`,
		`<object class="java.util.ArrayList"><void method="add"><int>50000</int></void></object>`)
	for name, in := range map[string]string{
		"empty":            "",
		"not XML":          "this is not XML",
		"truncated":        doc(order)[:60],
		"no field order":   doc(put(`<string>version</string>`, `<float>20.0</float>`)),
		"order not a list": doc(put(`<string>SUBJECTDNFIELDORDER</string>`, `<string>50000</string>`)),
		"order not ints":   doc(put(`<string>SUBJECTDNFIELDORDER</string>`, `<object class="java.util.ArrayList"><void method="add"><int>x</int></void></object>`)),
		"no map":           `<java><string>x</string></java>`,
		"deep nesting":     strings.Repeat("<a>", 20000) + strings.Repeat("</a>", 20000),
		"entity":           `<!DOCTYPE j [<!ENTITY x "y">]><java>&x;</java>`,
	} {
		t.Run(name, func(t *testing.T) {
			require.NotPanics(t, func() {
				_, err := eep.Parse(context.Background(), []byte(in))
				require.ErrorIs(t, err, eep.ErrMalformed)
				assert.Equal(t, "the EJBCA end entity profile cannot be read", err.Error())
			})
		})
	}
}

func TestParse_Tolerant(t *testing.T) {
	// Unknown keys, odd value types and puts without two values are
	// ignored; a negative or out-of-range order entry is skipped.
	in := `<java><object class="java.util.HashMap">` +
		`<void method="put"><string>SUBJECTDNFIELDORDER</string><object class="java.util.ArrayList">` +
		`<void method="add"><int>-5</int></void><void method="add"><int>50000</int></void>` +
		`<void method="add"><string>x</string></void></object></void>` +
		`<void method="put"><int>5</int></void>` +
		`<void method="put"><int>notanint</int><string>v</string></void>` +
		`<void method="put"><long>5</long><string>v</string></void>` +
		`<void method="put"><int>2000005</int><string>true</string></void>` +
		`<void method="put"><int>3000005</int><boolean>true</boolean></void>` +
		`<void method="put"><int>5</int><string>  host  </string></void>` +
		`<void method="clear"/></object></java>`
	p, err := eep.Parse(context.Background(), []byte(in))
	require.NoError(t, err)
	assert.Equal(t, []eep.Field{{Code: "CN", OID: "2.5.4.3", Instance: 1, Modifiable: true, Default: "host"}}, p.DN)
	assert.Empty(t, p.SAN)
}

func TestParse_MergeCopyAndEntityEmail(t *testing.T) {
	put := func(key, value string) string {
		return `<void method="put">` + key + value + `</void>`
	}
	flag := func(key int) string { return put(`<int>`+strconv.Itoa(key)+`</int>`, `<boolean>true</boolean>`) }
	order := func(name string, entries ...int) string {
		var adds string
		for _, e := range entries {
			adds += `<void method="add"><int>` + strconv.Itoa(e) + `</int></void>`
		}
		return put(`<string>`+name+`</string>`, `<object class="java.util.ArrayList">`+adds+`</object>`)
	}
	doc := func(merge bool) []byte {
		return []byte(`<java><object class="java.util.LinkedHashMap">` +
			put(`<string>ALLOW_MERGEDN</string>`, `<boolean>`+strconv.FormatBool(merge)+`</boolean>`) +
			order("SUBJECTDNFIELDORDER", 30000, 50000) +
			order("SUBJECTALTNAMEFIELDORDER", 180000, 180001, 360000, 170000, 170001) +
			flag(5000018) + flag(5000036) + flag(5000005) + flag(1000017) +
			`</object></java>`)
	}

	p, err := eep.Parse(context.Background(), doc(true))
	require.NoError(t, err)
	assert.True(t, p.MergeDN)
	assert.True(t, p.DN[0].EntityEmail, "E may take the entity email")
	assert.False(t, p.DN[1].Copy, "only dNSName and UPN copy the CN")
	assert.Equal(t, []bool{true, false, true, false, false}, []bool{p.SAN[0].Copy, p.SAN[1].Copy, p.SAN[2].Copy,
		p.SAN[3].Copy, p.SAN[4].Copy})
	assert.Equal(t, []bool{true, false}, []bool{p.SAN[3].EntityEmail, p.SAN[4].EntityEmail},
		"rfc822Name uses the entity email when its use flag is set")

	p, err = eep.Parse(context.Background(), doc(false))
	require.NoError(t, err)
	assert.False(t, p.MergeDN)
}

func TestParse_OutOfRangeInstanceLogsOrderValue(t *testing.T) {
	logs := captureDebugLogs(t)

	in := `<java><object class="java.util.LinkedHashMap"><void method="put"><string>SUBJECTDNFIELDORDER</string>` +
		`<object class="java.util.ArrayList"><void method="add"><int>50100</int></void></object></void></object></java>`
	p, err := eep.Parse(context.Background(), []byte(in))
	require.NoError(t, err)
	assert.Empty(t, p.DN)
	assert.Contains(t, logs.String(), "orderEntry=50100")
	assert.NotContains(t, logs.String(), "fieldId=")
}
