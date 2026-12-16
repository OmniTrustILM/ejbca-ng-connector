package eep_test

import (
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/eep"
)

var attributeNamespace = uuid.MustParse("e7e54af3-7978-4598-a972-907300ec74fd")

func dataAttrs(t *testing.T, defs []mdl.BaseAttributeDto) map[string]*mdl.DataAttributeV3 {
	t.Helper()
	out := map[string]*mdl.DataAttributeV3{}
	var names []string
	for _, d := range defs {
		require.NotNil(t, d.BaseAttributeDtoV3)
		a := d.BaseAttributeDtoV3.DataAttributeV3
		require.NotNil(t, a)
		out[a.Name] = a
		names = append(names, a.Name)
	}
	require.Len(t, out, len(defs), "names are unique: %v", names)
	return out
}

func contentValues(t *testing.T, content []mdl.BaseAttributeContentDtoV3) []string {
	t.Helper()
	var out []string
	for _, c := range content {
		require.NotNil(t, c.StringAttributeContentV3)
		out = append(out, c.StringAttributeContentV3.Data)
	}
	return out
}

func TestRequestAttributes_Mapping(t *testing.T) {
	p := parseFixture(t, "eep-repeated.xml")
	p.DN = append(p.DN, parseFixture(t, "eep-basic.xml").DN[1:]...) // O default, C fixed
	defs := eep.RequestAttributes(p)

	attrs := dataAttrs(t, defs)
	var names []string
	for _, d := range defs {
		names = append(names, d.BaseAttributeDtoV3.DataAttributeV3.Name)
	}
	assert.Equal(t, []string{"data_dn_CN", "data_dn_OU", "data_dn_OU_2", "data_dn_O", "data_dn_C",
		"data_san_dNSName", "data_san_dNSName_2"}, names)

	for name, a := range attrs {
		assert.Equal(t, uuid.NewSHA1(attributeNamespace, []byte(name)).String(), a.Uuid, name)
		assert.Equal(t, mdl.ATTRIBUTETYPE_DATA, a.Type, name)
		assert.Equal(t, mdl.ATTRIBUTECONTENTTYPE_STRING, a.ContentType, name)
		assert.Equal(t, mdl.ATTRIBUTEVERSION_V3, a.SchemaVersion, name)
		assert.True(t, a.Properties.Visible, name)
		assert.NotEmpty(t, a.Properties.Label, name)
		require.NotNil(t, a.FieldMapping, name)
		assert.Equal(t, mdl.OBJECTTYPE_X509_CERTIFICATE, a.FieldMapping.ObjectType, name)
		require.Len(t, a.FieldMapping.Fields, 1, name)
	}
	assert.Equal(t, defs, eep.RequestAttributes(p), "stable across calls")

	cn := attrs["data_dn_CN"]
	assert.Equal(t, "Common Name (CN)", cn.Properties.Label)
	assert.True(t, cn.Properties.Required)
	assert.False(t, cn.Properties.ReadOnly)
	assert.False(t, cn.Properties.List)
	assert.Empty(t, cn.Content)
	rdn := cn.FieldMapping.Fields[0].RdnMappedField
	require.NotNil(t, rdn)
	assert.Equal(t, mdl.FIELDTYPE_RDN, rdn.FieldType)
	assert.Equal(t, "2.5.4.3", rdn.Rdn)
	assert.Equal(t, int32(0), rdn.GetOrder())

	ou2 := attrs["data_dn_OU_2"]
	assert.Equal(t, "Organizational Unit (OU) 2", ou2.Properties.Label)
	assert.True(t, ou2.Properties.List, "a choice is a list")
	assert.False(t, ou2.Properties.ReadOnly, "a choice of several values can be made")
	assert.Equal(t, []string{"A", "B", "C"}, contentValues(t, ou2.Content))
	assert.Equal(t, "2.5.4.11", ou2.FieldMapping.Fields[0].RdnMappedField.Rdn)
	assert.Equal(t, int32(2), ou2.FieldMapping.Fields[0].RdnMappedField.GetOrder())

	o := attrs["data_dn_O"]
	assert.False(t, o.Properties.Required)
	assert.False(t, o.Properties.ReadOnly)
	assert.Equal(t, []string{"Acme"}, contentValues(t, o.Content), "default value")

	c := attrs["data_dn_C"]
	assert.True(t, c.Properties.ReadOnly, "a single fixed value cannot be changed")
	assert.False(t, c.Properties.List)
	assert.Equal(t, []string{"SE"}, contentValues(t, c.Content))
	assert.Equal(t, int32(4), c.FieldMapping.Fields[0].RdnMappedField.GetOrder())

	dns2 := attrs["data_san_dNSName_2"]
	assert.Equal(t, "DNS name 2", dns2.Properties.Label)
	san := dns2.FieldMapping.Fields[0].SanMappedField
	require.NotNil(t, san)
	assert.Equal(t, mdl.FIELDTYPE_SAN, san.FieldType)
	assert.Equal(t, mdl.GENERALNAMETYPE_DNS, san.GeneralNameType)
	assert.Nil(t, san.OtherNameOid)
	assert.True(t, attrs["data_san_dNSName"].Properties.Required)
}

func TestRequestAttributes_SANTypes(t *testing.T) {
	p := eep.Profile{SAN: []eep.Field{
		{Code: "rfc822Name", SANType: mdl.GENERALNAMETYPE_EMAIL, Instance: 1, Modifiable: true},
		{Code: "iPAddress", SANType: mdl.GENERALNAMETYPE_IP, Instance: 1, Modifiable: true},
		{Code: "uniformResourceIdentifier", SANType: mdl.GENERALNAMETYPE_URI, Instance: 1, Modifiable: true},
	}}
	attrs := dataAttrs(t, eep.RequestAttributes(p))
	for name, want := range map[string]mdl.GeneralNameType{
		"data_san_rfc822Name":                mdl.GENERALNAMETYPE_EMAIL,
		"data_san_iPAddress":                 mdl.GENERALNAMETYPE_IP,
		"data_san_uniformResourceIdentifier": mdl.GENERALNAMETYPE_URI,
	} {
		require.Contains(t, attrs, name)
		assert.Equal(t, want, attrs[name].FieldMapping.Fields[0].SanMappedField.GeneralNameType, name)
	}
}

func TestRequestAttributes_UPN(t *testing.T) {
	p := eep.Profile{SAN: []eep.Field{
		{Code: "upn", SANType: mdl.GENERALNAMETYPE_OTHER_NAME, Instance: 1, Required: true,
			Default: "corp.example", Allowed: []string{"corp.example"}},
		{Code: "upn", SANType: mdl.GENERALNAMETYPE_OTHER_NAME, Instance: 2, Allowed: []string{"a.example", "b.example"}},
		{Code: "upn", SANType: mdl.GENERALNAMETYPE_OTHER_NAME, Instance: 3, Modifiable: true, Default: "c.example"},
	}}
	attrs := dataAttrs(t, eep.RequestAttributes(p))

	upn := attrs["data_san_upn"]
	require.NotNil(t, upn)
	san := upn.FieldMapping.Fields[0].SanMappedField
	require.NotNil(t, san)
	assert.Equal(t, mdl.GENERALNAMETYPE_OTHER_NAME, san.GeneralNameType)
	assert.Equal(t, "1.3.6.1.4.1.311.20.2.3", san.GetOtherNameOid())
	assert.Equal(t, mdl.EXTENSIONVALUEENCODING_UTF8_STRING, san.GetOtherNameValueEncoding())

	// EJBCA keeps only the domain: the value is typed, the domain described.
	for name, desc := range map[string]string{
		"data_san_upn":   "Must end with @corp.example.",
		"data_san_upn_2": "Must end with @a.example or @b.example.",
		"data_san_upn_3": "Usually ends with @c.example.",
	} {
		a := attrs[name]
		require.NotNil(t, a, name)
		assert.False(t, a.Properties.ReadOnly, name)
		assert.False(t, a.Properties.List, name)
		assert.Empty(t, a.Content, name)
		assert.Equal(t, desc, a.GetDescription(), name)
	}
	assert.True(t, attrs["data_san_upn"].Properties.Required)
}

func TestRequestAttributes_EmailInDN(t *testing.T) {
	attrs := dataAttrs(t, eep.RequestAttributes(eep.Profile{DN: []eep.Field{
		{Code: "E", OID: "1.2.840.113549.1.9.1", Instance: 1, Default: "example.com", Allowed: []string{"example.com"}},
		{Code: "E", OID: "1.2.840.113549.1.9.1", Instance: 2, Modifiable: true},
	}}))

	e := attrs["data_dn_E"]
	assert.False(t, e.Properties.ReadOnly)
	assert.Empty(t, e.Content)
	assert.Equal(t, "Must end with @example.com.", e.GetDescription())
	assert.Equal(t, "1.2.840.113549.1.9.1", e.FieldMapping.Fields[0].RdnMappedField.Rdn)
	assert.Nil(t, attrs["data_dn_E_2"].Description, "no domain, no description")
}

func TestRequestAttributes_Empty(t *testing.T) {
	assert.Empty(t, eep.RequestAttributes(eep.Profile{}))
}

func TestRequestAttributes_CopyFieldOptional(t *testing.T) {
	copied := eep.Field{Code: "dNSName", Instance: 1, SANType: "dNSName", Required: true, Copy: true}
	typed := eep.Field{Code: "dNSName", Instance: 2, SANType: "dNSName", Required: true, Modifiable: true}

	attrs := dataAttrs(t, eep.RequestAttributes(eep.Profile{SAN: []eep.Field{copied, typed}}))

	a := attrs["data_san_dNSName"]
	assert.False(t, a.Properties.Required, "EJBCA fills the field from the CN")
	assert.True(t, a.Properties.ReadOnly)
	assert.Empty(t, a.Content)
	assert.True(t, attrs["data_san_dNSName_2"].Properties.Required)
}

func TestRequestAttributes_EntityEmailFieldOptional(t *testing.T) {
	email := func(instance int) eep.Field {
		return eep.Field{Code: "E", Instance: instance, Required: true, Modifiable: true, EntityEmail: true}
	}
	p := eep.Profile{
		DN: []eep.Field{email(1), email(2)},
		SAN: []eep.Field{{Code: "rfc822Name", SANType: mdl.GENERALNAMETYPE_EMAIL, Instance: 1,
			Required: true, Modifiable: true, EntityEmail: true}},
		MergeDN: true, Email: &eep.Field{Modifiable: true},
	}
	required := func(p eep.Profile) []bool {
		a := dataAttrs(t, eep.RequestAttributes(p))
		return []bool{a["data_dn_E"].Properties.Required, a["data_dn_E_2"].Properties.Required,
			a["data_san_rfc822Name"].Properties.Required}
	}
	assert.Equal(t, []bool{false, true, false}, required(p), "EJBCA fills one field of each from the email")

	noMerge, noEmail := p, p
	noMerge.MergeDN, noEmail.Email = false, nil
	assert.Equal(t, []bool{true, true, true}, required(noMerge), "nothing fills them without merge")
	assert.Equal(t, []bool{true, true, true}, required(noEmail), "the end entity has no email")
}

func TestRequestAttributes_RFC822NameValues(t *testing.T) {
	field := func(modifiable bool, value string, allowed ...string) *mdl.DataAttributeV3 {
		f := eep.Field{Code: "rfc822Name", SANType: mdl.GENERALNAMETYPE_EMAIL, Instance: 1, Required: true,
			Modifiable: modifiable, Default: value, Allowed: allowed, EntityEmail: true}
		return dataAttrs(t, eep.RequestAttributes(eep.Profile{SAN: []eep.Field{f}}))["data_san_rfc822Name"]
	}
	domains := field(true, "a.example;b.example")
	assert.Empty(t, domains.Content, "a domain is not a value to send")
	assert.Equal(t, "Usually ends with @a.example or @b.example.", domains.GetDescription())

	address := field(true, "me@a.example")
	assert.Len(t, address.Content, 1)
	assert.Nil(t, address.Description)

	assert.True(t, field(false, "me@a.example", "me@a.example").Properties.ReadOnly)
	assert.False(t, field(false, "", "").Properties.ReadOnly, "it takes the end entity's email")
}

func TestEmailRequired(t *testing.T) {
	email := func(required bool, value string) *eep.Field {
		return &eep.Field{Required: required, Modifiable: true, Default: value}
	}
	assert.False(t, eep.Profile{}.EmailRequired())
	assert.False(t, eep.Profile{Email: email(false, "")}.EmailRequired())
	assert.True(t, eep.Profile{Email: email(true, "")}.EmailRequired())
	assert.True(t, eep.Profile{Email: email(true, "me@a.example")}.EmailRequired(), "filled only with merge")
	assert.True(t, eep.Profile{MergeDN: true, Email: email(true, "a.example")}.EmailRequired(), "a domain fills nothing")
	assert.False(t, eep.Profile{MergeDN: true, Email: email(true, "me@a.example")}.EmailRequired())
}
