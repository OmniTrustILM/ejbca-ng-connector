package attr_test

import (
	"encoding/json"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr/attrtest"
)

func raProfileByName(t *testing.T) map[string]*mdl.DataAttributeV3 {
	t.Helper()
	defs := attr.RAProfileAttributes()
	require.Len(t, defs, 7)
	byName := map[string]*mdl.DataAttributeV3{}
	for i := range defs {
		d := defs[i].BaseAttributeDtoV3.DataAttributeV3
		require.NotNil(t, d)
		assert.Equal(t, mdl.ATTRIBUTEVERSION_V3, d.SchemaVersion)
		assert.Equal(t, mdl.ATTRIBUTETYPE_DATA, d.Type)
		assert.True(t, d.Properties.Visible, d.Name)
		assert.NotEmpty(t, d.Properties.Label, d.Name)
		byName[d.Name] = d
	}
	return byName
}

func TestRAProfileAttributes_Schema(t *testing.T) {
	byName := raProfileByName(t)
	for _, want := range []struct {
		name, uuid string
		ct         mdl.AttributeContentType
		required   bool
		list       bool
	}{
		{"data_endEntityProfile", "2c0cde78-96e5-47ac-9126-576846c1d518", mdl.ATTRIBUTECONTENTTYPE_OBJECT, true, true},
		{"data_certificateProfile", "e8e44a9c-d5b9-4190-90e7-4e2b15f544c6", mdl.ATTRIBUTECONTENTTYPE_OBJECT, true, true},
		{"data_certificationAuthority", "4a2bf23f-4d43-4186-a370-a009cbc495af", mdl.ATTRIBUTECONTENTTYPE_OBJECT, true, true},
		{"data_usernameGenMethod", "ea97c18d-3514-48bd-8b08-3e789ef4d497", mdl.ATTRIBUTECONTENTTYPE_STRING, true, true},
		{"data_usernamePrefix", "305622bc-8060-4a0a-881c-3b3dc83d3a98", mdl.ATTRIBUTECONTENTTYPE_STRING, false, false},
		{"data_usernamePostfix", "9039ac3c-3a23-4fa4-bfe4-6ac942e7c6a3", mdl.ATTRIBUTECONTENTTYPE_STRING, false, false},
		{"data_sendNotifications", "3e51cbba-988f-4e49-800f-a4c7f027bf12", mdl.ATTRIBUTECONTENTTYPE_BOOLEAN, false, false},
	} {
		d := byName[want.name]
		require.NotNil(t, d, want.name)
		assert.Equal(t, want.uuid, d.Uuid, want.name)
		assert.Equal(t, want.ct, d.ContentType, want.name)
		assert.Equal(t, want.required, d.Properties.Required, want.name)
		assert.Equal(t, want.list, d.Properties.List, want.name)
		assert.False(t, d.Properties.MultiSelect, want.name)
	}

	method := byName[attr.NameUsernameGenMethod]
	var options []string
	for _, c := range method.Content {
		require.NotNil(t, c.StringAttributeContentV3)
		options = append(options, c.StringAttributeContentV3.Data)
	}
	assert.Equal(t, []string{"RANDOM", "CN", "SUBJECT_DN_HASH"}, options, "RANDOM first: the default")

	prefix := byName[attr.NameUsernamePrefix]
	require.Len(t, prefix.Content, 1)
	assert.Equal(t, "ee-", prefix.Content[0].StringAttributeContentV3.Data)
	assert.Empty(t, byName[attr.NameUsernamePostfix].Content)

	notify := byName[attr.NameSendNotifications]
	require.Len(t, notify.Content, 1)
	require.NotNil(t, notify.Content[0].BooleanAttributeContentV3)
	assert.False(t, notify.Content[0].BooleanAttributeContentV3.Data)
}

func TestRAProfileAttributes_Callbacks(t *testing.T) {
	byName := raProfileByName(t)

	eep := byName[attr.NameEndEntityProfile].AttributeCallback
	require.NotNil(t, eep)
	require.NotNil(t, eep.DependsOn, "an empty dependsOn fires when the form opens; nil means no callback")
	assert.Empty(t, eep.DependsOn)
	assert.NotNil(t, eep.Mappings)

	for _, name := range []string{attr.NameCertificateProfile, attr.NameCertificationAuthority} {
		cb := byName[name].AttributeCallback
		require.NotNil(t, cb, name)
		assert.Equal(t, []string{attr.NameEndEntityProfile}, cb.DependsOn, name)
	}
	for _, name := range []string{attr.NameUsernameGenMethod, attr.NameUsernamePrefix, attr.NameUsernamePostfix, attr.NameSendNotifications} {
		assert.Nil(t, byName[name].AttributeCallback, name)
	}
}

func TestRAProfileAttributes_EmptyDependsOnOnTheWire(t *testing.T) {
	byName := raProfileByName(t)

	raw, err := json.Marshal(byName[attr.NameEndEntityProfile].AttributeCallback)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"dependsOn":[]`, "an omitted dependsOn would mean no callback")

	raw, err = json.Marshal(byName[attr.NameCertificateProfile].AttributeCallback)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"dependsOn":["`+attr.NameEndEntityProfile+`"]`)
}

func validRAProfile() []mdl.RequestAttribute {
	return []mdl.RequestAttribute{
		attrtest.Object(attr.NameEndEntityProfile, 3, "Server EEP"),
		attrtest.Object(attr.NameCertificateProfile, 7, "SERVER"),
		attrtest.Object(attr.NameCertificationAuthority, 11, "Management CA"),
	}
}

func TestParseRAProfile_Valid(t *testing.T) {
	in := append(validRAProfile(),
		attrtest.String(attr.NameUsernameGenMethod, "SUBJECT_DN_HASH"),
		attrtest.String(attr.NameUsernamePrefix, "pre-"),
		attrtest.String(attr.NameUsernamePostfix, "-post"),
		attrtest.Bool(attr.NameSendNotifications, true),
	)
	got, err := attr.ParseRAProfile(in)
	require.NoError(t, err)
	assert.Equal(t, attr.RAProfile{
		EEP:               attr.NameID{ID: 3, Name: "Server EEP"},
		CP:                attr.NameID{ID: 7, Name: "SERVER"},
		CA:                attr.NameID{ID: 11, Name: "Management CA"},
		UsernameMethod:    attr.UsernameSubjectDNHash,
		Prefix:            "pre-",
		Postfix:           "-post",
		SendNotifications: true,
	}, got)
}

func TestParseRAProfile_Defaults(t *testing.T) {
	got, err := attr.ParseRAProfile(validRAProfile())
	require.NoError(t, err)
	assert.Equal(t, attr.UsernameRandom, got.UsernameMethod)
	assert.Empty(t, got.Prefix)
	assert.Empty(t, got.Postfix)
	assert.False(t, got.SendNotifications)

	for _, m := range []attr.UsernameMethod{attr.UsernameRandom, attr.UsernameCN, attr.UsernameSubjectDNHash} {
		got, err := attr.ParseRAProfile(append(validRAProfile(), attrtest.String(attr.NameUsernameGenMethod, string(m))))
		require.NoError(t, err)
		assert.Equal(t, m, got.UsernameMethod)
	}
}

func objectData(name string, data any) mdl.RequestAttribute {
	c := mdl.NewObjectAttributeContentV3(data, mdl.ATTRIBUTECONTENTTYPE_OBJECT)
	return mdl.RequestAttribute{RequestAttributeV3: &mdl.RequestAttributeV3{
		Name: name, ContentType: mdl.ATTRIBUTECONTENTTYPE_OBJECT, Version: mdl.ATTRIBUTEVERSION_V3,
		Content: []mdl.BaseAttributeContentDtoV3{mdl.ObjectAttributeContentV3AsBaseAttributeContentDtoV3(c)},
	}}
}

// replace returns validRAProfile with the attribute named name replaced by a,
// or removed when a is nil.
func replace(name string, a *mdl.RequestAttribute) []mdl.RequestAttribute {
	var out []mdl.RequestAttribute
	for _, v := range validRAProfile() {
		if v.RequestAttributeV3.Name != name {
			out = append(out, v)
		}
	}
	if a != nil {
		out = append(out, *a)
	}
	return out
}

func ptr(a mdl.RequestAttribute) *mdl.RequestAttribute { return &a }

func TestParseRAProfile_Errors(t *testing.T) {
	cases := map[string]struct {
		in   []mdl.RequestAttribute
		name string
	}{
		"missing EEP":          {replace(attr.NameEndEntityProfile, nil), attr.NameEndEntityProfile},
		"missing CP":           {replace(attr.NameCertificateProfile, nil), attr.NameCertificateProfile},
		"missing CA":           {replace(attr.NameCertificationAuthority, nil), attr.NameCertificationAuthority},
		"no content":           {replace(attr.NameCertificateProfile, ptr(mdl.RequestAttribute{RequestAttributeV3: &mdl.RequestAttributeV3{Name: attr.NameCertificateProfile}})), attr.NameCertificateProfile},
		"id 0":                 {replace(attr.NameEndEntityProfile, ptr(attrtest.Object(attr.NameEndEntityProfile, 0, "x"))), attr.NameEndEntityProfile},
		"id beyond int32":      {replace(attr.NameEndEntityProfile, ptr(attrtest.Object(attr.NameEndEntityProfile, 1<<31, "x"))), attr.NameEndEntityProfile},
		"fractional id":        {replace(attr.NameCertificateProfile, ptr(objectData(attr.NameCertificateProfile, map[string]any{"id": 1.5, "name": "x"}))), attr.NameCertificateProfile},
		"string id":            {replace(attr.NameCertificateProfile, ptr(objectData(attr.NameCertificateProfile, map[string]any{"id": "1", "name": "x"}))), attr.NameCertificateProfile},
		"no id":                {replace(attr.NameCertificateProfile, ptr(objectData(attr.NameCertificateProfile, map[string]any{"name": "x"}))), attr.NameCertificateProfile},
		"not an object":        {replace(attr.NameCertificateProfile, ptr(objectData(attr.NameCertificateProfile, "x"))), attr.NameCertificateProfile},
		"empty name":           {replace(attr.NameCertificationAuthority, ptr(attrtest.Object(attr.NameCertificationAuthority, 1, ""))), attr.NameCertificationAuthority},
		"string not object":    {replace(attr.NameCertificationAuthority, ptr(attrtest.String(attr.NameCertificationAuthority, "Management CA"))), attr.NameCertificationAuthority},
		"unknown method":       {append(validRAProfile(), attrtest.String(attr.NameUsernameGenMethod, "DN")), attr.NameUsernameGenMethod},
		"method not a string":  {append(validRAProfile(), attrtest.Bool(attr.NameUsernameGenMethod, true)), attr.NameUsernameGenMethod},
		"prefix not a string":  {append(validRAProfile(), attrtest.Bool(attr.NameUsernamePrefix, true)), attr.NameUsernamePrefix},
		"postfix not a string": {append(validRAProfile(), attrtest.Text(attr.NameUsernamePostfix, "x")), attr.NameUsernamePostfix},
		"notify not a boolean": {append(validRAProfile(), attrtest.String(attr.NameSendNotifications, "true")), attr.NameSendNotifications},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := attr.ParseRAProfile(c.in)
			requireInvalid(t, err, c.name)
		})
	}
}

// TestParseNameID_NegativeCAID: EJBCA derives a CA id from the hash of its
// subject DN, so it is often negative.
func TestParseNameID_NegativeCAID(t *testing.T) {
	got, err := attr.ParseNameID([]mdl.RequestAttribute{
		attrtest.Object(attr.NameCertificationAuthority, -1688117755, "Management CA"),
	}, attr.NameCertificationAuthority)
	require.NoError(t, err)
	assert.Equal(t, attr.NameID{ID: -1688117755, Name: "Management CA"}, got)
}

func TestProfileContent_RoundTrip(t *testing.T) {
	n := attr.NameID{ID: 42, Name: "Server EEP"}
	c := attr.ProfileContent(n)
	require.NotNil(t, c.ObjectAttributeContentV3)
	assert.Equal(t, mdl.ATTRIBUTECONTENTTYPE_OBJECT, c.ObjectAttributeContentV3.ContentType)
	assert.Equal(t, "Server EEP", c.ObjectAttributeContentV3.GetReference())

	in := []mdl.RequestAttribute{{RequestAttributeV3: &mdl.RequestAttributeV3{
		Name: attr.NameEndEntityProfile, ContentType: mdl.ATTRIBUTECONTENTTYPE_OBJECT, Version: mdl.ATTRIBUTEVERSION_V3,
		Content: []mdl.BaseAttributeContentDtoV3{c},
	}}}
	got, err := attr.ParseNameID(in, attr.NameEndEntityProfile)
	require.NoError(t, err)
	assert.Equal(t, n, got)
}

func TestDefinitions(t *testing.T) {
	defs := attr.Definitions()
	assert.Len(t, defs, len(attr.AuthorityAttributes())+len(attr.RAProfileAttributes())+len(attr.IssueAttributes(&attr.Email{}))+
		len(attr.DiscoveryAttributes()))
}

func TestParseNameID_RefusalMatchesSentinel(t *testing.T) {
	_, err := attr.ParseNameID(nil, attr.NameEndEntityProfile)
	assert.ErrorIs(t, err, authority.ErrInvalidRequest)
}
