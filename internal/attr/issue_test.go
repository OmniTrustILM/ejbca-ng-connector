package attr_test

import (
	"strings"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr/attrtest"
)

func TestIssueAttributes_Schema(t *testing.T) {
	defs := attr.IssueAttributes(&attr.Email{})
	require.Len(t, defs, 2)
	for i, want := range []struct {
		name, uuid string
		ct         mdl.AttributeContentType
	}{
		{"data_email", "a9ffb2d0-abbe-4f47-9dc1-49359c207c37", mdl.ATTRIBUTECONTENTTYPE_STRING},
		{"data_extensionData", "5d7148a0-1fd1-465c-9fba-f63ef62e6093", mdl.ATTRIBUTECONTENTTYPE_TEXT},
	} {
		d := defs[i].BaseAttributeDtoV3.DataAttributeV3
		require.NotNil(t, d, want.name)
		assert.Equal(t, want.name, d.Name)
		assert.Equal(t, want.uuid, d.Uuid, want.name)
		assert.Equal(t, want.ct, d.ContentType, want.name)
		assert.Equal(t, mdl.ATTRIBUTETYPE_DATA, d.Type, want.name)
		assert.False(t, d.Properties.Required, want.name)
		assert.True(t, d.Properties.Visible, want.name)
		assert.NotEmpty(t, d.Properties.Label, want.name)
		assert.Empty(t, d.Content, want.name)
	}
}

func TestIssueAttributes_WithoutEmail(t *testing.T) {
	defs := attr.IssueAttributes(nil)
	require.Len(t, defs, 1)
	assert.Equal(t, attr.NameExtensionData, defs[0].BaseAttributeDtoV3.DataAttributeV3.Name)
	assert.Equal(t, attr.IssueAttributes(&attr.Email{})[1], defs[0])
}

func TestParseIssue(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []mdl.RequestAttribute
		want attr.Issue
	}{
		{"empty", nil, attr.Issue{}},
		{"email", []mdl.RequestAttribute{attrtest.String(attr.NameEmail, "alice@example.com")},
			attr.Issue{Email: "alice@example.com"}},
		{"two extension lines", []mdl.RequestAttribute{
			attrtest.Text(attr.NameExtensionData, "1.2.3.4=first\n2.5.29.99 = second value")},
			attr.Issue{ExtensionData: []attr.Extension{{OID: "1.2.3.4", Value: "first"}, {OID: "2.5.29.99", Value: "second value"}}}},
		{"blank lines skipped", []mdl.RequestAttribute{
			attrtest.Text(attr.NameExtensionData, "\r\n  \n1.2.3=a=b\r\n\n")},
			attr.Issue{ExtensionData: []attr.Extension{{OID: "1.2.3", Value: "a=b"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := attr.ParseIssue(tc.in)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestParseIssue_Invalid(t *testing.T) {
	for _, tc := range []struct {
		name, text, line string
	}{
		{"no equals sign", "1.2.3=ok\nsecret-no-separator", "line 2"},
		{"bad OID", "secretname=value", "line 1"},
		{"leading zero arc", "1.02.3=value", "line 1"},
		{"single arc", "1=value", "line 1"},
		{"empty value", "\n1.2.3=  ", "line 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := attr.ParseIssue([]mdl.RequestAttribute{attrtest.Text(attr.NameExtensionData, tc.text)})
			requireInvalid(t, err, attr.NameExtensionData+" "+tc.line)
			assert.NotContains(t, err.Error(), "secret")
			assert.NotContains(t, err.Error(), "02")
		})
	}

	_, err := attr.ParseIssue([]mdl.RequestAttribute{attrtest.Bool(attr.NameExtensionData, true)})
	requireInvalid(t, err, attr.NameExtensionData)
	_, err = attr.ParseIssue([]mdl.RequestAttribute{attrtest.Bool(attr.NameEmail, true)})
	requireInvalid(t, err, attr.NameEmail)
}

func TestCertificateMeta(t *testing.T) {
	ra := attr.RAProfile{
		EEP: attr.NameID{ID: 5, Name: "Server EEP"},
		CP:  attr.NameID{ID: 9, Name: "SERVER"},
		CA:  attr.NameID{ID: -1688117755, Name: "Management CA"},
	}
	meta := attr.CertificateMeta("ee-alice", ra)
	require.Len(t, meta, 4)
	for i, want := range []struct{ name, uuid, value string }{
		{"ejbcaUsername", "a92f5cb8-2d09-4955-a33f-30782f3e6b86", "ee-alice"},
		{"endEntityProfileId", "719359cf-4b15-42be-b0c1-a5a003345536", "5"},
		{"certificateProfileId", "98806148-f4a9-4d17-bb65-5e8eec5e7949", "9"},
		{"caId", "a96a890d-6f22-43ef-a93d-7b201310c691", "-1688117755"},
	} {
		m := meta[i].MetadataAttributeV3
		require.NotNil(t, m, want.name)
		assert.Equal(t, want.name, m.Name)
		assert.Equal(t, want.uuid, m.Uuid, want.name)
		assert.Equal(t, mdl.ATTRIBUTETYPE_META, m.Type, want.name)
		assert.Equal(t, mdl.ATTRIBUTECONTENTTYPE_STRING, m.ContentType, want.name)
		assert.True(t, m.Properties.Visible, want.name)
		require.Len(t, m.Content, 1)
		assert.Equal(t, want.value, m.Content[0].StringAttributeContentV3.Data, want.name)

		got, ok := attr.MetaValue(meta, want.name)
		assert.True(t, ok, want.name)
		assert.Equal(t, want.value, got)
	}

	_, ok := attr.MetaValue(meta, "missing")
	assert.False(t, ok)
	_, ok = attr.MetaValue(append(attr.AuthorityMeta("9.1"), mdl.MetadataAttribute{}), attr.NameMetaEjbcaUsername)
	assert.False(t, ok)
	_, ok = attr.MetaValue(attr.CertificateMeta("", ra), attr.NameMetaEjbcaUsername)
	assert.False(t, ok, "an empty value is absent")
}

func TestIssueAttributes_RequiredEmail(t *testing.T) {
	d := attr.IssueAttributes(&attr.Email{Required: true, Domains: "Must end with @a.example."})[0].BaseAttributeDtoV3.DataAttributeV3
	assert.False(t, d.Properties.Required, "ILM sends no value on a renewal")
	assert.True(t, strings.HasSuffix(d.GetDescription(),
		" The end entity profile requires it for a new end entity. Must end with @a.example."))
}
