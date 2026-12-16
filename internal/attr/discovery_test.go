package attr_test

import (
	"testing"
	"time"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr/attrtest"
)

const testAuthorityUUID = "6a4ac9a5-4d38-4a0b-8b2f-0c51c6d1b7e1"

func connection() []mdl.RequestAttribute {
	return []mdl.RequestAttribute{
		attrtest.String(attr.NameEjbcaURL, "https://ejbca.example.com"),
		attrtest.Keystore([]byte("ks-bytes"), "pw"),
		attrtest.Certificates("AAAA"),
	}
}

func TestDiscoveryAttributes(t *testing.T) {
	defs := attr.DiscoveryAttributes()
	require.Len(t, defs, 7)

	info := defs[0].BaseAttributeDtoV3.InfoAttributeV3
	require.NotNil(t, info)
	assert.Equal(t, attr.NameDiscoveryInfo, info.Name)
	assert.Equal(t, "7ece1f94-e4a1-4054-a1b2-8847454861a7", info.Uuid)
	assert.Equal(t, mdl.ATTRIBUTECONTENTTYPE_TEXT, info.ContentType)
	assert.Equal(t, int32(3), info.GetVersion())
	require.Len(t, info.Content, 1)
	assert.Contains(t, info.Content[0].TextAttributeContentV3.Data, "REST Certificate Management V2")

	data := make([]*mdl.DataAttributeV3, 0, 6)
	for _, d := range defs[1:] {
		v := d.BaseAttributeDtoV3.DataAttributeV3
		require.NotNil(t, v)
		assert.Equal(t, mdl.ATTRIBUTETYPE_DATA, v.Type)
		assert.True(t, v.Properties.Visible, v.Name)
		assert.NotEmpty(t, v.Properties.Label, v.Name)
		data = append(data, v)
	}
	names := []string{data[0].Name, data[1].Name, data[2].Name, data[3].Name, data[4].Name, data[5].Name}
	assert.Equal(t, []string{attr.NameDiscoveryAuthority, attr.NameDiscoveryCAs, attr.NameDiscoveryEEPs,
		attr.NameDiscoveryCPs, attr.NameDiscoveryStatuses, attr.NameDiscoveryIssuedAfter}, names)
	uuids := []string{data[0].Uuid, data[1].Uuid, data[2].Uuid, data[3].Uuid, data[4].Uuid, data[5].Uuid}
	assert.Equal(t, []string{"0d4370e7-16e9-434b-8cf4-5072024aca98", attr.UUIDDiscoveryCAs, attr.UUIDDiscoveryEEPs,
		attr.UUIDDiscoveryCPs, "29623f66-74ea-4417-9d19-81e67a45ad7c", "be8a6670-2a3d-4863-8939-139cc2abe83f"}, uuids)
	assert.Equal(t, "9538e969-2058-4885-8cad-4a2188cf49d2", attr.UUIDDiscoveryCAs)
	assert.Equal(t, "a257fc4f-a864-42b5-af28-b505e7900396", attr.UUIDDiscoveryEEPs)
	assert.Equal(t, "ad3c050b-9e7a-4f20-88b2-3037072e6c00", attr.UUIDDiscoveryCPs)

	authority := data[0]
	assert.Equal(t, mdl.ATTRIBUTECONTENTTYPE_RESOURCE, authority.ContentType)
	assert.True(t, authority.Properties.Required)
	require.NotNil(t, authority.Properties.Resource)
	assert.Equal(t, mdl.ATTRIBUTERESOURCE_AUTHORITIES, *authority.Properties.Resource)
	require.NotNil(t, authority.AttributeCallback)
	assert.Empty(t, authority.AttributeCallback.Mappings)
	assert.Empty(t, authority.AttributeCallback.DependsOn)

	for _, list := range data[1:4] {
		assert.Equal(t, mdl.ATTRIBUTECONTENTTYPE_OBJECT, list.ContentType, list.Name)
		assert.False(t, list.Properties.Required, list.Name)
		assert.True(t, list.Properties.List, list.Name)
		assert.True(t, list.Properties.MultiSelect, list.Name)
		require.NotNil(t, list.AttributeCallback, list.Name)
		assert.Equal(t, []string{attr.NameDiscoveryAuthority}, list.AttributeCallback.DependsOn, list.Name)
	}

	statuses := data[4]
	assert.Equal(t, mdl.ATTRIBUTECONTENTTYPE_STRING, statuses.ContentType)
	assert.False(t, statuses.Properties.Required)
	assert.True(t, statuses.Properties.List)
	assert.True(t, statuses.Properties.MultiSelect)
	require.Len(t, statuses.Content, 2)
	assert.Equal(t, "ACTIVE", statuses.Content[0].StringAttributeContentV3.Data)
	assert.Equal(t, "Active", statuses.Content[0].StringAttributeContentV3.GetReference())
	assert.Equal(t, "REVOKED", statuses.Content[1].StringAttributeContentV3.Data)
	assert.Equal(t, "Revoked", statuses.Content[1].StringAttributeContentV3.GetReference())

	issuedAfter := data[5]
	assert.Equal(t, mdl.ATTRIBUTECONTENTTYPE_DATETIME, issuedAfter.ContentType)
	assert.False(t, issuedAfter.Properties.Required)
	assert.Empty(t, issuedAfter.Content)

	assert.Equal(t, "discoveryCheckpoint", attr.NameMetaDiscoveryCheckpoint)
	assert.Equal(t, "cc962bd4-752e-456f-bb8d-dd3070645818", attr.UUIDMetaDiscoveryCheckpoint)
}

func TestDefinitions_UniqueUUIDsAndNames(t *testing.T) {
	defs := attr.Definitions()
	uuids, names := map[string]bool{}, map[string]bool{}
	for _, d := range defs {
		var uuid, name string
		switch v3 := d.BaseAttributeDtoV3; {
		case v3.DataAttributeV3 != nil:
			uuid, name = v3.DataAttributeV3.Uuid, v3.DataAttributeV3.Name
		case v3.InfoAttributeV3 != nil:
			uuid, name = v3.InfoAttributeV3.Uuid, v3.InfoAttributeV3.Name
		default:
			t.Fatalf("unexpected definition %+v", d)
		}
		assert.False(t, uuids[uuid], "UUID %s twice", uuid)
		assert.False(t, names[name], "name %s twice", name)
		uuids[uuid], names[name] = true, true
	}
	for _, name := range []string{attr.NameDiscoveryInfo, attr.NameDiscoveryAuthority, attr.NameDiscoveryCAs,
		attr.NameDiscoveryEEPs, attr.NameDiscoveryCPs, attr.NameDiscoveryStatuses, attr.NameDiscoveryIssuedAfter} {
		assert.True(t, names[name], name)
	}
}

func TestParseDiscoveryAuthority(t *testing.T) {
	foreign := attrtest.String("data_baseUrl", "https://other.example.com")
	foreign.RequestAttributeV3.Uuid = "11111111-1111-1111-1111-111111111111"
	renamed := attrtest.String("data_ejbcaURL", "https://renamed.example.com")
	renamed.RequestAttributeV3.Uuid = attr.AuthorityAttributes()[0].BaseAttributeDtoV3.DataAttributeV3.Uuid
	wrongUUID := attrtest.Certificates("BBBB")
	wrongUUID.RequestAttributeV3.Uuid = "22222222-2222-2222-2222-222222222222"
	unnamed := attrtest.String("", "https://unnamed.example.com")
	unnamed.RequestAttributeV3.Uuid = "33333333-3333-3333-3333-333333333333"

	in := []mdl.RequestAttribute{attrtest.Authority(testAuthorityUUID, "EJBCA prod",
		append(connection()[:2:2], foreign, renamed, wrongUUID, unnamed)...)}
	got, err := attr.ParseDiscoveryAuthority(in)
	require.NoError(t, err)

	assert.Equal(t, testAuthorityUUID, got.UUID)
	assert.Equal(t, "EJBCA prod", got.Name)
	assert.Equal(t, "https://ejbca.example.com", got.EjbcaURL)
	require.Len(t, got.Connection, 2)
	assert.Equal(t, attr.NameEjbcaURL, got.Connection[0].RequestAttributeV3.Name)
	assert.Equal(t, attr.NameClientKeystore, got.Connection[1].RequestAttributeV3.Name)
	assert.NotEmpty(t, got.Connection[0].RequestAttributeV3.Uuid)
}

func TestParseDiscoveryAuthority_Refused(t *testing.T) {
	notResource := attrtest.String(attr.NameDiscoveryAuthority, "EJBCA prod")
	notAuthority := attrtest.Certificates("AAAA")
	notAuthority.RequestAttributeV3.Name = attr.NameDiscoveryAuthority
	for name, tc := range map[string]struct {
		in       []mdl.RequestAttribute
		contains string
	}{
		"absent":          {nil, attr.NameDiscoveryAuthority},
		"not a resource":  {[]mdl.RequestAttribute{notResource}, attr.NameDiscoveryAuthority},
		"not authorities": {[]mdl.RequestAttribute{notAuthority}, attr.NameDiscoveryAuthority},
		"lacks ejbcaUrl": {[]mdl.RequestAttribute{attrtest.Authority(testAuthorityUUID, "OTPKI",
			attrtest.Keystore([]byte("ks"), "pw"))}, `"OTPKI"`},
		"lacks clientKeystore": {[]mdl.RequestAttribute{attrtest.Authority(testAuthorityUUID, "OTPKI",
			attrtest.String(attr.NameEjbcaURL, "https://ejbca.example.com"))}, `"OTPKI"`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := attr.ParseDiscoveryAuthority(tc.in)
			requireInvalid(t, err, tc.contains)
		})
	}
}

func unresolvedKeystore() mdl.RequestAttribute {
	a := attrtest.Keystore([]byte("ks"), "pw")
	a.RequestAttributeV3.Content[0].ResourceObjectContent.Data.ResourceSecretContentData.Content = nil
	return a
}

func unresolvedCertificate() mdl.RequestAttribute {
	a := attrtest.Certificates("AAAA", "BBBB")
	a.RequestAttributeV3.Content[1].ResourceObjectContent.Data.ResourceCertificateContentData.Content = nil
	return a
}

func TestDiscoveryAuthority_Authority(t *testing.T) {
	picked, err := attr.ParseDiscoveryAuthority([]mdl.RequestAttribute{
		attrtest.Authority(testAuthorityUUID, "EJBCA prod", connection()...)})
	require.NoError(t, err)
	got, err := picked.Authority()
	require.NoError(t, err)
	want, err := attr.ParseAuthority(connection())
	require.NoError(t, err)
	assert.Equal(t, want, got)

	for name, tc := range map[string]struct {
		conn     []mdl.RequestAttribute
		contains []string
	}{
		"unresolved keystore": {[]mdl.RequestAttribute{connection()[0], unresolvedKeystore()},
			[]string{"unresolved reference", attr.NameClientKeystore, `"EJBCA prod"`}},
		"unresolved trusted certificate": {[]mdl.RequestAttribute{connection()[0], connection()[1], unresolvedCertificate()},
			[]string{"unresolved reference", attr.NameTrustedCertificates, `"EJBCA prod"`}},
		"http": {[]mdl.RequestAttribute{attrtest.String(attr.NameEjbcaURL, "http://ejbca.example.com"), connection()[1]},
			[]string{"must use https"}},
	} {
		t.Run(name, func(t *testing.T) {
			picked, err := attr.ParseDiscoveryAuthority([]mdl.RequestAttribute{
				attrtest.Authority(testAuthorityUUID, "EJBCA prod", tc.conn...)})
			require.NoError(t, err)
			_, err = picked.Authority()
			for _, c := range tc.contains {
				requireInvalid(t, err, c)
			}
		})
	}
}

func TestParseDiscoveryFilter(t *testing.T) {
	issued := time.Date(2026, 3, 4, 5, 6, 7, 890_000_000, time.FixedZone("CET", 3600))
	got, err := attr.ParseDiscoveryFilter([]mdl.RequestAttribute{
		attrtest.Objects(attr.NameDiscoveryCAs, attr.NameID{ID: -5, Name: "Sub CA"}, attr.NameID{ID: 1, Name: "Root CA"},
			attr.NameID{ID: -5, Name: "Sub CA"}),
		attrtest.Objects(attr.NameDiscoveryEEPs, attr.NameID{ID: 2, Name: "Server"}),
		attrtest.Objects(attr.NameDiscoveryCPs, attr.NameID{ID: 9, Name: "TLS"}, attr.NameID{ID: 3, Name: "ENDUSER"}),
		attrtest.Strings(attr.NameDiscoveryStatuses, "REVOKED", "ACTIVE", "REVOKED"),
		attrtest.DateTime(attr.NameDiscoveryIssuedAfter, issued),
	})
	require.NoError(t, err)
	assert.Equal(t, attr.DiscoveryFilter{
		CAs:         []string{"Root CA", "Sub CA"},
		EEPs:        []string{"Server"},
		CPs:         []string{"ENDUSER", "TLS"},
		Statuses:    []attr.DiscoveryStatus{attr.DiscoveryActive, attr.DiscoveryRevoked},
		IssuedAfter: time.Date(2026, 3, 4, 4, 6, 7, 0, time.UTC),
	}, got)

	got, err = attr.ParseDiscoveryFilter([]mdl.RequestAttribute{attrtest.Objects(attr.NameDiscoveryCAs)})
	require.NoError(t, err)
	assert.Equal(t, attr.DiscoveryFilter{}, got)
	assert.True(t, got.IssuedAfter.IsZero())
}

func TestParseDiscoveryFilter_Malformed(t *testing.T) {
	twoDates := attrtest.DateTime(attr.NameDiscoveryIssuedAfter, time.Now())
	twoDates.RequestAttributeV3.Content = append(twoDates.RequestAttributeV3.Content, twoDates.RequestAttributeV3.Content[0])
	for name, tc := range map[string]struct {
		in       mdl.RequestAttribute
		contains string
	}{
		"CA not an object":  {attrtest.Strings(attr.NameDiscoveryCAs, "Root CA"), attr.NameDiscoveryCAs},
		"EEP zero id":       {attrtest.Objects(attr.NameDiscoveryEEPs, attr.NameID{Name: "Server"}), attr.NameDiscoveryEEPs},
		"CP empty name":     {attrtest.Objects(attr.NameDiscoveryCPs, attr.NameID{ID: 4}), attr.NameDiscoveryCPs},
		"unknown status":    {attrtest.Strings(attr.NameDiscoveryStatuses, "EXPIRED"), attr.NameDiscoveryStatuses},
		"status not string": {attrtest.Objects(attr.NameDiscoveryStatuses, attr.NameID{ID: 1, Name: "ACTIVE"}), attr.NameDiscoveryStatuses},
		"date not DATETIME": {attrtest.String(attr.NameDiscoveryIssuedAfter, "2026-01-01"), attr.NameDiscoveryIssuedAfter},
		"two dates":         {twoDates, attr.NameDiscoveryIssuedAfter},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := attr.ParseDiscoveryFilter([]mdl.RequestAttribute{tc.in})
			requireInvalid(t, err, tc.contains)
		})
	}
}
