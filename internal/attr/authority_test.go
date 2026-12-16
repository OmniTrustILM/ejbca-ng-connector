package attr_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"log/slog"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr/attrtest"
)

func secretAttr(name string, content mdl.SecretContent) mdl.RequestAttribute {
	data := mdl.ResourceSecretContentData{Name: "secret", Resource: mdl.ATTRIBUTERESOURCE_SECRETS, Content: &content}
	res := mdl.NewResourceObjectContent(
		mdl.ResourceSecretContentDataAsResourceObjectContentData(&data), mdl.ATTRIBUTECONTENTTYPE_RESOURCE)
	return mdl.RequestAttribute{RequestAttributeV3: &mdl.RequestAttributeV3{
		Name:        name,
		ContentType: mdl.ATTRIBUTECONTENTTYPE_RESOURCE,
		Version:     mdl.ATTRIBUTEVERSION_V3,
		Content:     []mdl.BaseAttributeContentDtoV3{mdl.ResourceObjectContentAsBaseAttributeContentDtoV3(res)},
	}}
}

func keystoreAttr(ksType mdl.KeyStoreType, raw []byte, password string) mdl.RequestAttribute {
	ks := mdl.NewKeyStoreSecretContent(mdl.SECRETTYPE_KEY_STORE, ksType, base64.StdEncoding.EncodeToString(raw), password)
	return secretAttr(attr.NameClientKeystore, mdl.SecretContent{KeyStoreSecretContent: ks})
}

func trustAttr(ders ...string) mdl.RequestAttribute {
	var contents []mdl.BaseAttributeContentDtoV3
	for _, d := range ders {
		data := mdl.ResourceCertificateContentData{Name: "ca", Resource: mdl.ATTRIBUTERESOURCE_CERTIFICATES, Content: &d}
		res := mdl.NewResourceObjectContent(
			mdl.ResourceCertificateContentDataAsResourceObjectContentData(&data), mdl.ATTRIBUTECONTENTTYPE_RESOURCE)
		contents = append(contents, mdl.ResourceObjectContentAsBaseAttributeContentDtoV3(res))
	}
	return mdl.RequestAttribute{RequestAttributeV3: &mdl.RequestAttributeV3{
		Name:        attr.NameTrustedCertificates,
		ContentType: mdl.ATTRIBUTECONTENTTYPE_RESOURCE,
		Version:     mdl.ATTRIBUTEVERSION_V3,
		Content:     contents,
	}}
}

func requireInvalid(t *testing.T, err error, contains string) {
	t.Helper()
	var se *shared.Error
	require.True(t, errors.As(err, &se), "want *shared.Error, got %v", err)
	assert.Equal(t, "INVALID_REQUEST", se.ErrorCode)
	assert.Equal(t, 400, se.Status)
	assert.Contains(t, se.Detail, contains)
}

func TestParseAuthority_Valid(t *testing.T) {
	got, err := attr.ParseAuthority([]mdl.RequestAttribute{
		attrtest.String(attr.NameEjbcaURL, "https://ejbca.example.com:8443"),
		keystoreAttr(mdl.KEYSTORETYPE_PKCS12, []byte("ks-bytes"), "pw"),
		trustAttr("AAAA", "BBBB"),
	})
	require.NoError(t, err)
	assert.Equal(t, "https://ejbca.example.com:8443", got.BaseURL.String())
	assert.Equal(t, mdl.KEYSTORETYPE_PKCS12, got.Keystore.Type)
	assert.Equal(t, []byte("ks-bytes"), got.Keystore.Content)
	assert.Equal(t, "pw", got.Keystore.Password)
	assert.Equal(t, []string{"AAAA", "BBBB"}, got.TrustDER)
}

func TestParseAuthority_AcceptsTrailingSlashAndNoTrust(t *testing.T) {
	got, err := attr.ParseAuthority([]mdl.RequestAttribute{
		attrtest.String(attr.NameEjbcaURL, "https://ejbca.example.com/"),
		keystoreAttr(mdl.KEYSTORETYPE_JKS, []byte("x"), "pw"),
	})
	require.NoError(t, err)
	assert.Equal(t, "https://ejbca.example.com", got.BaseURL.String())
	assert.Empty(t, got.TrustDER)
}

func TestParseAuthority_RejectsNonHTTPS(t *testing.T) {
	_, err := attr.ParseAuthority([]mdl.RequestAttribute{
		attrtest.String(attr.NameEjbcaURL, "http://ejbca.example.com"),
		keystoreAttr(mdl.KEYSTORETYPE_PKCS12, []byte("x"), "pw"),
	})
	requireInvalid(t, err, "data_ejbcaUrl must use https")
}

func TestParseAuthority_RejectsPathQueryUserinfo(t *testing.T) {
	for _, raw := range []string{
		"https://ejbca.example.com/ejbca",
		"https://ejbca.example.com?a=b",
		"https://ejbca.example.com/?a=b",
		"https://ejbca.example.com#frag",
		"https://user:pw@ejbca.example.com",
		"https://user@ejbca.example.com",
		"https://",
		"https://ejbca.example.com:notaport",
		"::not a url",
	} {
		t.Run(raw, func(t *testing.T) {
			_, err := attr.ParseAuthority([]mdl.RequestAttribute{
				attrtest.String(attr.NameEjbcaURL, raw),
				keystoreAttr(mdl.KEYSTORETYPE_PKCS12, []byte("x"), "pw"),
			})
			requireInvalid(t, err, "data_ejbcaUrl")
			assert.NotContains(t, err.Error(), "pw@")
		})
	}
}

func TestParseAuthority_MissingURL(t *testing.T) {
	_, err := attr.ParseAuthority([]mdl.RequestAttribute{
		keystoreAttr(mdl.KEYSTORETYPE_PKCS12, []byte("x"), "pw"),
	})
	requireInvalid(t, err, "data_ejbcaUrl")
}

func TestParseAuthority_MissingKeystore(t *testing.T) {
	_, err := attr.ParseAuthority([]mdl.RequestAttribute{
		attrtest.String(attr.NameEjbcaURL, "https://ejbca.example.com"),
	})
	requireInvalid(t, err, "data_clientKeystore")
}

func TestParseAuthority_WrongSecretType(t *testing.T) {
	key := mdl.NewApiKeySecretContent(mdl.SECRETTYPE_API_KEY, "k")
	_, err := attr.ParseAuthority([]mdl.RequestAttribute{
		attrtest.String(attr.NameEjbcaURL, "https://ejbca.example.com"),
		secretAttr(attr.NameClientKeystore, mdl.SecretContent{ApiKeySecretContent: key}),
	})
	requireInvalid(t, err, "data_clientKeystore")
}

func TestParseAuthority_KeystoreNotAResource(t *testing.T) {
	_, err := attr.ParseAuthority([]mdl.RequestAttribute{
		attrtest.String(attr.NameEjbcaURL, "https://ejbca.example.com"),
		attrtest.String(attr.NameClientKeystore, "nope"),
	})
	requireInvalid(t, err, "data_clientKeystore")
}

func TestParseAuthority_UnsupportedKeystoreType(t *testing.T) {
	_, err := attr.ParseAuthority([]mdl.RequestAttribute{
		attrtest.String(attr.NameEjbcaURL, "https://ejbca.example.com"),
		keystoreAttr(mdl.KeyStoreType("BKS"), []byte("x"), "pw"),
	})
	requireInvalid(t, err, "data_clientKeystore")
}

func TestParseAuthority_KeystoreContentNotBase64(t *testing.T) {
	ks := mdl.NewKeyStoreSecretContent(mdl.SECRETTYPE_KEY_STORE, mdl.KEYSTORETYPE_PKCS12, "!!!", "pw")
	_, err := attr.ParseAuthority([]mdl.RequestAttribute{
		attrtest.String(attr.NameEjbcaURL, "https://ejbca.example.com"),
		secretAttr(attr.NameClientKeystore, mdl.SecretContent{KeyStoreSecretContent: ks}),
	})
	requireInvalid(t, err, "data_clientKeystore")
}

func TestAuthorityAttributes_Schema(t *testing.T) {
	defs := attr.AuthorityAttributes()
	require.Len(t, defs, 3)

	byName := map[string]*mdl.DataAttributeV3{}
	for i := range defs {
		d := defs[i].BaseAttributeDtoV3.DataAttributeV3
		require.NotNil(t, d)
		assert.Equal(t, mdl.ATTRIBUTEVERSION_V3, d.SchemaVersion)
		assert.Equal(t, mdl.ATTRIBUTETYPE_DATA, d.Type)
		byName[d.Name] = d
	}

	url := byName["data_ejbcaUrl"]
	require.NotNil(t, url)
	assert.Equal(t, mdl.ATTRIBUTECONTENTTYPE_STRING, url.ContentType)
	assert.True(t, url.Properties.Required)

	ks := byName["data_clientKeystore"]
	require.NotNil(t, ks)
	assert.Equal(t, mdl.ATTRIBUTECONTENTTYPE_RESOURCE, ks.ContentType)
	assert.True(t, ks.Properties.Required)
	require.NotNil(t, ks.Properties.Resource)
	assert.Equal(t, mdl.ATTRIBUTERESOURCE_SECRETS, *ks.Properties.Resource)
	require.NotNil(t, ks.AttributeCallback)
	m := ks.AttributeCallback.Mappings[0]
	assert.Equal(t, "SECRET_TYPE.EQUALS", m.GetTo())
	assert.Equal(t, []string{"keyStore"}, m.GetValue())

	trust := byName["data_trustedCertificates"]
	require.NotNil(t, trust)
	assert.Equal(t, mdl.ATTRIBUTECONTENTTYPE_RESOURCE, trust.ContentType)
	assert.False(t, trust.Properties.Required)
	assert.True(t, trust.Properties.List)
	assert.True(t, trust.Properties.MultiSelect)
	require.NotNil(t, trust.Properties.Resource)
	assert.Equal(t, mdl.ATTRIBUTERESOURCE_CERTIFICATES, *trust.Properties.Resource)
	require.NotNil(t, trust.AttributeCallback)
	require.Len(t, trust.AttributeCallback.Mappings, 1)
	m = trust.AttributeCallback.Mappings[0]
	assert.Equal(t, "SUBJECT_TYPE.EQUALS", m.GetTo())
	assert.Equal(t, []string{"rootCa", "intermediateCa"}, m.GetValue())
}

func TestParseAuthority_UnresolvedTrustIsSkippedAndLogged(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	trust := trustAttr("SECRETDER", "OTHERDER")
	trust.RequestAttributeV3.Content[0].ResourceObjectContent.Data.ResourceCertificateContentData.Content = nil
	got, err := attr.ParseAuthority([]mdl.RequestAttribute{
		attrtest.String(attr.NameEjbcaURL, "https://ejbca.example.com"),
		keystoreAttr(mdl.KEYSTORETYPE_PKCS12, []byte("ks-bytes"), "pw"),
		trust,
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"OTHERDER"}, got.TrustDER)
	assert.True(t, got.TrustUnresolved)
	assert.Contains(t, logs.String(), "level=WARN")
	assert.Contains(t, logs.String(), attr.NameTrustedCertificates)
	assert.NotContains(t, logs.String(), "OTHERDER")
	assert.NotContains(t, logs.String(), "ks-bytes")
}

func TestParseAuthority_ResolvedTrustIsNotFlagged(t *testing.T) {
	got, err := attr.ParseAuthority([]mdl.RequestAttribute{
		attrtest.String(attr.NameEjbcaURL, "https://ejbca.example.com"),
		keystoreAttr(mdl.KEYSTORETYPE_PKCS12, []byte("ks-bytes"), "pw"),
		trustAttr("AAAA"),
	})
	require.NoError(t, err)
	assert.False(t, got.TrustUnresolved)
}

func TestAuthorityMeta(t *testing.T) {
	meta := attr.AuthorityMeta("9.1.1 Community")
	require.Len(t, meta, 1)
	m := meta[0].MetadataAttributeV3
	require.NotNil(t, m)
	assert.Equal(t, attr.NameMetaEjbcaVersion, m.Name)
	assert.Equal(t, mdl.ATTRIBUTETYPE_META, m.Type)
	require.Len(t, m.Content, 1)
	assert.Equal(t, "9.1.1 Community", m.Content[0].StringAttributeContentV3.Data)
}

func TestCAName(t *testing.T) {
	name, err := attr.CAName([]mdl.RequestAttribute{attrtest.Object(attr.NameCertificationAuthority, 1, "Management CA")})
	require.NoError(t, err)
	assert.Equal(t, "Management CA", name)

	for _, in := range [][]mdl.RequestAttribute{
		nil,
		{attrtest.String(attr.NameCertificationAuthority, "Management CA")},
		{attrtest.Object(attr.NameCertificationAuthority, 1, "")},
		{{RequestAttributeV3: &mdl.RequestAttributeV3{Name: attr.NameCertificationAuthority}}},
		{secretAttr(attr.NameCertificationAuthority, mdl.SecretContent{})},
	} {
		_, err := attr.CAName(in)
		requireInvalid(t, err, attr.NameCertificationAuthority)
	}
}
