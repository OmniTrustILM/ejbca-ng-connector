// Package attrtest builds request attributes shaped as the platform sends
// them, for tests of the packages that parse them.
package attrtest

import (
	"encoding/base64"
	"time"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
)

// String returns a STRING attribute carrying value.
func String(name, value string) mdl.RequestAttribute {
	return request(name, mdl.ATTRIBUTECONTENTTYPE_STRING, mdl.StringAttributeContentV3AsBaseAttributeContentDtoV3(
		mdl.NewStringAttributeContentV3(value, mdl.ATTRIBUTECONTENTTYPE_STRING)))
}

// Text returns a TEXT attribute carrying value.
func Text(name, value string) mdl.RequestAttribute {
	return request(name, mdl.ATTRIBUTECONTENTTYPE_TEXT, mdl.TextAttributeContentV3AsBaseAttributeContentDtoV3(
		mdl.NewTextAttributeContentV3(value, mdl.ATTRIBUTECONTENTTYPE_TEXT)))
}

// Bool returns a BOOLEAN attribute carrying value.
func Bool(name string, value bool) mdl.RequestAttribute {
	return request(name, mdl.ATTRIBUTECONTENTTYPE_BOOLEAN, mdl.BooleanAttributeContentV3AsBaseAttributeContentDtoV3(
		mdl.NewBooleanAttributeContentV3(value, mdl.ATTRIBUTECONTENTTYPE_BOOLEAN)))
}

// Object returns an OBJECT attribute carrying {"id": id, "name": label} as
// JSON decoding delivers it: the id is a float64.
func Object(name string, id int, label string) mdl.RequestAttribute {
	c := mdl.NewObjectAttributeContentV3(map[string]any{"id": float64(id), "name": label}, mdl.ATTRIBUTECONTENTTYPE_OBJECT)
	c.SetReference(label)
	return request(name, mdl.ATTRIBUTECONTENTTYPE_OBJECT, mdl.ObjectAttributeContentV3AsBaseAttributeContentDtoV3(c))
}

// Objects returns a multiselect OBJECT attribute carrying items as Object does.
func Objects(name string, items ...attr.NameID) mdl.RequestAttribute {
	contents := make([]mdl.BaseAttributeContentDtoV3, 0, len(items))
	for _, it := range items {
		contents = append(contents, Object(name, it.ID, it.Name).RequestAttributeV3.Content[0])
	}
	return request(name, mdl.ATTRIBUTECONTENTTYPE_OBJECT, contents...)
}

// Strings returns a multiselect STRING attribute carrying values.
func Strings(name string, values ...string) mdl.RequestAttribute {
	contents := make([]mdl.BaseAttributeContentDtoV3, 0, len(values))
	for _, v := range values {
		contents = append(contents, String(name, v).RequestAttributeV3.Content[0])
	}
	return request(name, mdl.ATTRIBUTECONTENTTYPE_STRING, contents...)
}

// DateTime returns a DATETIME attribute carrying t.
func DateTime(name string, t time.Time) mdl.RequestAttribute {
	return request(name, mdl.ATTRIBUTECONTENTTYPE_DATETIME, mdl.DateTimeAttributeContentV3AsBaseAttributeContentDtoV3(
		mdl.NewDateTimeAttributeContentV3(t, mdl.ATTRIBUTECONTENTTYPE_DATETIME)))
}

// Keystore returns data_clientKeystore referencing a PKCS12 key store secret.
func Keystore(raw []byte, password string) mdl.RequestAttribute {
	return keystore(mdl.KEYSTORETYPE_PKCS12, raw, password)
}

// KeystoreJKS returns data_clientKeystore referencing a JKS key store secret.
func KeystoreJKS(raw []byte, password string) mdl.RequestAttribute {
	return keystore(mdl.KEYSTORETYPE_JKS, raw, password)
}

func keystore(kind mdl.KeyStoreType, raw []byte, password string) mdl.RequestAttribute {
	ks := mdl.NewKeyStoreSecretContent(mdl.SECRETTYPE_KEY_STORE, kind,
		base64.StdEncoding.EncodeToString(raw), password)
	content := mdl.SecretContent{KeyStoreSecretContent: ks}
	data := mdl.ResourceSecretContentData{Name: "ks", Resource: mdl.ATTRIBUTERESOURCE_SECRETS, Content: &content}
	return resource(attr.NameClientKeystore, mdl.ResourceSecretContentDataAsResourceObjectContentData(&data))
}

// Certificates returns data_trustedCertificates referencing a certificate per
// base64 DER.
func Certificates(ders ...string) mdl.RequestAttribute {
	contents := make([]mdl.BaseAttributeContentDtoV3, 0, len(ders))
	for _, d := range ders {
		data := mdl.ResourceCertificateContentData{Name: "ca", Resource: mdl.ATTRIBUTERESOURCE_CERTIFICATES, Content: &d}
		contents = append(contents, resourceContent(mdl.ResourceCertificateContentDataAsResourceObjectContentData(&data)))
	}
	return request(attr.NameTrustedCertificates, mdl.ATTRIBUTECONTENTTYPE_RESOURCE, contents...)
}

// Authority returns data_discovery_authority picking authority uuid/name, its
// attributes conn as Core expands them; a conn attribute without a UUID gets
// the UUID of this connector's authority attribute of the same name.
func Authority(uuid, name string, conn ...mdl.RequestAttribute) mdl.RequestAttribute {
	own := map[string]string{}
	for _, def := range attr.AuthorityAttributes() {
		d := def.BaseAttributeDtoV3.DataAttributeV3
		own[d.Name] = d.Uuid
	}
	data := mdl.NewResourceSimpleContentData(mdl.ATTRIBUTERESOURCE_AUTHORITIES, uuid, name)
	for _, c := range conn {
		v3 := c.RequestAttributeV3
		id := v3.Uuid
		if id == "" {
			id = own[v3.Name]
		}
		ra := mdl.NewResponseAttributeV3(id, v3.Name, v3.Name, mdl.ATTRIBUTETYPE_DATA, v3.ContentType, v3.Version)
		ra.Content = v3.Content
		data.Attributes = append(data.Attributes, mdl.ResponseAttribute{ResponseAttributeV3: ra})
	}
	return resource(attr.NameDiscoveryAuthority, mdl.ResourceSimpleContentDataAsResourceObjectContentData(data))
}

func resource(name string, data mdl.ResourceObjectContentData) mdl.RequestAttribute {
	return request(name, mdl.ATTRIBUTECONTENTTYPE_RESOURCE, resourceContent(data))
}

func resourceContent(data mdl.ResourceObjectContentData) mdl.BaseAttributeContentDtoV3 {
	return mdl.ResourceObjectContentAsBaseAttributeContentDtoV3(
		mdl.NewResourceObjectContent(data, mdl.ATTRIBUTECONTENTTYPE_RESOURCE))
}

func request(name string, ct mdl.AttributeContentType, content ...mdl.BaseAttributeContentDtoV3) mdl.RequestAttribute {
	return mdl.RequestAttribute{RequestAttributeV3: &mdl.RequestAttributeV3{
		Name:        name,
		ContentType: ct,
		Version:     mdl.ATTRIBUTEVERSION_V3,
		Content:     content,
	}}
}
