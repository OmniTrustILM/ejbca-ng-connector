package attr

import (
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
)

const filterEqualsOperator = "EQUALS"

// Authority is the connection configuration replayed with every request.
type Authority struct {
	BaseURL  *url.URL
	Keystore Keystore
	// TrustDER holds the base64 DER of each selected trust certificate.
	TrustDER []string
	// TrustUnresolved reports that the request carried a trusted certificate
	// reference without its content, which was skipped.
	TrustUnresolved bool
}

// Keystore is the client keystore of the authority.
type Keystore struct {
	Type     mdl.KeyStoreType
	Content  []byte
	Password string
}

// invalid returns an INVALID_REQUEST error whose detail names the attribute.
func invalid(format string, args ...any) *shared.Error {
	e := *authority.ErrInvalidRequest
	e.Detail = fmt.Sprintf(format, args...)
	e.Cause = authority.ErrInvalidRequest // so errors.Is matches the sentinel
	return &e
}

// AuthorityAttributes returns the authority connection attribute definitions.
func AuthorityAttributes() []mdl.BaseAttributeDto {
	return []mdl.BaseAttributeDto{ejbcaURLAttr(), clientKeystoreAttr(), trustedCertificatesAttr()}
}

func dataProps(label string, required bool, resource *mdl.AttributeResource) mdl.DataAttributeProperties {
	return mdl.DataAttributeProperties{Label: label, Visible: true, Required: required, Resource: resource}
}

func newData(uuid, name, desc string, contentType mdl.AttributeContentType) *mdl.DataAttributeV3 {
	d := mdl.NewDataAttributeV3(uuid, name, 3, mdl.ATTRIBUTETYPE_DATA, contentType,
		mdl.DataAttributeProperties{}, mdl.ATTRIBUTEVERSION_V3)
	d.SetDescription(desc)
	return d
}

func wrapData(d *mdl.DataAttributeV3) mdl.BaseAttributeDto {
	v3 := mdl.DataAttributeV3AsBaseAttributeDtoV3(d)
	return mdl.BaseAttributeDtoV3AsBaseAttributeDto(&v3)
}

func ejbcaURLAttr() mdl.BaseAttributeDto {
	d := newData(uuidEjbcaURL, NameEjbcaURL,
		"Base address of the EJBCA server, for example https://ejbca.example.com. "+
			"Only https is accepted; the client certificate is sent to this address only.",
		mdl.ATTRIBUTECONTENTTYPE_STRING)
	d.Properties = dataProps("EJBCA URL", true, nil)
	return wrapData(d)
}

func clientKeystoreAttr() mdl.BaseAttributeDto {
	d := newData(uuidClientKeystore, NameClientKeystore,
		"Stored key store secret (PKCS#12 or JKS) holding the client certificate and private key "+
			"this connector presents to EJBCA. The picker shows only key store secrets.",
		mdl.ATTRIBUTECONTENTTYPE_RESOURCE)
	resource := mdl.ATTRIBUTERESOURCE_SECRETS
	d.Properties = dataProps("Client key store", true, &resource)
	d.SetAttributeCallback(filterCallback("SECRET_TYPE", string(mdl.SECRETTYPE_KEY_STORE)))
	return wrapData(d)
}

func trustedCertificatesAttr() mdl.BaseAttributeDto {
	d := newData(uuidTrustedCertificates, NameTrustedCertificates,
		"Certificates to trust when connecting to EJBCA, in addition to the system trust store "+
			"and the connector's configured trusted certificates. Leave empty when EJBCA's "+
			"certificate chains to a root that is already trusted. The picker shows only root and "+
			"intermediate CA certificates.",
		mdl.ATTRIBUTECONTENTTYPE_RESOURCE)
	resource := mdl.ATTRIBUTERESOURCE_CERTIFICATES
	props := dataProps("Trusted certificates", false, &resource)
	props.List = true
	props.MultiSelect = true
	d.Properties = props
	// Core does not page the picker: without the filter it loads the whole inventory.
	d.SetAttributeCallback(filterCallback("SUBJECT_TYPE", "rootCa", "intermediateCa"))
	return wrapData(d)
}

// filterCallback builds a filter-only callback: the dotted "field.OPERATOR"
// goes in the mapping's to field, the allowed values in value.
func filterCallback(field string, values ...string) mdl.AttributeCallback {
	mapping := mdl.NewAttributeCallbackMapping(
		field+"."+filterEqualsOperator,
		[]mdl.AttributeValueTarget{mdl.ATTRIBUTEVALUETARGET_FILTER},
	)
	mapping.SetValue(values)
	return *mdl.NewAttributeCallback([]mdl.AttributeCallbackMapping{*mapping})
}

// ParseAuthority reads the replayed authority attributes.
func ParseAuthority(in []mdl.RequestAttribute) (Authority, error) {
	base, err := parseURL(in)
	if err != nil {
		return Authority{}, err
	}
	ks, err := parseKeystore(in)
	if err != nil {
		return Authority{}, err
	}
	trust, unresolved := parseTrust(in)
	return Authority{BaseURL: base, Keystore: ks, TrustDER: trust, TrustUnresolved: unresolved}, nil
}

func requestAttr(in []mdl.RequestAttribute, name string) *mdl.RequestAttributeV3 {
	for i := range in {
		if v3 := in[i].RequestAttributeV3; v3 != nil && v3.Name == name {
			return v3
		}
	}
	return nil
}

func parseURL(in []mdl.RequestAttribute) (*url.URL, error) {
	a := requestAttr(in, NameEjbcaURL)
	if a == nil || len(a.Content) == 0 || a.Content[0].StringAttributeContentV3 == nil ||
		a.Content[0].StringAttributeContentV3.Data == "" {
		return nil, invalid("%s must be provided", NameEjbcaURL)
	}
	raw := a.Content[0].StringAttributeContentV3.Data
	// url.Parse errors quote the input, which may carry userinfo; report none of it.
	u, err := url.Parse(raw)
	if err != nil {
		return nil, invalid("%s is not a valid URL", NameEjbcaURL)
	}
	switch {
	case u.Scheme != "https":
		return nil, invalid("%s must use https", NameEjbcaURL)
	case u.Hostname() == "":
		return nil, invalid("%s must include a host", NameEjbcaURL)
	case u.User != nil:
		return nil, invalid("%s must not contain credentials", NameEjbcaURL)
	case u.Path != "" && u.Path != "/":
		return nil, invalid("%s must not contain a path", NameEjbcaURL)
	case u.RawQuery != "" || u.ForceQuery:
		return nil, invalid("%s must not contain a query", NameEjbcaURL)
	case u.Fragment != "" || u.RawFragment != "":
		return nil, invalid("%s must not contain a fragment", NameEjbcaURL)
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return nil, invalid("%s has an invalid port", NameEjbcaURL)
		}
	}
	return &url.URL{Scheme: "https", Host: u.Host}, nil
}

func parseKeystore(in []mdl.RequestAttribute) (Keystore, error) {
	a := requestAttr(in, NameClientKeystore)
	if a == nil || len(a.Content) == 0 {
		return Keystore{}, invalid("%s must be provided", NameClientKeystore)
	}
	res := a.Content[0].ResourceObjectContent
	if res == nil || res.Data.ResourceSecretContentData == nil {
		return Keystore{}, invalid("%s must be a secret", NameClientKeystore)
	}
	content := res.Data.ResourceSecretContentData.Content
	if content == nil || content.KeyStoreSecretContent == nil {
		return Keystore{}, invalid("%s must reference a key store secret", NameClientKeystore)
	}
	ks := content.KeyStoreSecretContent
	if ks.KeyStoreType != mdl.KEYSTORETYPE_PKCS12 && ks.KeyStoreType != mdl.KEYSTORETYPE_JKS {
		return Keystore{}, invalid("%s must be a PKCS12 or JKS key store", NameClientKeystore)
	}
	raw, err := base64.StdEncoding.DecodeString(ks.Content)
	if err != nil || len(raw) == 0 {
		return Keystore{}, invalid("%s has unreadable key store content", NameClientKeystore)
	}
	return Keystore{Type: ks.KeyStoreType, Content: raw, Password: ks.Password}, nil
}

// parseTrust returns the base64 DER of each trusted certificate that carries
// its content, and whether a reference without content was skipped. Core
// sends some callbacks that way; the connector's TRUSTED_CERTIFICATES still
// apply.
func parseTrust(in []mdl.RequestAttribute) ([]string, bool) {
	a := requestAttr(in, NameTrustedCertificates)
	if a == nil {
		return nil, false
	}
	var out []string
	unresolved := false
	for _, c := range a.Content {
		if c.ResourceObjectContent == nil {
			continue
		}
		cert := c.ResourceObjectContent.Data.ResourceCertificateContentData
		switch {
		case cert == nil:
		case cert.Content == nil:
			unresolved = true
		default:
			out = append(out, *cert.Content)
		}
	}
	if unresolved {
		slog.Warn("trusted certificate reference carries no content and is skipped: only the connector's "+
			"configured trusted certificates and the system trust store apply", "attribute", NameTrustedCertificates)
	}
	return out, unresolved
}

// CAName returns the name of the EJBCA certification authority selected in the
// RA profile attributes.
func CAName(raProfileAttrs []mdl.RequestAttribute) (string, error) {
	ca, err := ParseNameID(raProfileAttrs, NameCertificationAuthority)
	if err != nil {
		return "", err
	}
	return ca.Name, nil
}
