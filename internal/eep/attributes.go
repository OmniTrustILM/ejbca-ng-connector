package eep

import (
	"strconv"
	"strings"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/google/uuid"
)

// attributeNamespace derives request attribute UUIDs from their names, so a
// field keeps its UUID across profiles and restarts.
var attributeNamespace = uuid.MustParse("e7e54af3-7978-4598-a972-907300ec74fd")

// name returns a request attribute name: data_dn_<code> or
// data_san_<code>, with _<instance> from the second instance on.
func name(san bool, code string, instance int) string {
	prefix := "data_dn_"
	if san {
		prefix = "data_san_"
	}
	if instance < 2 {
		return prefix + code
	}
	return prefix + code + "_" + strconv.Itoa(instance)
}

// RequestAttributes returns one STRING request attribute per DN and SAN field
// instance of p, each mapped to the certificate field it fills.
func RequestAttributes(p Profile) []mdl.BaseAttributeDto {
	out := make([]mdl.BaseAttributeDto, 0, len(p.DN)+len(p.SAN))
	var order int32
	for _, f := range p.DN {
		rdn := mdl.NewRdnMappedField(f.OID, mdl.FIELDTYPE_RDN)
		rdn.SetOrder(order)
		order++
		out = append(out, attribute(f, false, p.mustEnter(f), mdl.FieldMappingFieldsInner{RdnMappedField: rdn}))
	}
	for _, f := range p.SAN {
		san := mdl.NewSanMappedField(f.SANType, mdl.FIELDTYPE_SAN)
		if f.Code == codeUPN {
			san.SetOtherNameOid(upnOID)
			san.SetOtherNameValueEncoding(mdl.EXTENSIONVALUEENCODING_UTF8_STRING)
		}
		out = append(out, attribute(f, true, p.mustEnter(f), mdl.FieldMappingFieldsInner{SanMappedField: san}))
	}
	return out
}

// mustEnter reports whether a request must carry a value for the required
// field f. EJBCA fills a copy field from the CN, which Validate requires, and
// with a merging profile the first E and rfc822Name field from the end
// entity's email address, which the issue attributes offer; without one EJBCA
// refuses the request.
func (p Profile) mustEnter(f Field) bool {
	fromEmail := p.MergeDN && p.Email != nil && f.EntityEmail && f.Instance == 1
	return f.Required && !f.Copy && !fromEmail
}

// attribute builds the attribute of f. A field with a choice of several
// values is a list of them; one with a single fixed value is read-only. E and
// UPN fields hold only a domain in EJBCA: they stay editable and name the
// domain in their description instead.
func attribute(f Field, san, required bool, mapping mdl.FieldMappingFieldsInner) mdl.BaseAttributeDto {
	n := name(san, f.Code, f.Instance)
	label := labels[f.Code]
	if f.Instance > 1 {
		label += " " + strconv.Itoa(f.Instance)
	}
	domain := f.Code == codeDNE || f.Code == codeUPN
	choice := len(f.Allowed) > 1 && !domain
	readOnly := !f.Modifiable && !choice && !domain
	props := mdl.NewDataAttributeProperties(label, true, required, readOnly, choice, false, false)
	d := mdl.NewDataAttributeV3(uuid.NewSHA1(attributeNamespace, []byte(n)).String(), n, 3, mdl.ATTRIBUTETYPE_DATA,
		mdl.ATTRIBUTECONTENTTYPE_STRING, *props, mdl.ATTRIBUTEVERSION_V3)
	values := f.Allowed
	if !choice {
		values = []string{f.Default}
	}
	if domain {
		if desc := domainDescription(f); desc != "" {
			d.SetDescription(desc)
		}
		values = nil
	}
	for _, v := range values {
		if v != "" {
			d.Content = append(d.Content, mdl.StringAttributeContentV3AsBaseAttributeContentDtoV3(
				mdl.NewStringAttributeContentV3(v, mdl.ATTRIBUTECONTENTTYPE_STRING)))
		}
	}
	d.SetFieldMapping(*mdl.NewFieldMapping(mdl.OBJECTTYPE_X509_CERTIFICATE, []mdl.FieldMappingFieldsInner{mapping}))
	v3 := mdl.DataAttributeV3AsBaseAttributeDtoV3(d)
	return mdl.BaseAttributeDtoV3AsBaseAttributeDto(&v3)
}

// domainDescription names the domains of an E or UPN field: the ones a
// fixed field requires, or the one a modifiable field proposes.
func domainDescription(f Field) string {
	if f.Modifiable {
		if f.Default == "" {
			return ""
		}
		return "Usually ends with @" + f.Default + "."
	}
	var domains []string
	for _, d := range f.Allowed {
		if d != "" {
			domains = append(domains, "@"+d)
		}
	}
	if len(domains) == 0 {
		return ""
	}
	return "Must end with " + strings.Join(domains, " or ") + "."
}
