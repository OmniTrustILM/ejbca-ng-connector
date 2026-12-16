package attr

import (
	"slices"
	"time"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
)

// Discovery run attribute names and UUIDs. The UUIDs of the lists filled by
// the attribute callback are exported: the callback is dispatched by UUID.
const (
	NameDiscoveryInfo        = "info_discovery"
	NameDiscoveryAuthority   = "data_discovery_authority"
	NameDiscoveryCAs         = "data_discovery_certificationAuthorities"
	NameDiscoveryEEPs        = "data_discovery_endEntityProfiles"
	NameDiscoveryCPs         = "data_discovery_certificateProfiles"
	NameDiscoveryStatuses    = "data_discovery_statuses"
	NameDiscoveryIssuedAfter = "data_discovery_issuedAfter"

	uuidDiscoveryInfo        = "7ece1f94-e4a1-4054-a1b2-8847454861a7"
	uuidDiscoveryAuthority   = "0d4370e7-16e9-434b-8cf4-5072024aca98"
	UUIDDiscoveryCAs         = "9538e969-2058-4885-8cad-4a2188cf49d2"
	UUIDDiscoveryEEPs        = "a257fc4f-a864-42b5-af28-b505e7900396"
	UUIDDiscoveryCPs         = "ad3c050b-9e7a-4f20-88b2-3037072e6c00"
	uuidDiscoveryStatuses    = "29623f66-74ea-4417-9d19-81e67a45ad7c"
	uuidDiscoveryIssuedAfter = "be8a6670-2a3d-4863-8939-139cc2abe83f"

	// The run's checkpoint, a v3 META attribute Core stores between calls.
	NameMetaDiscoveryCheckpoint = "discoveryCheckpoint"
	UUIDMetaDiscoveryCheckpoint = "cc962bd4-752e-456f-bb8d-dd3070645818"
)

const infoDiscoveryMarkdown = `Discover the X.509 certificates and card verifiable certificates (CVCs) EJBCA stores.

The discovery reads them through EJBCA's REST Certificate Management V2 API, which must be enabled in EJBCA (System Configuration, Protocol Configuration).

**Only an EJBCA authority of this connector works.** The authority list offers every authority in ILM; one created on another connector is refused. The discovery uses the authority's EJBCA URL, client key store and trusted certificates.

Optionally discover only the certificates of the selected certification authorities, end entity profiles, certificate profiles or statuses. A certificate must match every list you fill, and any entry within one list. Without a status, certificates of every status are discovered, archived ones included.

**Issued after** compares a certificate's notBefore and applies to full runs only.

Certificates changed after the discovery started are left for the next run.
`

// DiscoveryAttributes returns the discovery run attributes in form order.
func DiscoveryAttributes() []mdl.BaseAttributeDto {
	const filled = " The list is filled after you pick the authority."
	return []mdl.BaseAttributeDto{
		infoAttr(uuidDiscoveryInfo, NameDiscoveryInfo, "EJBCA discovery", infoDiscoveryMarkdown),
		discoveryAuthorityAttr(),
		discoveryListAttr(UUIDDiscoveryCAs, NameDiscoveryCAs, "Certification authorities",
			"Discover only certificates issued by these EJBCA CAs."+filled),
		discoveryListAttr(UUIDDiscoveryEEPs, NameDiscoveryEEPs, "End entity profiles",
			"Discover only certificates of end entities with these end entity profiles."+filled),
		discoveryListAttr(UUIDDiscoveryCPs, NameDiscoveryCPs, "Certificate profiles",
			"Discover only certificates issued with these certificate profiles."+filled),
		discoveryStatusesAttr(),
		discoveryIssuedAfterAttr(),
	}
}

func infoAttr(uuid, name, label, markdown string) mdl.BaseAttributeDto {
	content := mdl.NewTextAttributeContentV3(markdown, mdl.ATTRIBUTECONTENTTYPE_TEXT)
	a := mdl.NewInfoAttributeV3(mdl.ATTRIBUTEVERSION_V3, uuid, name,
		[]mdl.BaseAttributeContentDtoV3{mdl.TextAttributeContentV3AsBaseAttributeContentDtoV3(content)},
		mdl.ATTRIBUTETYPE_INFO, mdl.ATTRIBUTECONTENTTYPE_TEXT, *mdl.NewInfoAttributeProperties(label, true))
	a.SetVersion(3)
	v3 := mdl.InfoAttributeV3AsBaseAttributeDtoV3(a)
	return mdl.BaseAttributeDtoV3AsBaseAttributeDto(&v3)
}

// discoveryAuthorityAttr builds the authority picker. Core refuses a RESOURCE
// attribute without a callback, so it carries a filter-only one with no
// filter: every authority is offered.
func discoveryAuthorityAttr() mdl.BaseAttributeDto {
	d := newData(uuidDiscoveryAuthority, NameDiscoveryAuthority,
		"EJBCA authority whose connection the discovery uses. An authority of another connector is refused.",
		mdl.ATTRIBUTECONTENTTYPE_RESOURCE)
	resource := mdl.ATTRIBUTERESOURCE_AUTHORITIES
	d.Properties = dataProps("EJBCA authority", true, &resource)
	d.SetAttributeCallback(*mdl.NewAttributeCallback([]mdl.AttributeCallbackMapping{}))
	return wrapData(d)
}

func discoveryListAttr(uuid, name, label, desc string) mdl.BaseAttributeDto {
	a := callbackListAttr(uuid, name, label, desc, []string{NameDiscoveryAuthority})
	props := &a.BaseAttributeDtoV3.DataAttributeV3.Properties
	props.Required = false
	props.MultiSelect = true
	return a
}

func discoveryStatusesAttr() mdl.BaseAttributeDto {
	d := newData(uuidDiscoveryStatuses, NameDiscoveryStatuses,
		"Discover only certificates with these statuses. Without a status, every certificate is discovered.",
		mdl.ATTRIBUTECONTENTTYPE_STRING)
	props := dataProps("Statuses", false, nil)
	props.List = true
	props.MultiSelect = true
	d.Properties = props
	for _, o := range []struct {
		status DiscoveryStatus
		label  string
	}{{DiscoveryActive, "Active"}, {DiscoveryRevoked, "Revoked"}} {
		c := mdl.NewStringAttributeContentV3(string(o.status), mdl.ATTRIBUTECONTENTTYPE_STRING)
		c.SetReference(o.label)
		d.Content = append(d.Content, mdl.StringAttributeContentV3AsBaseAttributeContentDtoV3(c))
	}
	return wrapData(d)
}

func discoveryIssuedAfterAttr() mdl.BaseAttributeDto {
	d := newData(uuidDiscoveryIssuedAfter, NameDiscoveryIssuedAfter,
		"Discover only certificates whose validity starts after this time. Applies to full runs only.",
		mdl.ATTRIBUTECONTENTTYPE_DATETIME)
	d.Properties = dataProps("Issued after", false, nil)
	return wrapData(d)
}

// DiscoveryAuthority is the authority a run reaches EJBCA through, as Core
// expands the picked RESOURCE.
type DiscoveryAuthority struct {
	UUID, Name string
	// EjbcaURL is data_ejbcaUrl as replayed.
	EjbcaURL string
	// Connection holds this connector's authority attributes, matched by UUID
	// and name.
	Connection []mdl.RequestAttribute
}

// ParseDiscoveryAuthority reads the authority picked in data_discovery_authority.
// An authority without data_ejbcaUrl and data_clientKeystore belongs to
// another connector and is refused.
func ParseDiscoveryAuthority(in []mdl.RequestAttribute) (DiscoveryAuthority, error) {
	c := firstContent(in, NameDiscoveryAuthority)
	if c == nil {
		return DiscoveryAuthority{}, invalid("%s must be provided", NameDiscoveryAuthority)
	}
	obj := c.ResourceObjectContent
	if obj == nil || obj.Data.ResourceSimpleContentData == nil ||
		obj.Data.ResourceSimpleContentData.Resource != mdl.ATTRIBUTERESOURCE_AUTHORITIES {
		return DiscoveryAuthority{}, invalid("%s must reference an EJBCA authority", NameDiscoveryAuthority)
	}
	picked := obj.Data.ResourceSimpleContentData
	a := DiscoveryAuthority{UUID: picked.Uuid, Name: picked.Name, Connection: ownAuthorityAttributes(picked.Attributes)}
	url := firstContent(a.Connection, NameEjbcaURL)
	if url == nil || url.StringAttributeContentV3 == nil || requestAttr(a.Connection, NameClientKeystore) == nil {
		return DiscoveryAuthority{}, invalid("authority %q is not an EJBCA authority of this connector: it lacks "+
			"%s or %s; pick an authority created on an EJBCA NG connector", picked.Name, NameEjbcaURL, NameClientKeystore)
	}
	a.EjbcaURL = url.StringAttributeContentV3.Data
	return a, nil
}

// ownAuthorityAttributes keeps the attributes of an expanded authority that
// AuthorityAttributes defines, matched by UUID and name.
func ownAuthorityAttributes(attrs []mdl.ResponseAttribute) []mdl.RequestAttribute {
	own := map[string]string{}
	for _, def := range AuthorityAttributes() {
		d := def.BaseAttributeDtoV3.DataAttributeV3
		own[d.Uuid] = d.Name
	}
	var out []mdl.RequestAttribute
	for _, a := range attrs {
		v3 := a.ResponseAttributeV3
		if v3 == nil {
			continue
		}
		if name, ok := own[v3.Uuid]; !ok || name != v3.Name {
			continue
		}
		req := mdl.NewRequestAttributeV3(v3.Uuid, v3.Name, v3.ContentType, v3.Version)
		req.Content = v3.Content
		out = append(out, mdl.RequestAttributeV3AsRequestAttribute(req))
	}
	return out
}

// Authority parses the connection. A key store or trusted certificate Core
// sent without its content is refused.
func (a DiscoveryAuthority) Authority() (Authority, error) {
	if ks := firstContent(a.Connection, NameClientKeystore); ks != nil && ks.ResourceObjectContent != nil {
		if s := ks.ResourceObjectContent.Data.ResourceSecretContentData; s != nil && s.Content == nil {
			return Authority{}, a.unresolved(NameClientKeystore)
		}
	}
	if trust := requestAttr(a.Connection, NameTrustedCertificates); trust != nil {
		for _, c := range trust.Content {
			if c.ResourceObjectContent == nil {
				continue
			}
			if cert := c.ResourceObjectContent.Data.ResourceCertificateContentData; cert != nil && cert.Content == nil {
				return Authority{}, a.unresolved(NameTrustedCertificates)
			}
		}
	}
	return ParseAuthority(a.Connection)
}

func (a DiscoveryAuthority) unresolved(name string) error {
	return invalid("ILM Core sent the %s of authority %q as an unresolved reference; the discovery needs "+
		"an ILM Core that sends the authority's credentials", name, a.Name)
}

// DiscoveryStatus is a certificate status a run selects.
type DiscoveryStatus string

const (
	DiscoveryActive  DiscoveryStatus = "ACTIVE"
	DiscoveryRevoked DiscoveryStatus = "REVOKED"
)

// DiscoveryFilter selects the certificates of a run. Empty lists do not narrow.
type DiscoveryFilter struct {
	// CAs, EEPs and CPs are names, sorted, without repeats.
	CAs, EEPs, CPs []string
	// Statuses are sorted, without repeats.
	Statuses []DiscoveryStatus
	// IssuedAfter is UTC, a whole second; zero when unset.
	IssuedAfter time.Time
}

// ParseDiscoveryFilter reads the filter attributes.
func ParseDiscoveryFilter(in []mdl.RequestAttribute) (DiscoveryFilter, error) {
	var f DiscoveryFilter
	var err error
	if f.CAs, err = parseNames(in, NameDiscoveryCAs); err != nil {
		return DiscoveryFilter{}, err
	}
	if f.EEPs, err = parseNames(in, NameDiscoveryEEPs); err != nil {
		return DiscoveryFilter{}, err
	}
	if f.CPs, err = parseNames(in, NameDiscoveryCPs); err != nil {
		return DiscoveryFilter{}, err
	}
	if f.Statuses, err = parseStatuses(in); err != nil {
		return DiscoveryFilter{}, err
	}
	if f.IssuedAfter, err = parseIssuedAfter(in); err != nil {
		return DiscoveryFilter{}, err
	}
	return f, nil
}

// parseNames returns the names of the OBJECT list name, sorted and without
// repeats; nil when nothing is selected.
func parseNames(in []mdl.RequestAttribute, name string) ([]string, error) {
	a := requestAttr(in, name)
	if a == nil {
		return nil, nil
	}
	var names []string
	for i := range a.Content {
		n, err := parseNameIDContent(&a.Content[i], name)
		if err != nil {
			return nil, err
		}
		names = append(names, n.Name)
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

func parseStatuses(in []mdl.RequestAttribute) ([]DiscoveryStatus, error) {
	a := requestAttr(in, NameDiscoveryStatuses)
	if a == nil {
		return nil, nil
	}
	var out []DiscoveryStatus
	for _, c := range a.Content {
		if c.StringAttributeContentV3 == nil {
			return nil, statusError()
		}
		switch s := DiscoveryStatus(c.StringAttributeContentV3.Data); s {
		case DiscoveryActive, DiscoveryRevoked:
			out = append(out, s)
		default:
			return nil, statusError()
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func statusError() error {
	return invalid("%s must list only %s or %s", NameDiscoveryStatuses, DiscoveryActive, DiscoveryRevoked)
}

func parseIssuedAfter(in []mdl.RequestAttribute) (time.Time, error) {
	a := requestAttr(in, NameDiscoveryIssuedAfter)
	if a == nil || len(a.Content) == 0 {
		return time.Time{}, nil
	}
	d := a.Content[0].DateTimeAttributeContentV3
	if len(a.Content) > 1 || d == nil || d.Data.IsZero() {
		return time.Time{}, invalid("%s must be a single date and time", NameDiscoveryIssuedAfter)
	}
	return d.Data.UTC().Truncate(time.Second), nil
}
