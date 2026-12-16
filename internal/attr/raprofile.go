package attr

import (
	"encoding/json"
	"math"
	"slices"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
)

// NameID is an EJBCA end entity profile, certificate profile or CA: EJBCA
// addresses each by name in some calls and by id in others.
type NameID struct {
	ID   int
	Name string
}

// UsernameMethod is how the EJBCA end entity username is derived.
type UsernameMethod string

const (
	UsernameRandom        UsernameMethod = "RANDOM"
	UsernameCN            UsernameMethod = "CN"
	UsernameSubjectDNHash UsernameMethod = "SUBJECT_DN_HASH"
)

// RAProfile is the RA profile configuration replayed with every certificate
// operation.
type RAProfile struct {
	EEP, CP, CA       NameID
	UsernameMethod    UsernameMethod
	Prefix, Postfix   string
	SendNotifications bool
}

// RAProfileAttributes returns the RA profile attribute definitions. The
// profile and CA lists are filled by the attribute callback.
func RAProfileAttributes() []mdl.BaseAttributeDto {
	return []mdl.BaseAttributeDto{
		callbackListAttr(UUIDEndEntityProfile, NameEndEntityProfile, "End entity profile",
			"EJBCA end entity profile of the end entities created for this RA profile.", []string{}),
		callbackListAttr(UUIDCertificateProfile, NameCertificateProfile, "Certificate profile",
			"EJBCA certificate profile used to issue certificates. The list shows the profiles "+
				"the selected end entity profile allows.", []string{NameEndEntityProfile}),
		callbackListAttr(UUIDCertificationAuthority, NameCertificationAuthority, "Certification authority",
			"EJBCA CA that issues the certificates. The list shows the CAs the selected end "+
				"entity profile allows.", []string{NameEndEntityProfile}),
		usernameGenMethodAttr(),
		stringAttr(uuidUsernamePrefix, NameUsernamePrefix, "Username prefix",
			"Text put before the derived end entity username.", "ee-"),
		stringAttr(uuidUsernamePostfix, NameUsernamePostfix, "Username postfix",
			"Text put after the derived end entity username.", ""),
		sendNotificationsAttr(),
	}
}

// Definitions returns every attribute definition the connector publishes.
func Definitions() []mdl.BaseAttributeDto {
	return slices.Concat(AuthorityAttributes(), RAProfileAttributes(), IssueAttributes(&Email{}), DiscoveryAttributes())
}

// callbackListAttr builds a required OBJECT list filled by the attribute
// callback. deps names the attributes the callback reads; an empty deps
// fires the callback when the form opens. It must not be nil: an absent
// dependsOn means no callback.
func callbackListAttr(uuid, name, label, desc string, deps []string) mdl.BaseAttributeDto {
	d := newData(uuid, name, desc, mdl.ATTRIBUTECONTENTTYPE_OBJECT)
	props := dataProps(label, true, nil)
	props.List = true
	d.Properties = props
	cb := mdl.NewAttributeCallback([]mdl.AttributeCallbackMapping{})
	cb.DependsOn = deps
	d.SetAttributeCallback(*cb)
	return wrapData(d)
}

func usernameGenMethodAttr() mdl.BaseAttributeDto {
	d := newData(uuidUsernameGenMethod, NameUsernameGenMethod,
		"How the EJBCA end entity username is derived: a random value, the subject common name, "+
			"or a hash of the subject DN.",
		mdl.ATTRIBUTECONTENTTYPE_STRING)
	props := dataProps("Username generation method", true, nil)
	props.List = true
	d.Properties = props
	for _, o := range []struct {
		method UsernameMethod
		label  string
	}{
		{UsernameRandom, "Random"},
		{UsernameCN, "Subject common name"},
		{UsernameSubjectDNHash, "Hash of the subject DN"},
	} {
		c := mdl.NewStringAttributeContentV3(string(o.method), mdl.ATTRIBUTECONTENTTYPE_STRING)
		c.SetReference(o.label)
		d.Content = append(d.Content, mdl.StringAttributeContentV3AsBaseAttributeContentDtoV3(c))
	}
	return wrapData(d)
}

// stringAttr builds an optional STRING attribute, prefilled with dflt when
// it is not empty.
func stringAttr(uuid, name, label, desc, dflt string) mdl.BaseAttributeDto {
	d := newData(uuid, name, desc, mdl.ATTRIBUTECONTENTTYPE_STRING)
	d.Properties = dataProps(label, false, nil)
	if dflt != "" {
		d.Content = []mdl.BaseAttributeContentDtoV3{mdl.StringAttributeContentV3AsBaseAttributeContentDtoV3(
			mdl.NewStringAttributeContentV3(dflt, mdl.ATTRIBUTECONTENTTYPE_STRING))}
	}
	return wrapData(d)
}

func sendNotificationsAttr() mdl.BaseAttributeDto {
	d := newData(uuidSendNotifications, NameSendNotifications,
		"Let EJBCA send the notifications configured in the end entity profile.",
		mdl.ATTRIBUTECONTENTTYPE_BOOLEAN)
	d.Properties = dataProps("Send notifications", false, nil)
	d.Content = []mdl.BaseAttributeContentDtoV3{mdl.BooleanAttributeContentV3AsBaseAttributeContentDtoV3(
		mdl.NewBooleanAttributeContentV3(false, mdl.ATTRIBUTECONTENTTYPE_BOOLEAN))}
	return wrapData(d)
}

// ProfileContent returns the OBJECT content of n as the callback lists it and
// the platform replays it.
func ProfileContent(n NameID) mdl.BaseAttributeContentDtoV3 {
	c := mdl.NewObjectAttributeContentV3(map[string]any{"id": n.ID, "name": n.Name}, mdl.ATTRIBUTECONTENTTYPE_OBJECT)
	c.SetReference(n.Name)
	return mdl.ObjectAttributeContentV3AsBaseAttributeContentDtoV3(c)
}

// ParseNameID reads the OBJECT attribute name as {"id": <int>, "name": <string>}.
// EJBCA ids are non-zero 32-bit integers; a CA id is often negative.
func ParseNameID(in []mdl.RequestAttribute, name string) (NameID, error) {
	c := firstContent(in, name)
	if c == nil {
		return NameID{}, invalid("%s must be provided", name)
	}
	return parseNameIDContent(c, name)
}

// parseNameIDContent reads one content item of the OBJECT attribute name.
func parseNameIDContent(c *mdl.BaseAttributeContentDtoV3, name string) (NameID, error) {
	if c.ObjectAttributeContentV3 == nil {
		return NameID{}, invalid("%s must be an object with an id and a name", name)
	}
	var v struct {
		ID   *float64 `json:"id"`
		Name string   `json:"name"`
	}
	raw, err := json.Marshal(c.ObjectAttributeContentV3.Data)
	if err == nil {
		err = json.Unmarshal(raw, &v)
	}
	if err != nil || v.ID == nil || !validID(*v.ID) || v.Name == "" {
		return NameID{}, invalid("%s must be an object with a non-zero integer id and a name", name)
	}
	return NameID{ID: int(*v.ID), Name: v.Name}, nil
}

func validID(f float64) bool {
	return f == math.Trunc(f) && f != 0 && f >= math.MinInt32 && f <= math.MaxInt32
}

// ParseRAProfile reads the replayed RA profile attributes.
func ParseRAProfile(in []mdl.RequestAttribute) (RAProfile, error) {
	var p RAProfile
	var err error
	if p.EEP, err = ParseNameID(in, NameEndEntityProfile); err != nil {
		return RAProfile{}, err
	}
	if p.CP, err = ParseNameID(in, NameCertificateProfile); err != nil {
		return RAProfile{}, err
	}
	if p.CA, err = ParseNameID(in, NameCertificationAuthority); err != nil {
		return RAProfile{}, err
	}
	if p.UsernameMethod, err = parseUsernameMethod(in); err != nil {
		return RAProfile{}, err
	}
	if p.Prefix, err = optionalString(in, NameUsernamePrefix); err != nil {
		return RAProfile{}, err
	}
	if p.Postfix, err = optionalString(in, NameUsernamePostfix); err != nil {
		return RAProfile{}, err
	}
	if c := firstContent(in, NameSendNotifications); c != nil {
		if c.BooleanAttributeContentV3 == nil {
			return RAProfile{}, invalid("%s must be a boolean", NameSendNotifications)
		}
		p.SendNotifications = c.BooleanAttributeContentV3.Data
	}
	return p, nil
}

func parseUsernameMethod(in []mdl.RequestAttribute) (UsernameMethod, error) {
	c := firstContent(in, NameUsernameGenMethod)
	if c == nil {
		return UsernameRandom, nil
	}
	if c.StringAttributeContentV3 != nil {
		switch m := UsernameMethod(c.StringAttributeContentV3.Data); m {
		case UsernameRandom, UsernameCN, UsernameSubjectDNHash:
			return m, nil
		}
	}
	return "", invalid("%s must be one of %s, %s or %s", NameUsernameGenMethod,
		UsernameRandom, UsernameCN, UsernameSubjectDNHash)
}

// optionalString returns the STRING value of attribute name, or "" when it
// is absent.
func optionalString(in []mdl.RequestAttribute, name string) (string, error) {
	c := firstContent(in, name)
	if c == nil {
		return "", nil
	}
	if c.StringAttributeContentV3 == nil {
		return "", invalid("%s must be a string", name)
	}
	return c.StringAttributeContentV3.Data, nil
}

// firstContent returns the first content item of attribute name, or nil when
// the attribute is absent or has none.
func firstContent(in []mdl.RequestAttribute, name string) *mdl.BaseAttributeContentDtoV3 {
	a := requestAttr(in, name)
	if a == nil || len(a.Content) == 0 {
		return nil
	}
	return &a.Content[0]
}
