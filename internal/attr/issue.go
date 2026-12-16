package attr

import (
	"regexp"
	"strings"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
)

// Issue is the input of an issue operation besides the request itself.
type Issue struct {
	Email         string
	ExtensionData []Extension
}

// Extension is one value of the end entity's extension data, read by
// certificate profiles with custom extensions.
type Extension struct {
	OID, Value string
}

// oidPattern matches a dotted numeric OID of at least two arcs.
var oidPattern = regexp.MustCompile(`^[0-2](\.(0|[1-9][0-9]*))+$`)

// Email is how the end entity profile uses the end entity's email address.
type Email struct {
	Required bool
	Domains  string // a sentence naming the domains it takes, if any
}

// IssueAttributes returns the issue attribute definitions; the email address
// only when the end entity profile uses one. Its description says when the
// profile requires it, but the attribute stays optional: ILM checks these
// definitions on a renewal and after a registration too, where the end entity
// already has its email address and no value is sent.
func IssueAttributes(email *Email) []mdl.BaseAttributeDto {
	extensionData := newData(uuidExtensionData, NameExtensionData,
		"Values of custom certificate extensions the certificate profile takes from the end entity, "+
			"one OID=value per line, for example 1.2.3.4=value.",
		mdl.ATTRIBUTECONTENTTYPE_TEXT)
	extensionData.Properties = dataProps("Extension data", false, nil)
	var defs []mdl.BaseAttributeDto
	if email != nil {
		desc := "Email address of the EJBCA end entity, used for notifications and when the end entity profile asks for one."
		if email.Required {
			desc += " The end entity profile requires it for a new end entity."
		}
		if email.Domains != "" {
			desc += " " + email.Domains
		}
		defs = append(defs, stringAttr(uuidEmail, NameEmail, "Email", desc, ""))
	}
	return append(defs, wrapData(extensionData))
}

// ParseIssue reads the replayed issue attributes.
func ParseIssue(in []mdl.RequestAttribute) (Issue, error) {
	email, err := optionalString(in, NameEmail)
	if err != nil {
		return Issue{}, err
	}
	exts, err := parseExtensionData(in)
	if err != nil {
		return Issue{}, err
	}
	return Issue{Email: email, ExtensionData: exts}, nil
}

// parseExtensionData reads one OID=value per line; blank lines are skipped.
// An error names the line, never its content.
func parseExtensionData(in []mdl.RequestAttribute) ([]Extension, error) {
	c := firstContent(in, NameExtensionData)
	if c == nil {
		return nil, nil
	}
	if c.TextAttributeContentV3 == nil {
		return nil, invalid("%s must be text", NameExtensionData)
	}
	var exts []Extension
	for n, line := range strings.Split(c.TextAttributeContentV3.Data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		oid, value, ok := strings.Cut(line, "=")
		oid, value = strings.TrimSpace(oid), strings.TrimSpace(value)
		if !ok || !oidPattern.MatchString(oid) || value == "" {
			return nil, invalid("%s line %d must be OID=value with a dotted numeric OID and a value", NameExtensionData, n+1)
		}
		exts = append(exts, Extension{OID: oid, Value: value})
	}
	return exts, nil
}
