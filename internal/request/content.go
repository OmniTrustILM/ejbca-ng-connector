package request

import (
	"net"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
)

// upnOID is the otherName type id of a Microsoft User Principal Name.
const upnOID = "1.3.6.1.4.1.311.20.2.3"

// notText ends the refusal of a value with characters its type cannot hold.
const notText = " is not text"

// sanCodes are the EJBCA codes of the general name types taken as they are.
var sanCodes = map[mdl.GeneralNameType]string{
	mdl.GENERALNAMETYPE_DNS:            "dNSName",
	mdl.GENERALNAMETYPE_EMAIL:          "rfc822Name",
	mdl.GENERALNAMETYPE_URI:            "uniformResourceIdentifier",
	mdl.GENERALNAMETYPE_DIRECTORY_NAME: "directoryName",
}

var oidPattern = regexp.MustCompile(`^[0-2](\.(0|[1-9][0-9]*))+$`)

// FromContent returns the identity of structured request content: subject
// entries in the content's order, typed by EJBCA code or OID, and the SANs
// EJBCA can carry. Entries without a value are skipped. Key usage, extended
// key usage and extensions are not part of the identity: EJBCA's certificate
// profile decides them.
func FromContent(c *mdl.X509RequestContent) (Identity, error) {
	var id Identity
	for _, e := range c.Subject {
		value := strings.TrimSpace(e.Value)
		if value == "" {
			continue
		}
		code, err := contentDNCode(strings.TrimSpace(e.Type))
		if err != nil {
			return Identity{}, err
		}
		if !text(value) {
			return Identity{}, Invalid("the request content subject contains a value that is not text")
		}
		id.DN = append(id.DN, Entry{Type: code, Value: value})
	}
	for _, n := range c.SubjectAltNames {
		value := strings.TrimSpace(n.Value)
		if value == "" {
			continue
		}
		e, err := contentSAN(n, value)
		if err != nil {
			return Identity{}, err
		}
		id.SAN = append(id.SAN, e)
	}
	return id, nil
}

// contentDNCode maps a short code, in any case, or an OID to the EJBCA code.
func contentDNCode(t string) (string, error) {
	if code := strings.ToUpper(t); oidByCode[code] != "" {
		return code, nil
	}
	if code, ok := DNCode(t); ok {
		return code, nil
	}
	return "", Invalid("the request content subject contains the unsupported attribute " + t)
}

func contentSAN(n mdl.GeneralNameEntry, value string) (Entry, error) {
	prefix := "the request content subject alternative name " + string(n.Type)
	switch n.Type {
	case mdl.GENERALNAMETYPE_DNS, mdl.GENERALNAMETYPE_EMAIL, mdl.GENERALNAMETYPE_URI:
		if !printableASCII([]byte(value)) {
			return Entry{}, Invalid(prefix + notText)
		}
	case mdl.GENERALNAMETYPE_DIRECTORY_NAME:
		if !text(value) {
			return Entry{}, Invalid(prefix + notText)
		}
		if strings.ContainsAny(value, `\"`) {
			return Entry{}, Invalid(prefix + " contains a backslash or a double quote")
		}
	case mdl.GENERALNAMETYPE_IP:
		ip := net.ParseIP(value)
		if ip == nil {
			return Entry{}, Invalid(prefix + " is not an IP address")
		}
		return Entry{Type: "iPAddress", Value: ip.String()}, nil
	case mdl.GENERALNAMETYPE_REGISTERED_ID:
		if !oidPattern.MatchString(value) {
			return Entry{}, Invalid(prefix + " is not an OID")
		}
		return Entry{Type: "registeredID", Value: value}, nil
	case mdl.GENERALNAMETYPE_OTHER_NAME:
		return otherName(n, value, prefix)
	default:
		return Entry{}, Invalid("the request content subject alternative name type " + string(n.Type) + " is not supported")
	}
	return Entry{Type: sanCodes[n.Type], Value: value}, nil
}

// otherName maps a UPN, the only otherName EJBCA is given.
func otherName(n mdl.GeneralNameEntry, value, prefix string) (Entry, error) {
	oid := strings.TrimSpace(n.GetOtherNameOid())
	switch {
	case oid == "":
		return Entry{}, Invalid(prefix + " has no otherNameOid")
	case oid != upnOID:
		return Entry{}, Invalid(prefix + " " + oid + " is not supported")
	case n.ValueEncoding != nil && *n.ValueEncoding != mdl.EXTENSIONVALUEENCODING_UTF8_STRING:
		return Entry{}, Invalid(prefix + " must be a UTF8String")
	case !text(value):
		return Entry{}, Invalid(prefix + notText)
	}
	return Entry{Type: "upn", Value: value}, nil
}

// text reports whether s is UTF-8 without control characters.
func text(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}
