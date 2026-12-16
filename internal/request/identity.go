package request

import "strings"

// Entry is one subject or SAN element: an EJBCA code (CN, O, dNSName, ...)
// and its value.
type Entry struct {
	Type, Value string
}

// Identity is the subject and the subject alternative names of a request, as
// EJBCA names them. DN entries are in RFC 4514 order, most specific first.
type Identity struct {
	DN, SAN []Entry
}

// DNString renders the subject as an EJBCA DN, for example CN=a,O=b.
func (i Identity) DNString() string {
	parts := make([]string, len(i.DN))
	for n, e := range i.DN {
		parts[n] = e.Type + "=" + escapeValue(e.Value)
	}
	return strings.Join(parts, ",")
}

// SANString renders the SANs as an EJBCA subjectAltName, for example
// dNSName=a, rfc822Name=b. A directory name is a DN of its own: only its
// commas are escaped, so EJBCA reads it as one name.
func (i Identity) SANString() string {
	parts := make([]string, len(i.SAN))
	for n, e := range i.SAN {
		value := escapeValue(e.Value)
		if e.Type == "directoryName" {
			value = strings.ReplaceAll(e.Value, ",", `\,`)
		}
		parts[n] = e.Type + "=" + value
	}
	return strings.Join(parts, ", ")
}

// CN returns the first CN of the subject, or "" when there is none.
func (i Identity) CN() string {
	for _, e := range i.DN {
		if e.Type == "CN" {
			return e.Value
		}
	}
	return ""
}

// escapeValue escapes a DN or SAN value per RFC 4514, so a value cannot add
// entries to the string EJBCA splits on commas.
func escapeValue(v string) string {
	var b strings.Builder
	for n, r := range v {
		switch {
		case strings.ContainsRune(`,+="\<>;`, r),
			n == 0 && (r == ' ' || r == '#'),
			n == len(v)-1 && r == ' ':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

var dnOIDs = [][2]string{
	{"CN", "2.5.4.3"},
	{"SN", "2.5.4.5"},
	{"SURNAME", "2.5.4.4"},
	{"GIVENNAME", "2.5.4.42"},
	{"INITIALS", "2.5.4.43"},
	{"T", "2.5.4.12"},
	{"O", "2.5.4.10"},
	{"OU", "2.5.4.11"},
	{"C", "2.5.4.6"},
	{"ST", "2.5.4.8"},
	{"L", "2.5.4.7"},
	{"STREET", "2.5.4.9"},
	{"POSTALCODE", "2.5.4.17"},
	{"E", "1.2.840.113549.1.9.1"},
	{"UID", "0.9.2342.19200300.100.1.1"},
	{"DC", "0.9.2342.19200300.100.1.25"},
	{"ORGANIZATIONIDENTIFIER", "2.5.4.97"},
}

var (
	codeByOID = map[string]string{}
	oidByCode = map[string]string{}
)

func init() {
	for _, p := range dnOIDs {
		codeByOID[p[1]] = p[0]
		oidByCode[p[0]] = p[1]
	}
}

// DNCode returns the EJBCA DN code of an attribute OID.
func DNCode(oid string) (string, bool) {
	c, ok := codeByOID[oid]
	return c, ok
}

// DNOID returns the OID of an EJBCA DN code.
func DNOID(code string) (string, bool) {
	o, ok := oidByCode[code]
	return o, ok
}
