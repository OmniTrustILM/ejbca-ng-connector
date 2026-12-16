package eep

import mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"

// fieldDef is an EJBCA profile field the connector publishes: its EJBCA code
// (as the request package names subject and SAN entries), its label and, for
// a SAN, its general name type.
type fieldDef struct {
	code, label string
	san         mdl.GeneralNameType
}

// dnFields are the subject DN fields by EJBCA profile id
// (profilemappings.properties, column ProfileId). Profile id 106
// (ORGANIZATIONIDENTIFIER) is not in the Community Edition table; it equals
// the DN id of DNFieldExtractor.ORGANIZATIONIDENTIFIER.
var dnFields = map[int]fieldDef{
	3:   {code: "E", label: "Email address (E)"},
	4:   {code: "UID", label: "Unique ID (UID)"},
	5:   {code: "CN", label: "Common Name (CN)"},
	6:   {code: "SN", label: "Serial number (SN)"},
	7:   {code: "GIVENNAME", label: "Given name"},
	8:   {code: "INITIALS", label: "Initials"},
	9:   {code: "SURNAME", label: "Surname"},
	10:  {code: "T", label: "Title (T)"},
	11:  {code: "OU", label: "Organizational Unit (OU)"},
	12:  {code: "O", label: "Organization (O)"},
	13:  {code: "L", label: "Locality (L)"},
	14:  {code: "ST", label: "State or province (ST)"},
	15:  {code: "DC", label: "Domain Component (DC)"},
	16:  {code: "C", label: "Country (C)"},
	49:  {code: "POSTALCODE", label: "Postal code"},
	54:  {code: "STREET", label: "Street"},
	106: {code: "ORGANIZATIONIDENTIFIER", label: "Organization identifier"},
}

// sanFields are the subject alternative name fields by EJBCA profile id.
var sanFields = map[int]fieldDef{
	17: {code: codeRFC822, label: "RFC 822 Name (e-mail address)", san: mdl.GENERALNAMETYPE_EMAIL},
	18: {code: codeDNS, label: "DNS name", san: mdl.GENERALNAMETYPE_DNS},
	19: {code: "iPAddress", label: "IP address", san: mdl.GENERALNAMETYPE_IP},
	21: {code: "uniformResourceIdentifier", label: "Uniform Resource ID (URI)", san: mdl.GENERALNAMETYPE_URI},
	36: {code: codeUPN, label: "User Principal Name (MS UPN)", san: mdl.GENERALNAMETYPE_OTHER_NAME},
}

// labels holds the label of every published code.
var labels = map[string]string{}

func init() {
	for _, table := range []map[int]fieldDef{dnFields, sanFields} {
		for _, d := range table {
			labels[d.code] = d.label
		}
	}
}

// Codes that need more than a plain mapping.
const (
	codeUPN    = "upn"
	codeEmail  = "EMAIL"
	codeDNE    = "E"
	codeDNS    = "dNSName"
	codeRFC822 = "rfc822Name"
)

// emailFieldID is the profile id of the end entity's email address
// (EndEntityProfile.EMAIL).
const emailFieldID = 26

// upnOID is the otherName type id of a Microsoft User Principal Name.
const upnOID = "1.3.6.1.4.1.311.20.2.3"
