package attr

import (
	"strconv"
	"strings"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
)

// AuthorityMeta returns the authority metadata: the EJBCA version, which is
// shown to every user who can see the authority and is not secret.
func AuthorityMeta(ejbcaVersion string) []mdl.MetadataAttribute {
	return []mdl.MetadataAttribute{stringMeta(uuidMetaEjbcaVersion, NameMetaEjbcaVersion, "EJBCA version", ejbcaVersion)}
}

// CertificateMeta returns the metadata of a certificate issued to the end
// entity username under the profiles of ra. The platform replays it on
// renewal.
func CertificateMeta(username string, ra RAProfile) []mdl.MetadataAttribute {
	return []mdl.MetadataAttribute{
		stringMeta(uuidMetaEjbcaUsername, NameMetaEjbcaUsername, "EJBCA username", username),
		stringMeta(uuidMetaEndEntityProfileID, NameMetaEndEntityProfileID, "End entity profile ID", strconv.Itoa(ra.EEP.ID)),
		stringMeta(uuidMetaCertificateProfileID, NameMetaCertificateProfileID, "Certificate profile ID", strconv.Itoa(ra.CP.ID)),
		stringMeta(uuidMetaCAID, NameMetaCAID, "CA ID", strconv.Itoa(ra.CA.ID)),
	}
}

// DiscoveredMeta returns the metadata of a discovered certificate: the end
// entity it belongs to, the profiles it was issued under, its issuer and its
// status (ACTIVE, REVOKED or the EJBCA status number).
func DiscoveredMeta(username string, eepID, cpID int, issuerDN, status string) []mdl.MetadataAttribute {
	return []mdl.MetadataAttribute{
		stringMeta(uuidMetaEjbcaUsername, NameMetaEjbcaUsername, "EJBCA username", username),
		stringMeta(uuidMetaEndEntityProfileID, NameMetaEndEntityProfileID, "End entity profile ID", strconv.Itoa(eepID)),
		stringMeta(uuidMetaCertificateProfileID, NameMetaCertificateProfileID, "Certificate profile ID", strconv.Itoa(cpID)),
		stringMeta(uuidMetaIssuerDN, NameMetaIssuerDN, "Issuer DN", issuerDN),
		stringMeta(uuidMetaStatus, NameMetaStatus, "Certificate status", status),
	}
}

// Operation is the kind of request that waits for an EJBCA approval.
type Operation string

// The operations that can wait for an approval.
const (
	OperationIssue    Operation = "issue"
	OperationRenew    Operation = "renew"
	OperationRegister Operation = "register"
	OperationRevoke   Operation = "revoke"
)

// ApprovalMeta returns the metadata that names the operation and the EJBCA
// approval request it waits for.
func ApprovalMeta(op Operation, requestID int) []mdl.MetadataAttribute {
	return []mdl.MetadataAttribute{
		stringMeta(uuidMetaOperation, NameMetaOperation, "Operation", string(op)),
		stringMeta(uuidMetaApprovalRequestID, NameMetaApprovalRequestID, "Approval request ID", strconv.Itoa(requestID)),
	}
}

// EnrollmentMeta returns the metadata that carries the nonce of an issue or
// renewal that waits for an approval: its enrollment password is derived from
// it again once EJBCA approved the request.
func EnrollmentMeta(nonce string) []mdl.MetadataAttribute {
	return []mdl.MetadataAttribute{stringMeta(uuidMetaEnrollmentNonce, NameMetaEnrollmentNonce, "Enrollment nonce", nonce)}
}

// RevocationMeta returns the metadata that names the certificate of a
// revocation that waits for an approval.
func RevocationMeta(issuerDN, serialHex string) []mdl.MetadataAttribute {
	return []mdl.MetadataAttribute{
		stringMeta(uuidMetaIssuerDN, NameMetaIssuerDN, "Issuer DN", issuerDN),
		stringMeta(uuidMetaSerialNumber, NameMetaSerialNumber, "Serial number", serialHex),
	}
}

// ParseApproval reads the operation and the approval request id back from
// meta; it reports false when either is missing or not valid.
func ParseApproval(meta []mdl.MetadataAttribute) (Operation, int, bool) {
	op, ok := MetaValue(meta, NameMetaOperation)
	if !ok {
		return "", 0, false
	}
	switch o := Operation(op); o {
	case OperationIssue, OperationRenew, OperationRegister, OperationRevoke:
		raw, ok := MetaValue(meta, NameMetaApprovalRequestID)
		if !ok {
			return "", 0, false
		}
		id, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || strings.HasPrefix(raw, "+") {
			return "", 0, false
		}
		return o, int(id), true
	}
	return "", 0, false
}

// MetaValue returns the STRING value of the metadata attribute name; an
// empty value is absent.
func MetaValue(meta []mdl.MetadataAttribute, name string) (string, bool) {
	for _, m := range meta {
		v3 := m.MetadataAttributeV3
		if v3 != nil && v3.Name == name && len(v3.Content) > 0 && v3.Content[0].StringAttributeContentV3 != nil {
			v := v3.Content[0].StringAttributeContentV3.Data
			return v, v != ""
		}
	}
	return "", false
}

// stringMeta builds a visible STRING metadata attribute that a later
// operation overwrites.
func stringMeta(uuid, name, label, value string) mdl.MetadataAttribute {
	props := mdl.NewMetadataAttributeProperties(label, true)
	props.SetOverwrite(true)
	a := mdl.NewMetadataAttributeV3(uuid, name, 3,
		mdl.ATTRIBUTETYPE_META, mdl.ATTRIBUTECONTENTTYPE_STRING, *props, mdl.ATTRIBUTEVERSION_V3)
	a.Content = []mdl.BaseAttributeContentDtoV3{mdl.StringAttributeContentV3AsBaseAttributeContentDtoV3(
		mdl.NewStringAttributeContentV3(value, mdl.ATTRIBUTECONTENTTYPE_STRING))}
	return mdl.MetadataAttributeV3AsMetadataAttribute(a)
}
