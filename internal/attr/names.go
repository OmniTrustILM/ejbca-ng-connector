// Package attr defines the authority attributes and parses their replayed values.
package attr

// Authority attribute names and UUIDs. The platform matches definitions by
// UUID across restarts and versions, so neither may change once shipped.
const (
	NameEjbcaURL            = "data_ejbcaUrl"
	NameClientKeystore      = "data_clientKeystore"
	NameTrustedCertificates = "data_trustedCertificates"

	uuidEjbcaURL            = "4ff00ea0-74e8-44d4-b3d7-77f6b366e6aa"
	uuidClientKeystore      = "5a963fbd-ce8e-4600-bcc7-ba9fde22f44f"
	uuidTrustedCertificates = "9b6238b2-7597-4205-bf8e-b39ddb40bf7e"
)

// RA profile attribute names and UUIDs. The UUIDs of the attributes with a
// callback are exported: the callback is dispatched by UUID.
const (
	NameEndEntityProfile       = "data_endEntityProfile"
	NameCertificateProfile     = "data_certificateProfile"
	NameCertificationAuthority = "data_certificationAuthority"
	NameUsernameGenMethod      = "data_usernameGenMethod"
	NameUsernamePrefix         = "data_usernamePrefix"
	NameUsernamePostfix        = "data_usernamePostfix"
	NameSendNotifications      = "data_sendNotifications"

	UUIDEndEntityProfile       = "2c0cde78-96e5-47ac-9126-576846c1d518"
	UUIDCertificateProfile     = "e8e44a9c-d5b9-4190-90e7-4e2b15f544c6"
	UUIDCertificationAuthority = "4a2bf23f-4d43-4186-a370-a009cbc495af"
	uuidUsernameGenMethod      = "ea97c18d-3514-48bd-8b08-3e789ef4d497"
	uuidUsernamePrefix         = "305622bc-8060-4a0a-881c-3b3dc83d3a98"
	uuidUsernamePostfix        = "9039ac3c-3a23-4fa4-bfe4-6ac942e7c6a3"
	uuidSendNotifications      = "3e51cbba-988f-4e49-800f-a4c7f027bf12"
)

// Authority metadata returned by the connection check.
const (
	NameMetaEjbcaVersion = "ejbcaVersion"

	uuidMetaEjbcaVersion = "e26d37ec-63c0-40e4-bb57-b9963d286407"
)

// Issue attribute names and UUIDs.
const (
	NameEmail         = "data_email"
	NameExtensionData = "data_extensionData"

	uuidEmail         = "a9ffb2d0-abbe-4f47-9dc1-49359c207c37"
	uuidExtensionData = "5d7148a0-1fd1-465c-9fba-f63ef62e6093"
)

// Certificate metadata returned by issue and renew: the end entity the
// certificate belongs to and the profiles it was issued under.
const (
	NameMetaEjbcaUsername        = "ejbcaUsername"
	NameMetaEndEntityProfileID   = "endEntityProfileId"
	NameMetaCertificateProfileID = "certificateProfileId"
	NameMetaCAID                 = "caId"

	uuidMetaEjbcaUsername        = "a92f5cb8-2d09-4955-a33f-30782f3e6b86"
	uuidMetaEndEntityProfileID   = "719359cf-4b15-42be-b0c1-a5a003345536"
	uuidMetaCertificateProfileID = "98806148-f4a9-4d17-bb65-5e8eec5e7949"
	uuidMetaCAID                 = "a96a890d-6f22-43ef-a93d-7b201310c691"
)

// Operation metadata of a request that waits for an EJBCA approval: the
// status request replays it to find the request again.
const (
	NameMetaOperation         = "operation"
	NameMetaApprovalRequestID = "approvalRequestId"
	NameMetaEnrollmentNonce   = "enrollmentNonce"
	NameMetaIssuerDN          = "issuerDn"
	NameMetaSerialNumber      = "serialNumber"

	uuidMetaOperation         = "091f0e29-5fe9-4a94-a76a-7feb42e6dcd1"
	uuidMetaApprovalRequestID = "4749b2d6-58ea-4a60-8166-ab98fcdc3b3b"
	uuidMetaEnrollmentNonce   = "2cc670dd-12c2-4da3-b8a7-67983abafb62"
	uuidMetaIssuerDN          = "056c7a6e-7aca-4939-b5ac-ae267bcc1ef5"
	uuidMetaSerialNumber      = "569f023a-e291-40a5-9c9f-9a38368d52ff"
)

// Metadata of a discovered certificate, next to the end entity, profile and
// issuer metadata above: the certificate's status in EJBCA.
const (
	NameMetaStatus = "status"

	uuidMetaStatus = "b4532b46-8c13-4f29-b1a0-6fb3f3c7bc1a"
)
