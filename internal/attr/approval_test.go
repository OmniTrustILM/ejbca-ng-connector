package attr_test

import (
	"strconv"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
)

func requireMeta(t *testing.T, meta []mdl.MetadataAttribute, i int, name, uuid, value string) {
	t.Helper()
	m := meta[i].MetadataAttributeV3
	require.NotNil(t, m, name)
	assert.Equal(t, name, m.Name)
	assert.Equal(t, uuid, m.Uuid, name)
	assert.Equal(t, mdl.ATTRIBUTETYPE_META, m.Type, name)
	assert.Equal(t, mdl.ATTRIBUTECONTENTTYPE_STRING, m.ContentType, name)
	assert.True(t, m.Properties.Visible, name)
	require.Len(t, m.Content, 1)
	assert.Equal(t, value, m.Content[0].StringAttributeContentV3.Data, name)
}

func rawMeta(name, value string) mdl.MetadataAttribute {
	a := mdl.NewMetadataAttributeV3("00000000-0000-0000-0000-000000000000", name, 3,
		mdl.ATTRIBUTETYPE_META, mdl.ATTRIBUTECONTENTTYPE_STRING,
		*mdl.NewMetadataAttributeProperties(name, true), mdl.ATTRIBUTEVERSION_V3)
	a.Content = []mdl.BaseAttributeContentDtoV3{mdl.StringAttributeContentV3AsBaseAttributeContentDtoV3(
		mdl.NewStringAttributeContentV3(value, mdl.ATTRIBUTECONTENTTYPE_STRING))}
	return mdl.MetadataAttributeV3AsMetadataAttribute(a)
}

func TestApprovalMeta(t *testing.T) {
	meta := attr.ApprovalMeta(attr.OperationRenew, 1234)
	require.Len(t, meta, 2)
	requireMeta(t, meta, 0, "operation", "091f0e29-5fe9-4a94-a76a-7feb42e6dcd1", "renew")
	requireMeta(t, meta, 1, "approvalRequestId", "4749b2d6-58ea-4a60-8166-ab98fcdc3b3b", "1234")

	for _, op := range []attr.Operation{attr.OperationIssue, attr.OperationRenew, attr.OperationRegister, attr.OperationRevoke} {
		for _, id := range []int{1234, 0, -77} {
			gotOp, gotID, ok := attr.ParseApproval(attr.ApprovalMeta(op, id))
			assert.True(t, ok, "%s %d", op, id)
			assert.Equal(t, op, gotOp)
			assert.Equal(t, id, gotID)
		}
	}
	assert.Equal(t, "issue", string(attr.OperationIssue))
	assert.Equal(t, "register", string(attr.OperationRegister))
	assert.Equal(t, "revoke", string(attr.OperationRevoke))
}

func TestApprovalMeta_ParseRejects(t *testing.T) {
	withID := func(id string) []mdl.MetadataAttribute {
		return []mdl.MetadataAttribute{
			attr.ApprovalMeta(attr.OperationIssue, 1)[0],
			rawMeta(attr.NameMetaApprovalRequestID, id),
		}
	}
	for name, meta := range map[string][]mdl.MetadataAttribute{
		"none":            nil,
		"operation only":  attr.ApprovalMeta(attr.OperationIssue, 1)[:1],
		"id only":         attr.ApprovalMeta(attr.OperationIssue, 1)[1:],
		"empty id":        withID(""),
		"non-decimal id":  withID("12a"),
		"hex id":          withID("0x10"),
		"signed plus id":  withID("+5"),
		"out of range id": withID(strconv.FormatInt(1<<32, 10)),
		"unknown op": {
			rawMeta(attr.NameMetaOperation, "cancel"),
			attr.ApprovalMeta(attr.OperationIssue, 1)[1],
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, ok := attr.ParseApproval(meta)
			assert.False(t, ok)
		})
	}
}

func TestEnrollmentMeta(t *testing.T) {
	meta := attr.EnrollmentMeta("NONCE")
	require.Len(t, meta, 1)
	requireMeta(t, meta, 0, "enrollmentNonce", "2cc670dd-12c2-4da3-b8a7-67983abafb62", "NONCE")
}

func TestRevocationMeta(t *testing.T) {
	meta := attr.RevocationMeta("CN=Management CA,O=Acme", "7F3A0B")
	require.Len(t, meta, 2)
	requireMeta(t, meta, 0, "issuerDn", "056c7a6e-7aca-4939-b5ac-ae267bcc1ef5", "CN=Management CA,O=Acme")
	requireMeta(t, meta, 1, "serialNumber", "569f023a-e291-40a5-9c9f-9a38368d52ff", "7F3A0B")

	dn, ok := attr.MetaValue(meta, attr.NameMetaIssuerDN)
	assert.True(t, ok)
	assert.Equal(t, "CN=Management CA,O=Acme", dn)
}

func TestDiscoveredMeta(t *testing.T) {
	meta := attr.DiscoveredMeta("alice", 7, 9, "CN=Management CA,O=Acme", "ACTIVE")

	require.Len(t, meta, 5)
	requireMeta(t, meta, 0, "ejbcaUsername", "a92f5cb8-2d09-4955-a33f-30782f3e6b86", "alice")
	requireMeta(t, meta, 1, "endEntityProfileId", "719359cf-4b15-42be-b0c1-a5a003345536", "7")
	requireMeta(t, meta, 2, "certificateProfileId", "98806148-f4a9-4d17-bb65-5e8eec5e7949", "9")
	requireMeta(t, meta, 3, "issuerDn", "056c7a6e-7aca-4939-b5ac-ae267bcc1ef5", "CN=Management CA,O=Acme")
	requireMeta(t, meta, 4, "status", "b4532b46-8c13-4f29-b1a0-6fb3f3c7bc1a", "ACTIVE")
	assert.Equal(t, "Certificate status", meta[4].MetadataAttributeV3.Properties.Label)
}
