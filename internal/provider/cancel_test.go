package provider

import (
	"context"
	"net/http"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/stretchr/testify/assert"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
)

const cancelRefusedText = "EJBCA does not let the requester withdraw an approval request: an EJBCA administrator " +
	"must reject it, or it expires"

func TestCancel_Refused(t *testing.T) {
	p := enrollProvider(t)
	type cancelFunc func(context.Context, *mdl.CertificateOperationCancelRequestDtoV3) error
	for name, tc := range map[string]struct {
		cancel  cancelFunc
		valid   [][]mdl.MetadataAttribute
		foreign []mdl.MetadataAttribute
	}{
		"issue": {p.CancelIssue,
			[][]mdl.MetadataAttribute{enrollHandle(attr.OperationIssue), enrollHandle(attr.OperationRenew)}, revokeHandle()},
		"register": {p.CancelRegister, [][]mdl.MetadataAttribute{enrollHandle(attr.OperationRegister)},
			enrollHandle(attr.OperationIssue)},
		"revoke": {p.CancelRevoke, [][]mdl.MetadataAttribute{revokeHandle()}, enrollHandle(attr.OperationRegister)},
	} {
		t.Run(name, func(t *testing.T) {
			e, calls := statusEnv(t, http.StatusCreated, nil)
			for _, meta := range tc.valid {
				req := mdl.NewCertificateOperationCancelRequestDtoV3(e.attrs(t, e.serverCA), enrollRAProfile(attr.UsernameCN))
				req.Meta = meta
				se := requireProblem(t, tc.cancel(context.Background(), req), http.StatusUnprocessableEntity, "CANCEL_REFUSED")
				assert.Equal(t, cancelRefusedText, se.Detail)
			}
			for _, meta := range [][]mdl.MetadataAttribute{nil, attr.CertificateMeta("ee-alice", testRA), tc.foreign} {
				req := mdl.NewCertificateOperationCancelRequestDtoV3(e.attrs(t, e.serverCA), enrollRAProfile(attr.UsernameCN))
				req.Meta = meta
				_ = requireProblem(t, tc.cancel(context.Background(), req), http.StatusNotFound, "OPERATION_NOT_FOUND")
			}
			assert.Empty(t, *calls, "cancel calls no EJBCA operation")
		})
	}
}
