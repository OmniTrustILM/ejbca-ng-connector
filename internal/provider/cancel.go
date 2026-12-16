package provider

import (
	"context"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
)

const detailCancelRefused = "EJBCA does not let the requester withdraw an approval request: an EJBCA administrator " +
	"must reject it, or it expires"

// CancelIssue refuses to cancel an issue or renewal that waits for an EJBCA
// approval.
func (*Provider) CancelIssue(_ context.Context, req *mdl.CertificateOperationCancelRequestDtoV3) error {
	return refuseCancel(issueFamily, req)
}

// CancelRegister refuses to cancel a registration that waits for an EJBCA
// approval.
func (*Provider) CancelRegister(_ context.Context, req *mdl.CertificateOperationCancelRequestDtoV3) error {
	return refuseCancel(registerFamily, req)
}

// CancelRevoke refuses to cancel a revocation that waits for an EJBCA
// approval.
func (*Provider) CancelRevoke(_ context.Context, req *mdl.CertificateOperationCancelRequestDtoV3) error {
	return refuseCancel(revokeFamily, req)
}

// refuseCancel refuses to cancel a request of f, without calling EJBCA: an
// unknown handle is not found.
func refuseCancel(f family, req *mdl.CertificateOperationCancelRequestDtoV3) error {
	if _, _, err := f.handle(req.Meta); err != nil {
		return err
	}
	return shared.Invalid("CANCEL_REFUSED", detailCancelRefused)
}
