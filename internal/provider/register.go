package provider

import (
	"context"
	"crypto/rand"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/passwd"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
)

var _ authority.RegisterAttributeProvider = (*Provider)(nil)

// RegisterAttributes answers the attributes set on the end entity at
// registration: those of issue.
func (p *Provider) RegisterAttributes(ctx context.Context, req *mdl.CertificateAttributeListRequestDtoV3) ([]mdl.BaseAttributeDto, error) {
	return p.IssueAttributes(ctx, req)
}

// Register creates or updates the EJBCA end entity of the structured request
// content's identity, status NEW with a new enrollment password, without
// enrolling. The answer's meta names the end entity, so a later issue
// enrolls for it. When EJBCA queues the write for approval, the answer is
// accepted and its meta also names the approval request.
func (p *Provider) Register(ctx context.Context, req *mdl.CertificateRegistrationRequestDtoV3) (*mdl.CertificateDataResponseDtoV3, bool, error) {
	if req.RequestContent == nil {
		return nil, false, request.Invalid("registration needs structured request content")
	}
	id, err := contentIdentity(ctx, req.RequestContent)
	if err != nil {
		return nil, false, err
	}
	ra, err := attr.ParseRAProfile(req.RaProfileAttributes)
	if err != nil {
		return nil, false, err
	}
	in, err := attr.ParseIssue(req.Attributes)
	if err != nil {
		return nil, false, err
	}
	a, clients, err := p.connect(req.AuthorityAttributes)
	if err != nil {
		return nil, false, err
	}
	defer clients.Close()
	user, found, err := p.newEndEntity(ctx, clients, ra, in, *id)
	if err != nil {
		return nil, false, err
	}
	user.Password = passwd.Password(p.cfg.EnrollmentPasswordKey, user.Username, rand.Text())
	if err := clients.SOAP.EditUser(ctx, user); err != nil {
		id, waiting := approvalRequest(err)
		if !waiting {
			return nil, false, editUserError(err, user.Username, !found)
		}
		resp := waitingResponse(attr.CertificateMeta(user.Username, ra), attr.ApprovalMeta(attr.OperationRegister, id))
		logWaiting(ctx, a, resp.Meta, "username", user.Username)
		return resp, true, nil
	}
	shared.LoggerFromContext(ctx).InfoContext(ctx, "end entity registered",
		"host", a.BaseURL.Host, "username", user.Username, "endEntityProfile", user.EndEntityProfileName,
		"certificateProfile", user.CertificateProfileName, "ca", user.CAName)
	resp := mdl.NewCertificateDataResponseDtoV3()
	resp.Meta = attr.CertificateMeta(user.Username, ra)
	return resp, false, nil
}
