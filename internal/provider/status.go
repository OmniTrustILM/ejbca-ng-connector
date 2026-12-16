package provider

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"slices"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/rest"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/passwd"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/problem"
)

// Reasons of a failed operation. Each is fixed, so every poll of a finished
// request answers the same.
const (
	reasonRejected      = "An EJBCA administrator rejected the approval request"
	reasonExpired       = "The EJBCA approval request has expired"
	reasonUnknown       = "EJBCA no longer knows the approval request"
	reasonEndEntityGone = "The end entity no longer exists"
	reasonChanged       = "Another request changed the EJBCA end entity before this one was finished: submit the request again"
	reasonAlreadyDone   = "EJBCA has already finished the enrollment of this end entity, for this request or a later one: check EJBCA for its certificate"
	reasonStatus        = "The status of the EJBCA end entity no longer allows enrollment: check the end entity in EJBCA"
	reasonNotIssued     = "EJBCA approved the request but could not issue the certificate"
	reasonNotRegistered = "EJBCA approved the registration but did not create the end entity"
	reasonNotRevoked    = "EJBCA approved the revocation but did not revoke the certificate"
	reasonNoCertificate = "EJBCA does not know the certificate"
)

// detailFinalizeDisabled answers a finalize EJBCA refused because its protocol
// is disabled.
const detailFinalizeDisabled = "EJBCA refused to issue the approved certificate: enable the protocol " +
	"\"REST Certificate Management\" in EJBCA's System Configuration"

// The remaining approvals EJBCA answers for a rejected request: -2 when an
// approval profile partition rejected it.
const (
	approvalRejected          = -1
	approvalRejectedPartition = -2
)

// family is the operations a status or cancel endpoint tracks and the meta,
// besides the operation and the approval request id, its handle carries.
type family struct {
	ops   []attr.Operation
	names []string
}

var (
	issueFamily = family{[]attr.Operation{attr.OperationIssue, attr.OperationRenew},
		[]string{attr.NameMetaEjbcaUsername, attr.NameMetaEnrollmentNonce}}
	registerFamily = family{[]attr.Operation{attr.OperationRegister}, []string{attr.NameMetaEjbcaUsername}}
	revokeFamily   = family{[]attr.Operation{attr.OperationRevoke},
		[]string{attr.NameMetaIssuerDN, attr.NameMetaSerialNumber}}
)

// handle reads the approval request id and the family's meta values from
// meta. A handle that misses any, or of another family, is unknown.
func (f family) handle(meta []mdl.MetadataAttribute) (int, []string, error) {
	op, id, ok := attr.ParseApproval(meta)
	if !ok || !slices.Contains(f.ops, op) {
		return 0, nil, authority.ErrOperationNotFound
	}
	values := make([]string, len(f.names))
	for i, name := range f.names {
		if values[i], ok = attr.MetaValue(meta, name); !ok {
			return 0, nil, authority.ErrOperationNotFound
		}
	}
	return id, values, nil
}

// approvedFunc reports the state of an operation EJBCA approved.
type approvedFunc func(context.Context, *ejbca.Clients) (*mdl.CertificateOperationStatusResponseDtoV3, error)

// IssueStatus reports an issue or renewal that waits for an EJBCA approval.
// Once approved, EJBCA issues the certificate from the request kept in the
// end entity.
func (p *Provider) IssueStatus(ctx context.Context, req *mdl.CertificateOperationStatusRequestDtoV3) (*mdl.CertificateOperationStatusResponseDtoV3, error) {
	id, values, err := issueFamily.handle(req.Meta)
	if err != nil {
		return nil, err
	}
	ra, err := attr.ParseRAProfile(req.RaProfileAttributes)
	if err != nil {
		return nil, err
	}
	username, nonce := values[0], values[1]
	return p.approvalStatus(ctx, req, id, func(ctx context.Context, clients *ejbca.Clients) (*mdl.CertificateOperationStatusResponseDtoV3, error) {
		der, pending, err := clients.REST.Finalize(ctx, id, passwd.Password(p.cfg.EnrollmentPasswordKey, username, nonce))
		var status *rest.StatusError
		switch {
		case errors.As(err, &status) && status.ServiceDisabled:
			return nil, problem.Invalid(detailFinalizeDisabled)
		case errors.As(err, &status) && finalizeFailure(status) != "":
			return failed(finalizeFailure(status)), nil
		case err != nil:
			return nil, problem.FromEJBCA(err)
		case pending:
			return mdl.NewCertificateOperationStatusResponseDtoV3(mdl.CERTIFICATEOPERATIONSTATUSV3_IN_PROGRESS), nil
		}
		resp := completed(attr.CertificateMeta(username, ra))
		resp.SetCertificateData(base64.StdEncoding.EncodeToString(der))
		return resp, nil
	})
}

// finalizeFailure returns the reason of a finalize that was refused for good.
// It is empty for other credential refusals, timeouts, throttling and server
// errors, which stay errors that are retried.
func finalizeFailure(err *rest.StatusError) string {
	switch err.Refusal {
	case rest.RefusalPassword:
		return reasonChanged
	case rest.RefusalStatus:
		return reasonStatus
	case rest.RefusalFinalized:
		return reasonAlreadyDone
	}
	switch err.Status {
	case http.StatusNotFound:
		return reasonEndEntityGone
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusRequestTimeout, http.StatusTooManyRequests:
		return ""
	}
	if err.Status < http.StatusInternalServerError {
		return reasonNotIssued
	}
	return ""
}

// RegisterStatus reports a registration that waits for an EJBCA approval.
// Once approved, the end entity must exist under the RA profile's end entity
// profile and CA.
func (p *Provider) RegisterStatus(ctx context.Context, req *mdl.CertificateOperationStatusRequestDtoV3) (*mdl.CertificateOperationStatusResponseDtoV3, error) {
	id, values, err := registerFamily.handle(req.Meta)
	if err != nil {
		return nil, err
	}
	ra, err := attr.ParseRAProfile(req.RaProfileAttributes)
	if err != nil {
		return nil, err
	}
	username := values[0]
	return p.approvalStatus(ctx, req, id, func(ctx context.Context, clients *ejbca.Clients) (*mdl.CertificateOperationStatusResponseDtoV3, error) {
		user, err := findEndEntity(ctx, clients, username, ra)
		switch {
		case err != nil:
			return nil, err
		case user == nil:
			return failed(reasonNotRegistered), nil
		}
		return completed(attr.CertificateMeta(username, ra)), nil
	})
}

// RevokeStatus reports a revocation that waits for an EJBCA approval. Once
// approved, EJBCA must have revoked the certificate.
func (p *Provider) RevokeStatus(ctx context.Context, req *mdl.CertificateOperationStatusRequestDtoV3) (*mdl.CertificateOperationStatusResponseDtoV3, error) {
	id, values, err := revokeFamily.handle(req.Meta)
	if err != nil {
		return nil, err
	}
	issuer, serial := values[0], values[1]
	return p.approvalStatus(ctx, req, id, func(ctx context.Context, clients *ejbca.Clients) (*mdl.CertificateOperationStatusResponseDtoV3, error) {
		status, err := clients.SOAP.RevocationStatus(ctx, issuer, serial)
		switch {
		case err != nil:
			return nil, problem.FromEJBCA(err)
		case status == nil:
			return failed(reasonNoCertificate), nil
		case status.Reason == soap.NotRevoked:
			return failed(reasonNotRevoked), nil
		}
		return completed(nil), nil
	})
}

// approvalStatus asks EJBCA how far the approval request id is and, once it
// is fully approved, reports the operation as approved says. A rejected,
// expired or forgotten request has failed; EJBCA is never asked to carry out
// the operation again. Transport errors and unexpected answers, such as
// another negative count, stay errors.
func (p *Provider) approvalStatus(ctx context.Context, req *mdl.CertificateOperationStatusRequestDtoV3, id int,
	approved approvedFunc) (*mdl.CertificateOperationStatusResponseDtoV3, error) {
	a, clients, err := p.connect(req.AuthorityAttributes)
	if err != nil {
		return nil, err
	}
	defer clients.Close()
	var resp *mdl.CertificateOperationStatusResponseDtoV3
	remaining, err := clients.SOAP.RemainingApprovals(ctx, id)
	switch {
	case errors.Is(err, soap.ErrApprovalExpired):
		resp = failed(reasonExpired)
	case errors.Is(err, soap.ErrApprovalExists):
		resp = failed(reasonUnknown)
	case err != nil:
		return nil, problem.FromEJBCA(err)
	case remaining > 0:
		resp = mdl.NewCertificateOperationStatusResponseDtoV3(mdl.CERTIFICATEOPERATIONSTATUSV3_IN_PROGRESS)
	case remaining == approvalRejected || remaining == approvalRejectedPartition:
		resp = failed(reasonRejected)
	case remaining < 0:
		return nil, problem.FromEJBCA(soap.ErrUnknown)
	default:
		if resp, err = approved(ctx, clients); err != nil {
			return nil, err
		}
	}
	op, _, _ := attr.ParseApproval(req.Meta)
	log, level := shared.LoggerFromContext(ctx), slog.LevelInfo
	if resp.Status == mdl.CERTIFICATEOPERATIONSTATUSV3_IN_PROGRESS {
		level = slog.LevelDebug
	}
	log.Log(ctx, level, "approval request "+string(resp.Status), "host", a.BaseURL.Host, "operation", op,
		"approvalRequestId", id, "remainingApprovals", remaining, "reason", resp.GetReason())
	return resp, nil
}

func failed(reason string) *mdl.CertificateOperationStatusResponseDtoV3 {
	resp := mdl.NewCertificateOperationStatusResponseDtoV3(mdl.CERTIFICATEOPERATIONSTATUSV3_FAILED)
	resp.SetReason(reason)
	return resp
}

func completed(meta []mdl.MetadataAttribute) *mdl.CertificateOperationStatusResponseDtoV3 {
	resp := mdl.NewCertificateOperationStatusResponseDtoV3(mdl.CERTIFICATEOPERATIONSTATUSV3_COMPLETED)
	resp.Meta = meta
	return resp
}
