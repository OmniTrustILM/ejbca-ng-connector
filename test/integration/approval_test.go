//go:build integration

package integration

import (
	"crypto/x509/pkix"
	"net/http"
	"slices"
	"strconv"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
)

const (
	reasonRejected    = "An EJBCA administrator rejected the approval request"
	reasonAlreadyDone = "EJBCA has already finished the enrollment of this end entity, for this request or a later one: check EJBCA for its certificate"
	reasonChanged     = "Another request changed the EJBCA end entity before this one was finished: submit the request again"
)

// approvalFlow returns a flow through an RA profile on the approval
// certificate profile.
func approvalFlow(t *testing.T, prefix string) *flow {
	return newFlow(t, st.ejbca.CPApproval, st.ejbca.IssuingCA, prefix)
}

// pkcs10For returns a PKCS#10 request for cn in CZ.
func pkcs10For(t *testing.T, cn string) string {
	return pkcs10(t, csr{subject: pkix.Name{CommonName: cn, Country: []string{"CZ"}}})
}

// requestIssue issues a request on the approval profile and returns the meta
// of the accepted answer.
func requestIssue(t *testing.T, f *flow, cn string) []mdl.MetadataAttribute {
	t.Helper()
	resp := f.issue(f.signRequest(pkcs10For(t, cn), mdl.CERTIFICATEREQUESTFORMAT_PKCS10), http.StatusAccepted)
	if resp.CertificateData != nil {
		t.Fatal("an accepted issue answered a certificate")
	}
	if op := metaValue(t, resp.Meta, attr.NameMetaOperation); op != string(attr.OperationIssue) {
		t.Errorf("operation meta %q", op)
	}
	metaValue(t, resp.Meta, attr.NameMetaEjbcaUsername)
	return resp.Meta
}

// approvalID returns the approval request id of meta.
func approvalID(t *testing.T, meta []mdl.MetadataAttribute) int {
	t.Helper()
	id, err := strconv.Atoi(metaValue(t, meta, attr.NameMetaApprovalRequestID))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func requireStatus(t *testing.T, got mdl.CertificateOperationStatusResponseDtoV3, want mdl.CertificateOperationStatusV3, reason string) {
	t.Helper()
	if got.Status != want || got.GetReason() != reason {
		t.Fatalf("status %s (reason %q), want %s (reason %q)", got.Status, got.GetReason(), want, reason)
	}
}

func TestApproval_IssueApproved(t *testing.T) {
	f := approvalFlow(t, "it-appr-")
	cn := unique("appr")
	meta := requestIssue(t, f, cn)
	requireStatus(t, f.status("issue", meta), mdl.CERTIFICATEOPERATIONSTATUSV3_IN_PROGRESS, "")
	st.ejbca.approve(t, approvalID(t, meta))
	done := f.status("issue", meta)
	requireStatus(t, done, mdl.CERTIFICATEOPERATIONSTATUSV3_COMPLETED, "")
	if got := certificate(t, done.CertificateData).Subject.CommonName; got != cn {
		t.Errorf("approved certificate CN %q, want %q", got, cn)
	}
	if got := metaValue(t, done.Meta, attr.NameMetaEjbcaUsername); got != metaValue(t, meta, attr.NameMetaEjbcaUsername) {
		t.Errorf("completed meta names end entity %q", got)
	}
	// The request is finalized: a repeated status cannot issue again.
	requireStatus(t, f.status("issue", meta), mdl.CERTIFICATEOPERATIONSTATUSV3_FAILED, reasonAlreadyDone)
}

func TestApproval_IssueRejected(t *testing.T) {
	f := approvalFlow(t, "it-rej-")
	meta := requestIssue(t, f, unique("rej"))
	st.ejbca.reject(t, approvalID(t, meta))
	for range 2 {
		requireStatus(t, f.status("issue", meta), mdl.CERTIFICATEOPERATIONSTATUSV3_FAILED, reasonRejected)
	}
	if u := adminFindUser(t, metaValue(t, meta, attr.NameMetaEjbcaUsername)); u != nil {
		t.Errorf("a rejected request left end entity %+v", u)
	}
}

func TestApproval_SecondRequestWhileWaiting(t *testing.T) {
	e := st.ejbca
	cn := unique("it-wait")
	f := newCNFlow(t, e.CPApproval)
	requestIssue(t, f, cn)
	status, body := f.post(certificatesPath+"/issue", f.signRequest(pkcs10For(t, cn), mdl.CERTIFICATEREQUESTFORMAT_PKCS10))
	requireProblem(t, status, body, http.StatusConflict, "POLICY_VIOLATION", "already waiting")
}

// TestApproval_LaterWriteRefusesFinalize: a second approved request replaces
// the end entity of the first before the first is finished. The first must not
// get the certificate of the second, whichever is polled first.
func TestApproval_LaterWriteRefusesFinalize(t *testing.T) {
	e := st.ejbca
	approved := func(t *testing.T, f *flow, cn, org string) []mdl.MetadataAttribute {
		req := pkcs10(t, csr{subject: pkix.Name{CommonName: cn, Organization: []string{org}, Country: []string{"CZ"}}})
		meta := f.issue(f.signRequest(req, mdl.CERTIFICATEREQUESTFORMAT_PKCS10), http.StatusAccepted).Meta
		e.approve(t, approvalID(t, meta))
		return meta
	}
	requireSecond := func(t *testing.T, f *flow, meta []mdl.MetadataAttribute) {
		done := f.status("issue", meta)
		requireStatus(t, done, mdl.CERTIFICATEOPERATIONSTATUSV3_COMPLETED, "")
		if got := certificate(t, done.CertificateData).Subject.Organization; !slices.Equal(got, []string{"Second"}) {
			t.Errorf("second certificate organization %v", got)
		}
	}
	t.Run("first polled first", func(t *testing.T) {
		f, cn := newCNFlow(t, e.CPApproval), unique("it-later")
		first, second := approved(t, f, cn, "First"), approved(t, f, cn, "Second")
		requireStatus(t, f.status("issue", first), mdl.CERTIFICATEOPERATIONSTATUSV3_FAILED, reasonChanged)
		requireSecond(t, f, second)
	})
	t.Run("second finished first", func(t *testing.T) {
		f, cn := newCNFlow(t, e.CPApproval), unique("it-later")
		first, second := approved(t, f, cn, "First"), approved(t, f, cn, "Second")
		requireSecond(t, f, second)
		requireStatus(t, f.status("issue", first), mdl.CERTIFICATEOPERATIONSTATUSV3_FAILED, reasonAlreadyDone)
	})
}

func TestApproval_CRMFRefused(t *testing.T) {
	f := approvalFlow(t, "it-acrmf-")
	req := f.signRequest(crmfMessage(t, pkix.Name{CommonName: unique("acrmf"), Country: []string{"CZ"}}, false),
		mdl.CERTIFICATEREQUESTFORMAT_CRMF)
	status, body := f.post(certificatesPath+"/issue", req)
	requireProblem(t, status, body, http.StatusUnprocessableEntity, "POLICY_VIOLATION", "PKCS#10", "CVC")
}

func TestApproval_RevokeApproved(t *testing.T) {
	e := st.ejbca
	f := approvalFlow(t, "it-arev-")
	meta := requestIssue(t, f, unique("arev"))
	e.approve(t, approvalID(t, meta))
	done := f.status("issue", meta)
	requireStatus(t, done, mdl.CERTIFICATEOPERATIONSTATUSV3_COMPLETED, "")
	cert := certificate(t, done.CertificateData)

	status, body := f.revoke(cert.Raw, done.Meta)
	if status != http.StatusAccepted {
		t.Fatalf("revoke on the approval profile: HTTP %d, want 202: %s", status, body)
	}
	revokeMeta := decode[mdl.CertificateDataResponseDtoV3](t, body).Meta
	requireStatus(t, f.status("revoke", revokeMeta), mdl.CERTIFICATEOPERATIONSTATUSV3_IN_PROGRESS, "")
	e.approve(t, approvalID(t, revokeMeta))
	requireStatus(t, f.status("revoke", revokeMeta), mdl.CERTIFICATEOPERATIONSTATUSV3_COMPLETED, "")
	requireRevoked(t, issuingCADN, cert)
}

func TestApproval_Cancel(t *testing.T) {
	f := approvalFlow(t, "it-cancel-")
	meta := requestIssue(t, f, unique("cancel"))
	req := mdl.NewCertificateOperationCancelRequestDtoV3(f.auth, f.ra)
	req.Meta = meta
	status, body := f.post(certificatesPath+"/issue/cancel", req)
	requireProblem(t, status, body, http.StatusUnprocessableEntity, "CANCEL_REFUSED")
}

func TestApproval_FinalizeProtocolDisabled(t *testing.T) {
	e := st.ejbca
	f := approvalFlow(t, "it-proto1-")
	meta := requestIssue(t, f, unique("proto1"))
	e.setProtocol(t, protoRESTv1, false)
	t.Cleanup(func() { e.setProtocol(t, protoRESTv1, true) })
	e.approve(t, approvalID(t, meta))

	t.Run("status while disabled", func(t *testing.T) {
		req := mdl.NewCertificateOperationStatusRequestDtoV3(f.auth, f.ra)
		req.Meta = meta
		status, body := f.post(certificatesPath+"/issue/status", req)
		p := decode[problemBody](t, body)
		t.Logf("status with %q disabled: HTTP %d %s: %s", protoRESTv1, status, p.ErrorCode, p.Detail)
		requireProblem(t, status, body, http.StatusBadRequest, "INVALID_REQUEST", protoRESTv1)
	})

	e.setProtocol(t, protoRESTv1, true)
	requireStatus(t, f.status("issue", meta), mdl.CERTIFICATEOPERATIONSTATUSV3_COMPLETED, "")
}
