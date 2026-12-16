package provider

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/passwd"
)

const (
	approvalID = 4711
	opFinalize = "finalize"
	testNonce  = "TESTNONCE"
)

var finalizePath = fmt.Sprintf("/ejbca/ejbca-rest-api/v1/certificate/%d/finalize", approvalID)

// statusEnv answers each SOAP operation, and the REST finalize of approvalID
// as opFinalize with finalizeStatus, from answers, falling back to a fully
// approved request, an empty findUser, a certificate revoked for key
// compromise and an empty finalize body.
func statusEnv(t *testing.T, finalizeStatus int, answers map[string]string) (*ejbcaEnv, *[]recorded) {
	t.Helper()
	all := map[string]string{
		"getRemainingNumberOfApprovals": remaining(0),
		"findUser":                      soapBody("findUser", ""),
		"checkRevokationStatus":         revocationStatus(1),
	}
	maps.Copy(all, answers)
	var calls []recorded
	e := startEJBCAHandler(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.URL.Path == finalizePath {
			calls = append(calls, recorded{op: opFinalize, raw: raw})
			w.WriteHeader(finalizeStatus)
			_, _ = io.WriteString(w, all[opFinalize])
			return
		}
		op := parseCall(t, raw).Op
		calls = append(calls, recorded{op: op, raw: raw})
		_, _ = io.WriteString(w, all[op])
	}), acceptOwnClientCA)
	return e, &calls
}

func remaining(n int) string {
	return soapBody("getRemainingNumberOfApprovals", "<return>"+strconv.Itoa(n)+"</return>")
}

func revocationStatus(reason int) string {
	return soapBody("checkRevokationStatus", "<return><reason>"+strconv.Itoa(reason)+"</reason></return>")
}

func finalized(der []byte) string {
	return `{"certificate":"` + base64.StdEncoding.EncodeToString(der) + `","response_format":"DER"}`
}

// enrollHandle is the meta of an enrollment of ee-alice waiting for approvalID.
func enrollHandle(op attr.Operation) []mdl.MetadataAttribute {
	meta := slices.Concat(attr.CertificateMeta("ee-alice", testRA), attr.ApprovalMeta(op, approvalID))
	if op == attr.OperationRegister {
		return meta
	}
	return append(meta, attr.EnrollmentMeta(testNonce)...)
}

// revokeHandle is the meta of a revocation waiting for approvalID.
func revokeHandle() []mdl.MetadataAttribute {
	return slices.Concat(attr.ApprovalMeta(attr.OperationRevoke, approvalID), attr.RevocationMeta("CN=issuing-ca", "7F3A0B"))
}

func statusRequest(e *ejbcaEnv, t *testing.T, meta []mdl.MetadataAttribute) *mdl.CertificateOperationStatusRequestDtoV3 {
	t.Helper()
	req := mdl.NewCertificateOperationStatusRequestDtoV3(e.attrs(t, e.serverCA), enrollRAProfile(attr.UsernameCN))
	req.Meta = meta
	return req
}

// noWrites are the EJBCA calls that change something; status makes none.
var noWrites = []string{"editUser", "pkcs10Request", "crmfRequest", "revokeCert", opFinalize}

func requireStatus(t *testing.T, resp *mdl.CertificateOperationStatusResponseDtoV3, err error,
	status mdl.CertificateOperationStatusV3) {
	t.Helper()
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, status, resp.Status)
}

func TestIssueStatus_Pending(t *testing.T) {
	for _, op := range []attr.Operation{attr.OperationIssue, attr.OperationRenew} {
		t.Run(string(op), func(t *testing.T) {
			e, calls := statusEnv(t, http.StatusCreated, map[string]string{"getRemainingNumberOfApprovals": remaining(1)})

			resp, err := enrollProvider(t).IssueStatus(context.Background(), statusRequest(e, t, enrollHandle(op)))
			requireStatus(t, resp, err, mdl.CERTIFICATEOPERATIONSTATUSV3_IN_PROGRESS)
			assert.Nil(t, resp.CertificateData)
			assert.Equal(t, []string{"getRemainingNumberOfApprovals"}, ops(*calls))
			assert.Equal(t, []string{strconv.Itoa(approvalID)}, parseCall(t, (*calls)[0].raw).Args)
		})
	}
}

// finalizePassword returns the password a finalize request carries.
func finalizePassword(t *testing.T, calls []recorded) string {
	t.Helper()
	var body map[string]string
	require.NoError(t, json.Unmarshal(find(t, calls, opFinalize).raw, &body))
	assert.Equal(t, map[string]string{"password": body["password"], "response_format": "DER"}, body)
	return body["password"]
}

func TestIssueStatus_Completed(t *testing.T) {
	leaf := issue(t, "alice", nil, false).cert.Raw
	e, calls := statusEnv(t, http.StatusCreated, map[string]string{opFinalize: finalized(leaf)})
	logs := captureLogs(t)

	resp, err := enrollProvider(t).IssueStatus(context.Background(), statusRequest(e, t, enrollHandle(attr.OperationRenew)))
	requireStatus(t, resp, err, mdl.CERTIFICATEOPERATIONSTATUSV3_COMPLETED)
	assert.Equal(t, base64.StdEncoding.EncodeToString(leaf), resp.GetCertificateData())
	assert.Equal(t, attr.CertificateMeta("ee-alice", testRA), resp.Meta)
	assert.Nil(t, resp.Reason)

	assert.Equal(t, []string{"getRemainingNumberOfApprovals", opFinalize}, ops(*calls))
	password := finalizePassword(t, *calls)
	assert.Equal(t, passwd.Password(enrollmentKey, "ee-alice", testNonce), password)
	assert.NotContains(t, logs.String(), password)
	assert.Contains(t, logs.String(), "approval request completed")
}

func TestIssueStatus_CompletedCVC(t *testing.T) {
	cert := cvcFixture(t, "terminal-00001.cvc-der")
	e, _ := statusEnv(t, http.StatusCreated, map[string]string{opFinalize: finalized(cert)})

	resp, err := enrollProvider(t).IssueStatus(context.Background(), statusRequest(e, t, enrollHandle(attr.OperationIssue)))
	requireStatus(t, resp, err, mdl.CERTIFICATEOPERATIONSTATUSV3_COMPLETED)
	assert.Equal(t, base64.StdEncoding.EncodeToString(cert), resp.GetCertificateData())
	assert.Equal(t, attr.CertificateMeta("ee-alice", testRA), resp.Meta)
}

func TestIssueStatus_FinalizeStillPending(t *testing.T) {
	e, calls := statusEnv(t, http.StatusAccepted, nil)

	resp, err := enrollProvider(t).IssueStatus(context.Background(), statusRequest(e, t, enrollHandle(attr.OperationIssue)))
	requireStatus(t, resp, err, mdl.CERTIFICATEOPERATIONSTATUSV3_IN_PROGRESS)
	assert.Equal(t, []string{"getRemainingNumberOfApprovals", opFinalize}, ops(*calls))
}

func TestIssueStatus_FinalizeRefused(t *testing.T) {
	for status, reason := range map[int]string{
		http.StatusBadRequest: "EJBCA approved the request but could not issue the certificate",
		http.StatusConflict:   "EJBCA approved the request but could not issue the certificate",
		http.StatusNotFound:   "The end entity no longer exists",
	} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			e, _ := statusEnv(t, status, map[string]string{opFinalize: `{"error_code":400,"error_message":"Internal Org Secret"}`})

			resp, err := enrollProvider(t).IssueStatus(context.Background(), statusRequest(e, t, enrollHandle(attr.OperationIssue)))
			requireStatus(t, resp, err, mdl.CERTIFICATEOPERATIONSTATUSV3_FAILED)
			assert.Equal(t, reason, resp.GetReason())
			assert.Nil(t, resp.CertificateData)
		})
	}

	for name, tc := range map[string]struct {
		status       int
		text, reason string
	}{
		"overwritten by a later request": {http.StatusForbidden, "Wrong username or password",
			"Another request changed the EJBCA end entity before this one was finished: submit the request again"},
		"disabled end entity": {http.StatusForbidden,
			"Got request with status INITIALIZED (20). Status NEW, FAILED or INPROCESS required: ee-alice.",
			"The status of the EJBCA end entity no longer allows enrollment: check the end entity in EJBCA"},
		"later request already finished": {http.StatusBadRequest, "Enrollment with Id '4711' has already been finalized",
			"EJBCA has already finished the enrollment of this end entity, for this request or a later one: check EJBCA for its certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := statusEnv(t, tc.status, map[string]string{opFinalize: `{"error_code":403,"error_message":"` + tc.text + `"}`})
			resp, err := enrollProvider(t).IssueStatus(context.Background(), statusRequest(e, t, enrollHandle(attr.OperationIssue)))
			requireStatus(t, resp, err, mdl.CERTIFICATEOPERATIONSTATUSV3_FAILED)
			assert.Equal(t, tc.reason, resp.GetReason())
			assert.Nil(t, resp.CertificateData)
		})
	}
	t.Run("proxy page stays an error", func(t *testing.T) {
		e, _ := statusEnv(t, http.StatusForbidden, map[string]string{opFinalize: "<html><body>Wrong username or password</body></html>"})
		resp, err := enrollProvider(t).IssueStatus(context.Background(), statusRequest(e, t, enrollHandle(attr.OperationIssue)))
		assert.Nil(t, resp)
		_ = requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	})

	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(strconv.Itoa(status)+" stays an error", func(t *testing.T) {
			e, _ := statusEnv(t, status, nil)
			resp, err := enrollProvider(t).IssueStatus(context.Background(), statusRequest(e, t, enrollHandle(attr.OperationIssue)))
			assert.Nil(t, resp)
			se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
			assert.Contains(t, se.Detail, attr.NameClientKeystore)
		})
	}
	t.Run("disabled protocol names it", func(t *testing.T) {
		page, err := os.ReadFile("../ejbca/rest/testdata/finalize-disabled-response.html")
		require.NoError(t, err)
		e, _ := statusEnv(t, http.StatusForbidden, map[string]string{opFinalize: string(page)})
		resp, err := enrollProvider(t).IssueStatus(context.Background(), statusRequest(e, t, enrollHandle(attr.OperationIssue)))
		assert.Nil(t, resp)
		se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
		assert.Contains(t, se.Detail, `"REST Certificate Management"`)
		assert.NotContains(t, se.Detail, "This service")
	})
	for _, status := range []int{http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusInternalServerError} {
		t.Run(strconv.Itoa(status)+" stays a retryable error", func(t *testing.T) {
			e, _ := statusEnv(t, status, nil)
			resp, err := enrollProvider(t).IssueStatus(context.Background(), statusRequest(e, t, enrollHandle(attr.OperationIssue)))
			assert.Nil(t, resp)
			_ = requireProblem(t, err, http.StatusBadGateway, "UPSTREAM_ERROR")
		})
	}
	t.Run("not a certificate stays an error", func(t *testing.T) {
		e, _ := statusEnv(t, http.StatusCreated, map[string]string{opFinalize: finalized([]byte("garbage"))})
		_, err := enrollProvider(t).IssueStatus(context.Background(), statusRequest(e, t, enrollHandle(attr.OperationIssue)))
		_ = requireProblem(t, err, http.StatusBadGateway, "UPSTREAM_ERROR")
	})
}

// muxRouter mounts the go-sdk handler on a ServeMux.
type muxRouter struct{ mux *http.ServeMux }

func (m muxRouter) Handle(method, pattern string, h http.HandlerFunc) {
	m.mux.Handle(method+" "+pattern, h)
}

// poll posts req to the status endpoint of family through the go-sdk handler
// and answers the HTTP status and the decoded response.
func poll(t *testing.T, p *Provider, family string, req *mdl.CertificateOperationStatusRequestDtoV3) (int,
	mdl.CertificateOperationStatusResponseDtoV3) {
	t.Helper()
	h, err := authority.NewHandler(p)
	require.NoError(t, err)
	mux := http.NewServeMux()
	h.Mount(muxRouter{mux})
	body, err := json.Marshal(req)
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, authority.DefaultBasePath+"/certificates/"+family+"/status",
		bytes.NewReader(body)))
	var resp mdl.CertificateOperationStatusResponseDtoV3
	if rec.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	}
	return rec.Code, resp
}

func TestStatus_RejectedOrExpiredEveryPoll(t *testing.T) {
	families := map[string][]mdl.MetadataAttribute{
		"issue":    enrollHandle(attr.OperationIssue),
		"register": enrollHandle(attr.OperationRegister),
		"revoke":   revokeHandle(),
	}
	for name, tc := range map[string]struct {
		answer string
		reason string
	}{
		"rejected":                       {remaining(-1), "An EJBCA administrator rejected the approval request"},
		"rejected (partitioned profile)": {remaining(-2), "An EJBCA administrator rejected the approval request"},
		"expired":                        {soapFault(t, "ApprovalRequestExpiredException"), "The EJBCA approval request has expired"},
		"unknown id":                     {soapFault(t, "ApprovalException"), "EJBCA no longer knows the approval request"},
	} {
		for family, meta := range families {
			t.Run(name+"/"+family, func(t *testing.T) {
				e, calls := statusEnv(t, http.StatusCreated, map[string]string{"getRemainingNumberOfApprovals": tc.answer})
				p := enrollProvider(t)

				for i := range 2 {
					code, resp := poll(t, p, family, statusRequest(e, t, meta))
					require.Equal(t, http.StatusOK, code, "poll %d", i+1)
					assert.Equal(t, mdl.CERTIFICATEOPERATIONSTATUSV3_FAILED, resp.Status, "poll %d", i+1)
					assert.Equal(t, tc.reason, resp.GetReason(), "poll %d", i+1)
					assert.Nil(t, resp.CertificateData)
				}
				assert.Equal(t, []string{"getRemainingNumberOfApprovals", "getRemainingNumberOfApprovals"}, ops(*calls))
				for _, op := range noWrites {
					assert.NotContains(t, ops(*calls), op)
				}
			})
		}
	}
}

// statusFunc is one of the three status operations.
type statusFunc func(*Provider, context.Context, *mdl.CertificateOperationStatusRequestDtoV3) (
	*mdl.CertificateOperationStatusResponseDtoV3, error)

var (
	issueStatus    statusFunc = (*Provider).IssueStatus
	registerStatus statusFunc = (*Provider).RegisterStatus
	revokeStatus   statusFunc = (*Provider).RevokeStatus
)

func TestStatus_UnexpectedRemainingIsError(t *testing.T) {
	e, calls := statusEnv(t, http.StatusCreated, map[string]string{"getRemainingNumberOfApprovals": remaining(-9)})

	resp, err := enrollProvider(t).IssueStatus(context.Background(), statusRequest(e, t, enrollHandle(attr.OperationIssue)))
	assert.Nil(t, resp)
	_ = requireProblem(t, err, http.StatusBadGateway, "UPSTREAM_ERROR")
	assert.Equal(t, []string{"getRemainingNumberOfApprovals"}, ops(*calls))
}

func TestStatus_TransportErrorIsError(t *testing.T) {
	for name, tc := range map[string]struct {
		status statusFunc
		meta   []mdl.MetadataAttribute
	}{
		"issue":    {issueStatus, enrollHandle(attr.OperationIssue)},
		"register": {registerStatus, enrollHandle(attr.OperationRegister)},
		"revoke":   {revokeStatus, revokeHandle()},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := statusEnv(t, http.StatusCreated, nil)
			req := statusRequest(e, t, tc.meta)
			e.srv.Close()

			resp, err := tc.status(enrollProvider(t), context.Background(), req)
			assert.Nil(t, resp)
			_ = requireProblem(t, err, http.StatusServiceUnavailable, "CONNECTION_FAILED")
		})
	}
}

func TestStatus_BadHandle(t *testing.T) {
	badID := slices.Concat(attr.CertificateMeta("ee-alice", testRA), attr.ApprovalMeta(attr.OperationIssue, 1))
	noNonce := slices.Concat(attr.CertificateMeta("ee-alice", testRA), attr.ApprovalMeta(attr.OperationIssue, approvalID))
	badID[len(badID)-1].MetadataAttributeV3.Content[0].StringAttributeContentV3.Data = "x"

	for name, tc := range map[string]struct {
		status statusFunc
		meta   []mdl.MetadataAttribute
	}{
		"issue: no meta":          {issueStatus, nil},
		"issue: certificate meta": {issueStatus, attr.CertificateMeta("ee-alice", testRA)},
		"issue: non-int id":       {issueStatus, badID},
		"issue: revoke handle":    {issueStatus, revokeHandle()},
		"issue: register handle":  {issueStatus, enrollHandle(attr.OperationRegister)},
		"issue: no username": {issueStatus, append(attr.ApprovalMeta(attr.OperationIssue, approvalID),
			attr.EnrollmentMeta(testNonce)...)},
		"issue: no nonce":          {issueStatus, noNonce},
		"register: no meta":        {registerStatus, nil},
		"register: issue handle":   {registerStatus, enrollHandle(attr.OperationIssue)},
		"register: no username":    {registerStatus, attr.ApprovalMeta(attr.OperationRegister, approvalID)},
		"revoke: no meta":          {revokeStatus, nil},
		"revoke: renew handle":     {revokeStatus, enrollHandle(attr.OperationRenew)},
		"revoke: no certificate":   {revokeStatus, attr.ApprovalMeta(attr.OperationRevoke, approvalID)},
		"revoke: no serial number": {revokeStatus, revokeHandle()[:3]},
	} {
		t.Run(name, func(t *testing.T) {
			e, calls := statusEnv(t, http.StatusCreated, nil)
			resp, err := tc.status(enrollProvider(t), context.Background(), statusRequest(e, t, tc.meta))
			assert.Nil(t, resp)
			_ = requireProblem(t, err, http.StatusNotFound, "OPERATION_NOT_FOUND")
			assert.Empty(t, *calls)
		})
	}
}

func TestRegisterStatus(t *testing.T) {
	t.Run("end entity present", func(t *testing.T) {
		e, calls := statusEnv(t, http.StatusCreated, map[string]string{"findUser": foundUser(t, existingUser)})

		resp, err := enrollProvider(t).RegisterStatus(context.Background(), statusRequest(e, t, enrollHandle(attr.OperationRegister)))
		requireStatus(t, resp, err, mdl.CERTIFICATEOPERATIONSTATUSV3_COMPLETED)
		assert.Equal(t, attr.CertificateMeta("ee-alice", testRA), resp.Meta)
		assert.Nil(t, resp.CertificateData)
		assert.Equal(t, []string{"getRemainingNumberOfApprovals", "findUser"}, ops(*calls))
		assert.Contains(t, string(find(t, *calls, "findUser").raw), "<matchvalue>ee-alice</matchvalue>")
	})
	t.Run("end entity absent", func(t *testing.T) {
		e, _ := statusEnv(t, http.StatusCreated, nil)

		resp, err := enrollProvider(t).RegisterStatus(context.Background(), statusRequest(e, t, enrollHandle(attr.OperationRegister)))
		requireStatus(t, resp, err, mdl.CERTIFICATEOPERATIONSTATUSV3_FAILED)
		assert.Equal(t, "EJBCA approved the registration but did not create the end entity", resp.GetReason())
	})
	t.Run("end entity under another profile", func(t *testing.T) {
		other := existingUser
		other.EndEntityProfileName = "Client EEP"
		e, _ := statusEnv(t, http.StatusCreated, map[string]string{"findUser": foundUser(t, other)})

		_, err := enrollProvider(t).RegisterStatus(context.Background(), statusRequest(e, t, enrollHandle(attr.OperationRegister)))
		se := requireProblem(t, err, http.StatusConflict, "RESOURCE_ALREADY_EXISTS")
		assert.Equal(t, conflictText, se.Detail)
	})
	t.Run("pending", func(t *testing.T) {
		e, calls := statusEnv(t, http.StatusCreated, map[string]string{"getRemainingNumberOfApprovals": remaining(2)})

		resp, err := enrollProvider(t).RegisterStatus(context.Background(), statusRequest(e, t, enrollHandle(attr.OperationRegister)))
		requireStatus(t, resp, err, mdl.CERTIFICATEOPERATIONSTATUSV3_IN_PROGRESS)
		assert.Equal(t, []string{"getRemainingNumberOfApprovals"}, ops(*calls))
	})
	t.Run("missing RA profile", func(t *testing.T) {
		e, calls := statusEnv(t, http.StatusCreated, nil)
		req := statusRequest(e, t, enrollHandle(attr.OperationRegister))
		req.RaProfileAttributes = nil

		_, err := enrollProvider(t).RegisterStatus(context.Background(), req)
		_ = requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
		assert.Empty(t, *calls)
	})
}

func TestRevokeStatus(t *testing.T) {
	for name, tc := range map[string]struct {
		answer string
		status mdl.CertificateOperationStatusV3
		reason string
	}{
		"revoked":     {revocationStatus(1), mdl.CERTIFICATEOPERATIONSTATUSV3_COMPLETED, ""},
		"not revoked": {revocationStatus(-1), mdl.CERTIFICATEOPERATIONSTATUSV3_FAILED, "EJBCA approved the revocation but did not revoke the certificate"},
		"unknown":     {soapBody("checkRevokationStatus", ""), mdl.CERTIFICATEOPERATIONSTATUSV3_FAILED, "EJBCA does not know the certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			e, calls := statusEnv(t, http.StatusCreated, map[string]string{"checkRevokationStatus": tc.answer})
			req := statusRequest(e, t, revokeHandle())
			req.RaProfileAttributes = nil // not needed to read a revocation

			resp, err := enrollProvider(t).RevokeStatus(context.Background(), req)
			requireStatus(t, resp, err, tc.status)
			assert.Equal(t, tc.reason, resp.GetReason())
			assert.Nil(t, resp.CertificateData)
			assert.Equal(t, []string{"getRemainingNumberOfApprovals", "checkRevokationStatus"}, ops(*calls))
			assert.Equal(t, []string{"CN=issuing-ca", "7F3A0B"}, parseCall(t, find(t, *calls, "checkRevokationStatus").raw).Args)
		})
	}
	t.Run("pending", func(t *testing.T) {
		e, calls := statusEnv(t, http.StatusCreated, map[string]string{"getRemainingNumberOfApprovals": remaining(1)})

		resp, err := enrollProvider(t).RevokeStatus(context.Background(), statusRequest(e, t, revokeHandle()))
		requireStatus(t, resp, err, mdl.CERTIFICATEOPERATIONSTATUSV3_IN_PROGRESS)
		assert.Equal(t, []string{"getRemainingNumberOfApprovals"}, ops(*calls), "no checkRevokationStatus call")
	})
	t.Run("refused stays an error", func(t *testing.T) {
		e, _ := statusEnv(t, http.StatusCreated, map[string]string{"checkRevokationStatus": authzFault})

		_, err := enrollProvider(t).RevokeStatus(context.Background(), statusRequest(e, t, revokeHandle()))
		_ = requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	})
}
