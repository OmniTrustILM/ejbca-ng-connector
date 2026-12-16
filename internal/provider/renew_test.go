package provider

import (
	"context"
	"encoding/base64"
	"net/http"
	"slices"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
)

// existingUser is the end entity of the certificate being renewed.
var existingUser = soap.UserData{
	Username: "ee-alice", SubjectDN: "CN=alice,O=Acme", SubjectAltName: "dNSName=old.example",
	Email: "alice@example.com", ExtendedInformation: []soap.ExtendedInformation{{Name: "1.2.3.4", Value: "blue"}},
	EndEntityProfileName: "Server EEP", CertificateProfileName: "ENDUSER", CAName: "Management CA",
	Status: 40, TokenType: soap.TokenUserGenerated, SendNotification: true,
}

func renewRequest(e *ejbcaEnv, t *testing.T, csr []byte) *mdl.CertificateRenewRequestDtoV3 {
	t.Helper()
	req := mdl.NewCertificateRenewRequestDtoV3(e.attrs(t, e.serverCA), enrollRAProfile(attr.UsernameRandom), "")
	req.SetRequest(base64.StdEncoding.EncodeToString(csr))
	req.Meta = attr.CertificateMeta("ee-alice", testRA)
	return req
}

func TestRenew_FromMeta(t *testing.T) {
	leaf := issue(t, "alice", nil, false).cert.Raw
	e, calls := enrollEnv(t, leaf, map[string]string{"findUser": foundUser(t, existingUser)})
	logs := captureLogs(t)

	csr := pkcs10(t, "renewed")
	resp, accepted, err := enrollProvider(t).Renew(context.Background(), renewRequest(e, t, csr))
	requireIssued(t, resp, accepted, err, leaf, "ee-alice")

	assert.Equal(t, []string{"findUser", "editUser", "pkcs10Request"}, ops(*calls))
	assert.Contains(t, string(find(t, *calls, "findUser").raw), "<matchvalue>ee-alice</matchvalue>")
	want := existingUser
	want.Status = soap.StatusNew
	want.Password = editedPassword(t, *calls)
	want.CertificateProfileName = "SERVER"
	want.ExtendedInformation = []soap.ExtendedInformation{{Name: "1.2.3.4", Value: "blue"}, csrEntry(csr)}
	assert.Equal(t, want, editedUser(t, *calls), "subject, SAN, email and extension data kept; certificate profile from the RA profile")
	assert.Equal(t, "ee-alice", parseCall(t, find(t, *calls, "pkcs10Request").raw).Args[0])

	assert.Contains(t, logs.String(), "certificate renewed")
	assert.NotContains(t, logs.String(), want.Password)
}

func TestRenew_EndEntityGone(t *testing.T) {
	e, calls := enrollEnv(t, nil, nil)

	_, _, err := enrollProvider(t).Renew(context.Background(), renewRequest(e, t, pkcs10(t, "alice")))
	se := requireProblem(t, err, http.StatusNotFound, "RESOURCE_NOT_FOUND")
	assert.Equal(t, "The EJBCA end entity of this certificate no longer exists", se.Detail)
	assert.Equal(t, []string{"findUser"}, ops(*calls))
}

func TestRenew_OtherProfile_Conflict(t *testing.T) {
	other := existingUser
	other.CAName = "Other CA"
	e, calls := enrollEnv(t, nil, map[string]string{"findUser": foundUser(t, other)})

	_, _, err := enrollProvider(t).Renew(context.Background(), renewRequest(e, t, pkcs10(t, "alice")))
	se := requireProblem(t, err, http.StatusConflict, "RESOURCE_ALREADY_EXISTS")
	assert.Equal(t, conflictText, se.Detail)
	assert.Equal(t, []string{"findUser"}, ops(*calls), "the other end entity is left untouched")
}

// TestRenew_EditRefused: the end entity was found, so a refused write is the
// client certificate's access rules only.
func TestRenew_EditRefused(t *testing.T) {
	e, _ := enrollEnv(t, nil, map[string]string{"findUser": foundUser(t, existingUser), "editUser": authzFault})

	_, _, err := enrollProvider(t).Renew(context.Background(), renewRequest(e, t, pkcs10(t, "renewed")))
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Contains(t, se.Detail, attr.NameClientKeystore)
	assert.NotContains(t, se.Detail, "username")
}

func TestRenew_EnrollFaultRefused(t *testing.T) {
	e, calls := enrollEnv(t, nil, map[string]string{
		"findUser":      foundUser(t, existingUser),
		"pkcs10Request": soapFault(t, "EjbcaException-CERTIFICATE_FOR_THIS_KEY_ALREADY_EXISTS_FOR_ANOTHER_USER"),
	})

	_, _, err := enrollProvider(t).Renew(context.Background(), renewRequest(e, t, pkcs10(t, "renewed")))
	se := requireProblem(t, err, http.StatusConflict, "RESOURCE_ALREADY_EXISTS")
	assert.NotContains(t, se.Detail, "EjbcaException")
	assert.Equal(t, []string{"findUser", "editUser", "pkcs10Request"}, ops(*calls))
}

func TestRenew_ConnectionRefused(t *testing.T) {
	e, calls := enrollEnv(t, nil, nil)
	req := renewRequest(e, t, pkcs10(t, "renewed"))
	req.AuthorityAttributes = nil

	_, _, err := enrollProvider(t).Renew(context.Background(), req)
	_ = requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Empty(t, *calls)
}

func TestRenew_NoRequestOrMeta(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*mdl.CertificateRenewRequestDtoV3)
		detail string
	}{
		"reuseKey without CSR": {func(r *mdl.CertificateRenewRequestDtoV3) {
			r.Request = nil
			r.SetReuseKey(true)
		}, "EJBCA needs a certificate request to renew"},
		"empty CSR": {func(r *mdl.CertificateRenewRequestDtoV3) { r.SetRequest(" ") },
			"EJBCA needs a certificate request to renew"},
		"no ejbcaUsername meta, bad existing certificate": {func(r *mdl.CertificateRenewRequestDtoV3) {
			r.Meta = r.Meta[1:]
			r.ExistingCertificate = "Zm9v"
		}, notX509},
		"empty ejbcaUsername meta, no existing certificate": {func(r *mdl.CertificateRenewRequestDtoV3) {
			r.Meta = attr.CertificateMeta("", testRA)
		}, "renewal needs the ejbcaUsername meta or the existing certificate"},
		"invalid content": {func(r *mdl.CertificateRenewRequestDtoV3) {
			r.RequestContent = &mdl.X509RequestContent{Subject: []mdl.RdnEntry{{Type: "PSEUDONYM", Value: "x"}}}
		}, "the request content subject contains the unsupported attribute PSEUDONYM"},
		"CVC with content": {func(r *mdl.CertificateRenewRequestDtoV3) {
			r.SetFormat(mdl.CERTIFICATEREQUESTFORMAT_CVC)
			r.RequestContent = &mdl.X509RequestContent{Subject: []mdl.RdnEntry{{Type: "CN", Value: "x"}}}
		}, "structured request content applies to X.509 requests only"},
		"CVC with unsupported content": {func(r *mdl.CertificateRenewRequestDtoV3) {
			r.SetFormat(mdl.CERTIFICATEREQUESTFORMAT_CVC)
			r.RequestContent = &mdl.X509RequestContent{Subject: []mdl.RdnEntry{{Type: "PSEUDONYM", Value: "x"}}}
		}, "structured request content applies to X.509 requests only"},
		"bad CSR": {func(r *mdl.CertificateRenewRequestDtoV3) { r.SetRequest("!!!") },
			"the certificate request is not valid base64"},
		"missing EEP": {func(r *mdl.CertificateRenewRequestDtoV3) { r.RaProfileAttributes = r.RaProfileAttributes[1:] },
			attr.NameEndEntityProfile + " must be provided"},
	} {
		t.Run(name, func(t *testing.T) {
			e, calls := enrollEnv(t, nil, nil)
			req := renewRequest(e, t, pkcs10(t, "alice"))
			tc.mutate(req)

			_, _, err := enrollProvider(t).Renew(context.Background(), req)
			se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
			assert.Equal(t, tc.detail, se.Detail)
			require.Empty(t, *calls)
		})
	}
}

func TestRenew_StructuredContent(t *testing.T) {
	leaf := issue(t, "alice", nil, false).cert.Raw
	e, calls := enrollEnv(t, leaf, map[string]string{"findUser": foundUser(t, existingUser)})
	csr := pkcs10(t, "renewed")
	req := renewRequest(e, t, csr)
	req.RequestContent = &mdl.X509RequestContent{
		Subject:         []mdl.RdnEntry{{Type: "CN", Value: "alice-new"}, {Type: "O", Value: "Acme Labs"}},
		SubjectAltNames: []mdl.GeneralNameEntry{{Type: mdl.GENERALNAMETYPE_DNS, Value: "new.example"}},
	}

	resp, accepted, err := enrollProvider(t).Renew(context.Background(), req)
	requireIssued(t, resp, accepted, err, leaf, "ee-alice")

	assert.Equal(t, []string{"getProfile", "findUser", "editUser", "pkcs10Request"}, ops(*calls))
	want := existingUser
	want.Status = soap.StatusNew
	want.Password = editedPassword(t, *calls)
	want.CertificateProfileName = "SERVER"
	want.SubjectDN = "CN=alice-new,O=Acme Labs"
	want.SubjectAltName = "dNSName=new.example"
	want.ExtendedInformation = []soap.ExtendedInformation{{Name: "1.2.3.4", Value: "blue"}, csrEntry(csr)}
	assert.Equal(t, want, editedUser(t, *calls), "subject and SAN from the content; email and extension data kept")
}

func TestRenew_RequestSubjectNotRead(t *testing.T) {
	leaf := issue(t, "alice", nil, false).cert.Raw
	e, calls := enrollEnv(t, leaf, map[string]string{"findUser": foundUser(t, existingUser)})

	resp, accepted, err := enrollProvider(t).Renew(context.Background(), renewRequest(e, t, pkcs10Unmapped(t)))
	requireIssued(t, resp, accepted, err, leaf, "ee-alice")
	assert.Equal(t, existingUser.SubjectDN, editedUser(t, *calls).SubjectDN)
}

func TestRenew_WithoutMetaIdentifiesFirst(t *testing.T) {
	ca := issue(t, "issuing-ca", nil, true)
	old := issue(t, "alice", ca, false).cert.Raw
	leaf := issue(t, "alice", ca, false).cert.Raw
	e, calls := enrollEnv(t, leaf, map[string]string{
		"findUser": foundUser(t, existingUser),
		opSearch:   searchAnswer(t, searchHit(old, "ee-alice", testRA)),
	})
	req := renewRequest(e, t, pkcs10(t, "renewed"))
	req.Meta = nil
	req.ExistingCertificate = base64.StdEncoding.EncodeToString(old)

	resp, accepted, err := enrollProvider(t).Renew(context.Background(), req)
	requireIssued(t, resp, accepted, err, leaf, "ee-alice")

	assert.Equal(t, []string{opSearch, "findUser", "editUser", "pkcs10Request"}, ops(*calls))
	assert.Contains(t, string(find(t, *calls, "findUser").raw), "<matchvalue>ee-alice</matchvalue>")
}

func TestRenew_WithoutMetaNotIdentified(t *testing.T) {
	e, calls := enrollEnv(t, nil, map[string]string{opSearch: searchAnswer(t)})
	req := renewRequest(e, t, pkcs10(t, "renewed"))
	req.Meta = nil
	req.ExistingCertificate = base64.StdEncoding.EncodeToString(issue(t, "alice", nil, false).cert.Raw)

	_, _, err := enrollProvider(t).Renew(context.Background(), req)
	_ = requireProblem(t, err, http.StatusNotFound, "CERTIFICATE_NOT_FOUND")
	assert.Equal(t, []string{opSearch, opSearch}, ops(*calls))
}

func TestRenew_WaitingForApproval(t *testing.T) {
	found := existingUser
	found.ExtendedInformation = []soap.ExtendedInformation{{Name: "1.2.3.4", Value: "blue"},
		{Name: soap.ExtCertificateRequest, Value: "b2xk"}}
	e, calls := enrollEnv(t, nil, map[string]string{
		"findUser": foundUser(t, found),
		"editUser": soapFault(t, "WaitingForApprovalException"),
	})
	csr := pkcs10(t, "renewed")
	logs := captureLogs(t)

	resp, accepted, err := enrollProvider(t).Renew(context.Background(), renewRequest(e, t, csr))
	requireWaiting(t, resp, accepted, err,
		slices.Concat(attr.CertificateMeta("ee-alice", testRA), attr.ApprovalMeta(attr.OperationRenew, waitingID),
			attr.EnrollmentMeta(enrollmentNonce(t, resp))))

	assert.Equal(t, []string{"findUser", "editUser"}, ops(*calls))
	assert.Equal(t, []soap.ExtendedInformation{{Name: "1.2.3.4", Value: "blue"}, csrEntry(csr)},
		editedUser(t, *calls).ExtendedInformation, "the old request is replaced")
	assert.Contains(t, logs.String(), "operation=renew")
}

func TestRenew_CRMFDropsKeptRequest(t *testing.T) {
	leaf := issue(t, "alice", nil, false).cert.Raw
	found := existingUser
	found.ExtendedInformation = []soap.ExtendedInformation{{Name: "1.2.3.4", Value: "blue"},
		{Name: soap.ExtCertificateRequest, Value: "b2xk"}}
	e, calls := enrollEnv(t, leaf, map[string]string{"findUser": foundUser(t, found)})
	req := renewRequest(e, t, crmf(t, "alice"))
	req.SetFormat(mdl.CERTIFICATEREQUESTFORMAT_CRMF)

	resp, accepted, err := enrollProvider(t).Renew(context.Background(), req)
	requireIssued(t, resp, accepted, err, leaf, "ee-alice")
	assert.Equal(t, []string{"findUser", "editUser", "crmfRequest"}, ops(*calls))
	assert.Equal(t, []soap.ExtendedInformation{{Name: "1.2.3.4", Value: "blue"}},
		editedUser(t, *calls).ExtendedInformation, "the old request is dropped and none is added")
}

func TestRenew_CVC(t *testing.T) {
	cert := cvcFixture(t, "terminal-00001.cvc-der")
	existing := existingUser
	existing.SubjectDN, existing.SubjectAltName, existing.Email = "CN=ILMTERM,C=SE", "", ""
	e, calls := enrollEnv(t, cert, map[string]string{"findUser": foundUser(t, existing)})
	der := cvcFixture(t, "request-authenticated-00004.cvreq")
	req := renewRequest(e, t, der)
	req.SetFormat(mdl.CERTIFICATEREQUESTFORMAT_CVC)

	resp, accepted, err := enrollProvider(t).Renew(context.Background(), req)
	requireIssuedType(t, resp, accepted, err, cert, "ee-alice", mdl.CERTIFICATETYPE_CVC)

	assert.Equal(t, []string{"findUser", "editUser", "cvcRequest"}, ops(*calls))
	password := editedPassword(t, *calls)
	want := existing
	want.Status = soap.StatusNew
	want.Password = password
	want.CertificateProfileName = "SERVER"
	want.ExtendedInformation = []soap.ExtendedInformation{{Name: "1.2.3.4", Value: "blue"}, csrEntry(der)}
	assert.Equal(t, want, editedUser(t, *calls), "the subject is kept")
	assert.Equal(t, []string{"ee-alice", password, base64.StdEncoding.EncodeToString(der)},
		parseCall(t, find(t, *calls, "cvcRequest").raw).Args, "the authenticated request goes to EJBCA whole")
}

func TestRenew_CVCWithoutMetaIdentifiesFirst(t *testing.T) {
	cert := cvcFixture(t, "terminal-00001.cvc-der")
	existing := existingUser
	existing.SubjectDN, existing.SubjectAltName, existing.Email = "CN=ILMTERM,C=SE", "", ""
	answers := holderAnswers(t, searchHit(cert, "ee-alice", testRA))
	answers["findUser"] = foundUser(t, existing)
	e, calls := enrollEnv(t, cert, answers)
	req := renewRequest(e, t, cvcFixture(t, "request-00001.cvreq"))
	req.SetFormat(mdl.CERTIFICATEREQUESTFORMAT_CVC)
	req.Meta = nil
	req.ExistingCertificate = base64.StdEncoding.EncodeToString(cert)

	resp, accepted, err := enrollProvider(t).Renew(context.Background(), req)
	requireIssuedType(t, resp, accepted, err, cert, "ee-alice", mdl.CERTIFICATETYPE_CVC)
	assert.Equal(t, []string{opSearch, "findUser", "editUser", "cvcRequest"}, ops(*calls))
}
