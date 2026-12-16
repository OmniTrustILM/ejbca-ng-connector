package provider

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr/attrtest"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/passwd"
)

const (
	enrollmentKey = "enrollment-key"
	conflictText  = "An EJBCA end entity with the derived username already exists under another end entity " +
		"profile or CA: change the username method, prefix or postfix of the RA profile"
)

// testRA is the RA profile enrollRAProfile describes.
var testRA = attr.RAProfile{
	EEP: attr.NameID{ID: 5, Name: "Server EEP"},
	CP:  attr.NameID{ID: 9, Name: "SERVER"},
	CA:  attr.NameID{ID: -1688117755, Name: "Management CA"},
}

// recorded is one SOAP request the fake EJBCA received.
type recorded struct {
	op  string
	raw []byte
}

// opSearch records a REST certificate search among the SOAP operations.
const opSearch = "search"

// enrollEnv answers each SOAP operation, and the REST certificate search as
// opSearch, from answers, falling back to the eep-basic end entity profile,
// an empty findUser, a successful editUser and revokeCert, leaf for the
// PKCS#10, CRMF and CVC enrollment calls and an empty search.
func enrollEnv(t *testing.T, leaf []byte, answers map[string]string) (*ejbcaEnv, *[]recorded) {
	t.Helper()
	issued := `<return><data>` + double(leaf) + `</data></return>`
	all := map[string]string{
		"getProfile":    getProfileAnswer(t, "eep-basic.xml"),
		"findUser":      soapBody("findUser", ""),
		"editUser":      soapBody("editUser", ""),
		"pkcs10Request": soapBody("pkcs10Request", issued),
		"crmfRequest":   soapBody("crmfRequest", issued),
		"cvcRequest":    soapBody("cvcRequest", entry(leaf)),
		"revokeCert":    soapBody("revokeCert", ""),
		opSearch:        `{"certificates":[]}`,
	}
	for op, body := range answers {
		all[op] = body
	}
	var calls []recorded
	e := startFakeEJBCA(t, all, func(op string, _ []string, raw []byte) {
		calls = append(calls, recorded{op: op, raw: raw})
	})
	return e, &calls
}

// startFakeEJBCA answers each SOAP operation, and the REST certificate search
// as opSearch, from answers, and reports every request to record. An answer
// keyed by the operation and its first argument, space separated, comes before
// one keyed by the operation alone. The argument of a search is its
// current_page.
func startFakeEJBCA(t *testing.T, answers map[string]string, record func(op string, args []string, raw []byte)) *ejbcaEnv {
	t.Helper()
	return startEJBCAHandler(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		op, args := opSearch, []string{searchPage(t, raw)}
		if r.URL.Path != "/ejbca/ejbca-rest-api/v2/certificate/search" {
			c := parseCall(t, raw)
			op, args = c.Op, c.Args
		}
		record(op, args, raw)
		answer, ok := "", false
		if len(args) > 0 {
			answer, ok = answers[op+" "+args[0]]
		}
		if !ok {
			answer = answers[op]
		}
		_, _ = io.WriteString(w, answer)
	}), acceptOwnClientCA)
}

// searchPage returns the current_page of a REST search request, or an empty
// string for a request that is not one.
func searchPage(t *testing.T, raw []byte) string {
	t.Helper()
	var req struct {
		Pagination *struct {
			CurrentPage int `json:"current_page"`
		} `json:"pagination"`
	}
	if json.Unmarshal(raw, &req) != nil || req.Pagination == nil {
		return ""
	}
	return strconv.Itoa(req.Pagination.CurrentPage)
}

func ops(calls []recorded) []string {
	out := []string{}
	for _, c := range calls {
		out = append(out, c.op)
	}
	return out
}

// find returns the recorded request of op.
func find(t *testing.T, calls []recorded, op string) recorded {
	t.Helper()
	for _, c := range calls {
		if c.op == op {
			return c
		}
	}
	t.Fatalf("no %s call", op)
	return recorded{}
}

// editedUser decodes the end entity an editUser request carries.
func editedUser(t *testing.T, calls []recorded) soap.UserData {
	t.Helper()
	var env struct {
		Body struct {
			Op struct {
				User soap.UserData `xml:"arg0"`
			} `xml:",any"`
		} `xml:"Body"`
	}
	require.NoError(t, xml.Unmarshal(find(t, calls, "editUser").raw, &env))
	return env.Body.Op.User
}

// editedPassword returns the enrollment password an editUser request carries.
func editedPassword(t *testing.T, calls []recorded) string {
	t.Helper()
	password := editedUser(t, calls).Password
	require.Regexp(t, `^[0-9a-f]{32}$`, password)
	return password
}

// foundUser is a findUser answer holding u.
func foundUser(t *testing.T, u soap.UserData) string {
	t.Helper()
	b, err := xml.Marshal(struct {
		XMLName xml.Name `xml:"return"`
		soap.UserData
	}{UserData: u})
	require.NoError(t, err)
	return soapBody("findUser", string(b))
}

func soapFault(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../ejbca/soap/testdata/fault-" + name + ".xml")
	require.NoError(t, err)
	return string(b)
}

func enrollRAProfile(method attr.UsernameMethod) []mdl.RequestAttribute {
	return []mdl.RequestAttribute{
		attrtest.Object(attr.NameEndEntityProfile, testRA.EEP.ID, testRA.EEP.Name),
		attrtest.Object(attr.NameCertificateProfile, testRA.CP.ID, testRA.CP.Name),
		attrtest.Object(attr.NameCertificationAuthority, testRA.CA.ID, testRA.CA.Name),
		attrtest.String(attr.NameUsernameGenMethod, string(method)),
		attrtest.String(attr.NameUsernamePrefix, "ee-"),
		attrtest.Bool(attr.NameSendNotifications, true),
	}
}

func pkcs10(t *testing.T, cn string) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: cn, Organization: []string{"Acme"}},
		DNSNames: []string{"a.example"},
	}, issue(t, "key", nil, false).key)
	require.NoError(t, err)
	return der
}

// crmf builds a CertReqMessages whose only template field is the subject.
func crmf(t *testing.T, cn string) []byte {
	t.Helper()
	name, err := asn1.Marshal(pkix.Name{CommonName: cn}.ToRDNSequence())
	require.NoError(t, err)
	type certTemplate struct{ Subject asn1.RawValue }
	type certRequest struct {
		ID       int
		Template certTemplate
	}
	type certReqMsg struct{ CertReq certRequest }
	der, err := asn1.Marshal([]certReqMsg{{CertReq: certRequest{Template: certTemplate{
		Subject: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 5, IsCompound: true, Bytes: name},
	}}}})
	require.NoError(t, err)
	return der
}

func signRequest(e *ejbcaEnv, t *testing.T, csr []byte) *mdl.CertificateSignRequestDtoV3 {
	t.Helper()
	return mdl.NewCertificateSignRequestDtoV3(e.attrs(t, e.serverCA), enrollRAProfile(attr.UsernameCN),
		base64.StdEncoding.EncodeToString(csr))
}

func enrollProvider(t *testing.T) *Provider {
	t.Helper()
	p := newProvider(t)
	p.cfg.EnrollmentPasswordKey = enrollmentKey
	return p
}

// requireIssued checks the certificate response of a synchronous X.509 enrollment.
func requireIssued(t *testing.T, resp *mdl.CertificateDataResponseDtoV3, accepted bool, err error, leaf []byte, username string) {
	t.Helper()
	requireIssuedType(t, resp, accepted, err, leaf, username, mdl.CERTIFICATETYPE_X_509)
}

// requireIssuedType checks the certificate response of a synchronous enrollment.
func requireIssuedType(t *testing.T, resp *mdl.CertificateDataResponseDtoV3, accepted bool, err error, cert []byte,
	username string, certType mdl.CertificateType) {
	t.Helper()
	require.NoError(t, err)
	assert.False(t, accepted)
	assert.Equal(t, base64.StdEncoding.EncodeToString(cert), resp.GetCertificateData())
	assert.Equal(t, certType, resp.GetCertificateType())
	assert.Equal(t, attr.CertificateMeta(username, testRA), resp.Meta)
}

func TestIssue_PKCS10(t *testing.T) {
	leaf := issue(t, "alice", nil, false).cert.Raw
	e, calls := enrollEnv(t, leaf, nil)
	csr := pkcs10(t, "alice")
	req := signRequest(e, t, csr)
	req.Format = nil // an absent format is PKCS#10

	resp, accepted, err := enrollProvider(t).Issue(context.Background(), req)
	requireIssued(t, resp, accepted, err, leaf, "ee-alice")

	assert.Equal(t, []string{"getProfile", "findUser", "editUser", "pkcs10Request"}, ops(*calls))
	assert.Contains(t, string(find(t, *calls, "findUser").raw), "<matchvalue>ee-alice</matchvalue>")
	password := editedPassword(t, *calls)
	assert.Equal(t, soap.UserData{
		Username: "ee-alice", Password: password,
		SubjectDN: "CN=alice,O=Acme", SubjectAltName: "dNSName=a.example",
		EndEntityProfileName: "Server EEP", CertificateProfileName: "SERVER", CAName: "Management CA",
		Status: soap.StatusNew, TokenType: soap.TokenUserGenerated, SendNotification: true,
		ExtendedInformation: []soap.ExtendedInformation{csrEntry(csr)},
	}, editedUser(t, *calls))
	assert.Equal(t, []string{"ee-alice", password, base64.StdEncoding.EncodeToString(csr), "CERTIFICATE"},
		parseCall(t, find(t, *calls, "pkcs10Request").raw).Args)
}

func TestIssue_CRMF(t *testing.T) {
	leaf := issue(t, "crmf-user", nil, false).cert.Raw
	e, calls := enrollEnv(t, leaf, nil)
	req := signRequest(e, t, crmf(t, "crmf-user"))
	req.SetFormat(mdl.CERTIFICATEREQUESTFORMAT_CRMF)

	resp, accepted, err := enrollProvider(t).Issue(context.Background(), req)
	requireIssued(t, resp, accepted, err, leaf, "ee-crmf-user")

	assert.Equal(t, []string{"getProfile", "findUser", "editUser", "crmfRequest"}, ops(*calls))
	u := editedUser(t, *calls)
	assert.Equal(t, "CN=crmf-user", u.SubjectDN)
	assert.Empty(t, u.SubjectAltName)
	assert.Empty(t, u.ExtendedInformation, "a CRMF request is not kept in the end entity")
}

// csrEntry is the extended information entry that keeps der in the end entity.
func csrEntry(der []byte) soap.ExtendedInformation {
	return soap.ExtendedInformation{Name: soap.ExtCertificateRequest, Value: base64.StdEncoding.EncodeToString(der)}
}

func TestIssue_CSRInEndEntity(t *testing.T) {
	leaf := issue(t, "alice", nil, false).cert.Raw
	e, calls := enrollEnv(t, leaf, nil)
	csr := pkcs10(t, "alice")
	req := signRequest(e, t, csr)
	req.Attributes = []mdl.RequestAttribute{
		attrtest.String(attr.NameEmail, "alice@example.com"),
		attrtest.Text(attr.NameExtensionData, "1.2.3.4=blue\n1.2.3.5=green"),
	}

	_, _, err := enrollProvider(t).Issue(context.Background(), req)
	require.NoError(t, err)
	u := editedUser(t, *calls)
	assert.Equal(t, "alice@example.com", u.Email)
	assert.Equal(t, []soap.ExtendedInformation{{Name: "1.2.3.4", Value: "blue"}, {Name: "1.2.3.5", Value: "green"},
		csrEntry(csr)}, u.ExtendedInformation)
}

func TestIssue_ExistingEndEntitySameProfile(t *testing.T) {
	leaf := issue(t, "alice", nil, false).cert.Raw
	e, calls := enrollEnv(t, leaf, map[string]string{"findUser": foundUser(t, soap.UserData{
		Username: "ee-alice", SubjectDN: "CN=alice,O=Old", EndEntityProfileName: "Server EEP",
		CertificateProfileName: "ENDUSER", CAName: "Management CA", Status: 40, TokenType: soap.TokenUserGenerated,
	})})

	resp, accepted, err := enrollProvider(t).Issue(context.Background(), signRequest(e, t, pkcs10(t, "alice")))
	requireIssued(t, resp, accepted, err, leaf, "ee-alice")

	assert.Equal(t, []string{"getProfile", "findUser", "editUser", "pkcs10Request"}, ops(*calls))
	u := editedUser(t, *calls)
	assert.Equal(t, soap.StatusNew, u.Status)
	assert.Equal(t, "CN=alice,O=Acme", u.SubjectDN)
	assert.Equal(t, "SERVER", u.CertificateProfileName)
}

func TestIssue_ExistingEndEntityOtherProfile_Conflict(t *testing.T) {
	for name, existing := range map[string]soap.UserData{
		"other end entity profile": {Username: "ee-alice", EndEntityProfileName: "Client EEP", CAName: "Management CA"},
		"other CA":                 {Username: "ee-alice", EndEntityProfileName: "Server EEP", CAName: "Other CA"},
	} {
		t.Run(name, func(t *testing.T) {
			e, calls := enrollEnv(t, nil, map[string]string{"findUser": foundUser(t, existing)})

			_, _, err := enrollProvider(t).Issue(context.Background(), signRequest(e, t, pkcs10(t, "alice")))
			se := requireProblem(t, err, http.StatusConflict, "RESOURCE_ALREADY_EXISTS")
			assert.Equal(t, conflictText, se.Detail)
			assert.Equal(t, []string{"getProfile", "findUser"}, ops(*calls), "the other end entity is left untouched")
		})
	}
}

// waitingID is the approval request id of the WaitingForApprovalException fault.
const waitingID = 198271199

// requireWaiting checks the answer of a request EJBCA queued for approval.
func requireWaiting(t *testing.T, resp *mdl.CertificateDataResponseDtoV3, accepted bool, err error,
	meta []mdl.MetadataAttribute) {
	t.Helper()
	require.NoError(t, err)
	assert.True(t, accepted)
	require.NotNil(t, resp)
	assert.Nil(t, resp.CertificateData)
	assert.Equal(t, meta, resp.Meta)
}

// enrollmentNonce returns the nonce the metadata of a waiting enrollment carries.
func enrollmentNonce(t *testing.T, resp *mdl.CertificateDataResponseDtoV3) string {
	t.Helper()
	require.NotNil(t, resp)
	nonce, ok := attr.MetaValue(resp.Meta, attr.NameMetaEnrollmentNonce)
	require.True(t, ok)
	return nonce
}

func TestIssue_WaitingForApproval(t *testing.T) {
	for _, tc := range []struct {
		format   mdl.CertificateRequestFormat
		der      []byte
		username string
	}{
		{mdl.CERTIFICATEREQUESTFORMAT_PKCS10, pkcs10(t, "alice"), "ee-alice"},
		{mdl.CERTIFICATEREQUESTFORMAT_CVC, cvcFixture(t, "request-00001.cvreq"), "ee-ILMTERM"},
	} {
		t.Run(string(tc.format), func(t *testing.T) {
			e, calls := enrollEnv(t, nil, map[string]string{"editUser": soapFault(t, "WaitingForApprovalException")})
			req := signRequest(e, t, tc.der)
			req.SetFormat(tc.format)
			logs := captureLogs(t)

			resp, accepted, err := enrollProvider(t).Issue(context.Background(), req)
			requireWaiting(t, resp, accepted, err,
				slices.Concat(attr.CertificateMeta(tc.username, testRA), attr.ApprovalMeta(attr.OperationIssue, waitingID),
					attr.EnrollmentMeta(enrollmentNonce(t, resp))))

			assert.Equal(t, []string{"getProfile", "findUser", "editUser"}, ops(*calls), "nothing is enrolled")
			assert.Equal(t, []soap.ExtendedInformation{csrEntry(tc.der)}, editedUser(t, *calls).ExtendedInformation)
			password := editedPassword(t, *calls)
			assert.Equal(t, passwd.Password(enrollmentKey, tc.username, enrollmentNonce(t, resp)), password)
			assert.NotContains(t, logs.String(), password)
			assert.Contains(t, logs.String(), "level=INFO msg=\"waiting for EJBCA approval\" host="+
				e.srv.Listener.Addr().String()+" operation=issue approvalRequestId=198271199 username="+tc.username+
				" format="+string(tc.format)+"\n")
		})
	}
}

func TestIssue_CRMFUnderApproval_Refused(t *testing.T) {
	e, calls := enrollEnv(t, nil, map[string]string{"editUser": soapFault(t, "WaitingForApprovalException")})
	req := signRequest(e, t, crmf(t, "crmf-user"))
	req.SetFormat(mdl.CERTIFICATEREQUESTFORMAT_CRMF)

	_, _, err := enrollProvider(t).Issue(context.Background(), req)
	se := requireProblem(t, err, http.StatusUnprocessableEntity, "POLICY_VIOLATION")
	assert.Equal(t, "EJBCA needs an approval for this end entity, and approvals are supported only for PKCS#10 "+
		"and CVC requests: EJBCA has queued an approval request for the end entity, which an EJBCA administrator must "+
		"reject (or which must expire) before the request is submitted again as PKCS#10", se.Detail)
	assert.Equal(t, []string{"getProfile", "findUser", "editUser"}, ops(*calls))
	assert.Empty(t, editedUser(t, *calls).ExtendedInformation, "no CERTIFICATE_REQUEST entry is sent")
}

func TestIssue_ApprovalAlreadyExists(t *testing.T) {
	e, calls := enrollEnv(t, nil, map[string]string{"editUser": soapFault(t, "ApprovalException")})

	_, _, err := enrollProvider(t).Issue(context.Background(), signRequest(e, t, pkcs10(t, "alice")))
	se := requireProblem(t, err, http.StatusConflict, "POLICY_VIOLATION")
	assert.Equal(t, "An EJBCA approval request for this change is already waiting for a decision", se.Detail)
	assert.Equal(t, []string{"getProfile", "findUser", "editUser"}, ops(*calls))
}

func TestIssue_UniquenessRefused_Conflict(t *testing.T) {
	for name, want := range map[string]string{
		"EjbcaException-CERTIFICATE_WITH_THIS_SUBJECTDN_ALREADY_EXISTS_FOR_ANOTHER_USER": "The CA requires a unique subject DN and another end entity already holds a certificate with this subject DN",
		"EjbcaException-CERTIFICATE_FOR_THIS_KEY_ALREADY_EXISTS_FOR_ANOTHER_USER":        "The CA requires unique public keys and another end entity already holds a certificate for this key: use a new key pair",
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := enrollEnv(t, nil, map[string]string{"pkcs10Request": soapFault(t, name)})

			_, _, err := enrollProvider(t).Issue(context.Background(), signRequest(e, t, pkcs10(t, "alice")))
			se := requireProblem(t, err, http.StatusConflict, "RESOURCE_ALREADY_EXISTS")
			assert.Equal(t, want, se.Detail)
		})
	}
}

func TestIssue_FindUserRefused(t *testing.T) {
	e, calls := enrollEnv(t, nil, map[string]string{"findUser": authzFault})

	_, _, err := enrollProvider(t).Issue(context.Background(), signRequest(e, t, pkcs10(t, "alice")))
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Contains(t, se.Detail, attr.NameClientKeystore)
	assert.Equal(t, []string{"getProfile", "findUser"}, ops(*calls))
}

// TestIssue_NewEndEntityEditRefused: findUser found no end entity, so a
// refused write may also be one EJBCA hides from the client certificate.
func TestIssue_NewEndEntityEditRefused(t *testing.T) {
	e, calls := enrollEnv(t, nil, map[string]string{"editUser": authzFault})

	_, _, err := enrollProvider(t).Issue(context.Background(), signRequest(e, t, pkcs10(t, "alice")))
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Contains(t, se.Detail, `username "ee-alice"`)
	assert.Contains(t, se.Detail, attr.NameClientKeystore)
	assert.Contains(t, se.Detail, "access rules")
	assert.Equal(t, []string{"getProfile", "findUser", "editUser"}, ops(*calls))
}

// sameProfileUser is an end entity ee-alice under the RA profile's end entity
// profile and CA, which findUser finds.
var sameProfileUser = soap.UserData{
	Username: "ee-alice", SubjectDN: "CN=alice,O=Old", EndEntityProfileName: "Server EEP",
	CertificateProfileName: "ENDUSER", CAName: "Management CA", Status: 40, TokenType: soap.TokenUserGenerated,
}

// TestIssue_FoundEndEntityEditRefused: findUser found the end entity, so a
// refused write is the client certificate's access rules only.
func TestIssue_FoundEndEntityEditRefused(t *testing.T) {
	e, _ := enrollEnv(t, nil, map[string]string{"findUser": foundUser(t, sameProfileUser), "editUser": authzFault})

	_, _, err := enrollProvider(t).Issue(context.Background(), signRequest(e, t, pkcs10(t, "alice")))
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Contains(t, se.Detail, attr.NameClientKeystore)
	assert.NotContains(t, se.Detail, "username")
}

func TestIssue_ProfileViolation(t *testing.T) {
	e, _ := enrollEnv(t, nil, map[string]string{"editUser": soapFault(t, "UserDoesntFullfillEndEntityProfile")})

	_, _, err := enrollProvider(t).Issue(context.Background(), signRequest(e, t, pkcs10(t, "alice")))
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.NotContains(t, se.Detail, "Internal Org Secret")
}

func TestIssue_InvalidInput(t *testing.T) {
	for name, mutate := range map[string]func(*mdl.CertificateSignRequestDtoV3){
		"bad CSR":     func(r *mdl.CertificateSignRequestDtoV3) { r.Request = "!!!" },
		"missing EEP": func(r *mdl.CertificateSignRequestDtoV3) { r.RaProfileAttributes = r.RaProfileAttributes[1:] },
		"CVC format":  func(r *mdl.CertificateSignRequestDtoV3) { r.SetFormat(mdl.CERTIFICATEREQUESTFORMAT_CVC) },
		"bad extensions": func(r *mdl.CertificateSignRequestDtoV3) {
			r.Attributes = []mdl.RequestAttribute{attrtest.Text(attr.NameExtensionData, "x")}
		},
		"CN method no CN": func(r *mdl.CertificateSignRequestDtoV3) {
			r.Request = base64.StdEncoding.EncodeToString(crmf(t, ""))
			r.SetFormat(mdl.CERTIFICATEREQUESTFORMAT_CRMF)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, calls := enrollEnv(t, nil, nil)
			req := signRequest(e, t, pkcs10(t, "alice"))
			mutate(req)
			_, _, err := enrollProvider(t).Issue(context.Background(), req)
			_ = requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
			assert.Empty(t, *calls)
		})
	}
}

// captureLogs sends the default logger to a DEBUG buffer for the test.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &logs
}

func TestIssue_PasswordNeverExposed(t *testing.T) {
	leaf := issue(t, "alice", nil, false).cert.Raw
	e, calls := enrollEnv(t, leaf, nil)
	logs := captureLogs(t)

	resp, _, err := enrollProvider(t).Issue(context.Background(), signRequest(e, t, pkcs10(t, "alice")))
	require.NoError(t, err)

	password := editedPassword(t, *calls)
	body, err := json.Marshal(resp)
	require.NoError(t, err)
	assert.NotContains(t, string(body), password)
	assert.NotContains(t, logs.String(), password)
	assert.NotContains(t, logs.String(), enrollmentKey)
	assert.Contains(t, logs.String(), "certificate issued")
	assert.Contains(t, logs.String(), "username=ee-alice")
}

// structuredContent is request content for the subject CN=cn,O=Acme with
// the SAN dnsName.
func structuredContent(cn, dnsName string) *mdl.X509RequestContent {
	return &mdl.X509RequestContent{
		Subject:         []mdl.RdnEntry{{Type: "CN", Value: cn}, {Type: "O", Value: "Acme"}},
		SubjectAltNames: []mdl.GeneralNameEntry{{Type: mdl.GENERALNAMETYPE_DNS, Value: dnsName}},
	}
}

// registeredUser is the end entity a registration created.
var registeredUser = soap.UserData{
	Username: "ee-registered", SubjectDN: "CN=registered,O=Acme", SubjectAltName: "dNSName=reg.example",
	Email: "reg@example.com", EndEntityProfileName: "Server EEP", CertificateProfileName: "SERVER",
	CAName: "Management CA", Status: soap.StatusNew, TokenType: soap.TokenUserGenerated,
}

func TestIssue_StructuredContentOverridesSubject(t *testing.T) {
	leaf := issue(t, "bob", nil, false).cert.Raw
	e, calls := enrollEnv(t, leaf, nil)
	csr := pkcs10(t, "alice")
	req := signRequest(e, t, csr)
	req.RequestContent = structuredContent("bob", "b.example")
	req.RequestContent.KeyUsage = []mdl.CertificateKeyUsage{mdl.CERTIFICATEKEYUSAGE_DIGITAL_SIGNATURE}
	logs := captureLogs(t)

	resp, accepted, err := enrollProvider(t).Issue(context.Background(), req)
	requireIssued(t, resp, accepted, err, leaf, "ee-bob")

	assert.Equal(t, []string{"getProfile", "findUser", "editUser", "pkcs10Request"}, ops(*calls))
	u := editedUser(t, *calls)
	assert.Equal(t, "ee-bob", u.Username, "the username comes from the content")
	assert.Equal(t, "CN=bob,O=Acme", u.SubjectDN)
	assert.Equal(t, "dNSName=b.example", u.SubjectAltName)
	assert.Equal(t, base64.StdEncoding.EncodeToString(csr), parseCall(t, find(t, *calls, "pkcs10Request").raw).Args[2],
		"the CSR goes to EJBCA unchanged")
	assert.Contains(t, logs.String(), "key usage, extended key usage and extensions of the request content are ignored")
}

func TestIssue_StructuredContentValidated(t *testing.T) {
	e, calls := enrollEnv(t, nil, nil)
	req := signRequest(e, t, pkcs10(t, "alice"))
	req.RequestContent = structuredContent("bob", "b.example")
	req.RequestContent.Subject = append(req.RequestContent.Subject, mdl.RdnEntry{Type: "C", Value: "DE"})

	_, _, err := enrollProvider(t).Issue(context.Background(), req)
	se := requireProblem(t, err, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	assert.Equal(t, "The request does not satisfy the EJBCA end entity profile: data_dn_C", se.Detail)
	assert.Equal(t, []string{"getProfile"}, ops(*calls), "no end entity is touched")

	bad := signRequest(e, t, pkcs10(t, "alice"))
	bad.RequestContent = &mdl.X509RequestContent{Subject: []mdl.RdnEntry{{Type: "PSEUDONYM", Value: "x"}}}
	_, _, err = enrollProvider(t).Issue(context.Background(), bad)
	_ = requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Len(t, *calls, 1, "invalid content is refused before EJBCA is called")
}

func TestIssue_RegisterBound(t *testing.T) {
	leaf := issue(t, "registered", nil, false).cert.Raw
	t.Run("registered subject kept", func(t *testing.T) {
		e, calls := enrollEnv(t, leaf, map[string]string{"findUser": foundUser(t, registeredUser)})
		csr := pkcs10(t, "alice")
		req := signRequest(e, t, csr)
		req.Meta = attr.CertificateMeta("ee-registered", testRA)

		resp, accepted, err := enrollProvider(t).Issue(context.Background(), req)
		requireIssued(t, resp, accepted, err, leaf, "ee-registered")

		assert.Equal(t, []string{"findUser", "editUser", "pkcs10Request"}, ops(*calls))
		assert.Contains(t, string(find(t, *calls, "findUser").raw), "<matchvalue>ee-registered</matchvalue>")
		want := registeredUser
		want.Password = editedPassword(t, *calls)
		want.ExtendedInformation = []soap.ExtendedInformation{csrEntry(csr)}
		assert.Equal(t, want, editedUser(t, *calls))
		assert.Equal(t, "ee-registered", parseCall(t, find(t, *calls, "pkcs10Request").raw).Args[0])
	})
	t.Run("content overrides the registered subject", func(t *testing.T) {
		e, calls := enrollEnv(t, leaf, map[string]string{"findUser": foundUser(t, registeredUser)})
		csr := pkcs10(t, "alice")
		req := signRequest(e, t, csr)
		req.Meta = attr.CertificateMeta("ee-registered", testRA)
		req.RequestContent = structuredContent("bob", "b.example")

		resp, accepted, err := enrollProvider(t).Issue(context.Background(), req)
		requireIssued(t, resp, accepted, err, leaf, "ee-registered")

		assert.Equal(t, []string{"getProfile", "findUser", "editUser", "pkcs10Request"}, ops(*calls))
		want := registeredUser
		want.Password = editedPassword(t, *calls)
		want.ExtendedInformation = []soap.ExtendedInformation{csrEntry(csr)}
		want.SubjectDN, want.SubjectAltName = "CN=bob,O=Acme", "dNSName=b.example"
		assert.Equal(t, want, editedUser(t, *calls))
	})
}

func TestIssue_RegisterBoundLogsDroppedAttributes(t *testing.T) {
	for name, tc := range map[string]struct {
		attributes []mdl.RequestAttribute
		logged     bool
	}{
		"none":           {nil, false},
		"email":          {[]mdl.RequestAttribute{attrtest.String(attr.NameEmail, "alice@example.com")}, true},
		"extension data": {[]mdl.RequestAttribute{attrtest.Text(attr.NameExtensionData, "1.2.3.4=blue")}, true},
	} {
		t.Run(name, func(t *testing.T) {
			leaf := issue(t, "registered", nil, false).cert.Raw
			e, _ := enrollEnv(t, leaf, map[string]string{"findUser": foundUser(t, registeredUser)})
			logs := captureLogs(t)
			req := signRequest(e, t, pkcs10(t, "alice"))
			req.Meta = attr.CertificateMeta("ee-registered", testRA)
			req.Attributes = tc.attributes

			_, _, err := enrollProvider(t).Issue(context.Background(), req)
			require.NoError(t, err)
			assert.Equal(t, tc.logged, strings.Contains(logs.String(), "issue attributes ignored for a registered end entity"), logs.String())
		})
	}
}

func TestIssue_RegisterBoundGone(t *testing.T) {
	e, calls := enrollEnv(t, nil, nil)
	req := signRequest(e, t, pkcs10(t, "alice"))
	req.Meta = attr.CertificateMeta("ee-registered", testRA)

	_, _, err := enrollProvider(t).Issue(context.Background(), req)
	se := requireProblem(t, err, http.StatusNotFound, "RESOURCE_NOT_FOUND")
	assert.Equal(t, "The registered EJBCA end entity no longer exists", se.Detail)
	assert.Equal(t, []string{"findUser"}, ops(*calls))
}

func TestIssue_RegisterBoundOtherProfile_Conflict(t *testing.T) {
	other := registeredUser
	other.EndEntityProfileName = "Client EEP"
	e, calls := enrollEnv(t, nil, map[string]string{"findUser": foundUser(t, other)})
	req := signRequest(e, t, pkcs10(t, "alice"))
	req.Meta = attr.CertificateMeta("ee-registered", testRA)

	_, _, err := enrollProvider(t).Issue(context.Background(), req)
	_ = requireProblem(t, err, http.StatusConflict, "RESOURCE_ALREADY_EXISTS")
	assert.Equal(t, []string{"findUser"}, ops(*calls), "the other end entity is left untouched")
}

// pkcs10Unmapped is a CSR whose subject has unstructuredName, which the
// connector cannot map, as SCEP clients send.
func pkcs10Unmapped(t *testing.T) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "router", ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 2}, Value: "router.example"},
		}},
	}, issue(t, "key", nil, false).key)
	require.NoError(t, err)
	return der
}

func TestIssue_RequestSubjectIgnoredWhenNotUsed(t *testing.T) {
	leaf := issue(t, "bob", nil, false).cert.Raw
	csr := pkcs10Unmapped(t)

	t.Run("content sets the identity", func(t *testing.T) {
		e, calls := enrollEnv(t, leaf, nil)
		req := signRequest(e, t, csr)
		req.RequestContent = structuredContent("bob", "b.example")

		resp, accepted, err := enrollProvider(t).Issue(context.Background(), req)
		requireIssued(t, resp, accepted, err, leaf, "ee-bob")
		assert.Equal(t, "CN=bob,O=Acme", editedUser(t, *calls).SubjectDN)
		assert.Equal(t, base64.StdEncoding.EncodeToString(csr), parseCall(t, find(t, *calls, "pkcs10Request").raw).Args[2])
	})
	t.Run("registered end entity keeps its identity", func(t *testing.T) {
		e, calls := enrollEnv(t, leaf, map[string]string{"findUser": foundUser(t, registeredUser)})
		req := signRequest(e, t, csr)
		req.Meta = attr.CertificateMeta("ee-registered", testRA)

		resp, accepted, err := enrollProvider(t).Issue(context.Background(), req)
		requireIssued(t, resp, accepted, err, leaf, "ee-registered")
		assert.Equal(t, registeredUser.SubjectDN, editedUser(t, *calls).SubjectDN)
	})
	t.Run("request sets the identity", func(t *testing.T) {
		e, calls := enrollEnv(t, leaf, nil)

		_, _, err := enrollProvider(t).Issue(context.Background(), signRequest(e, t, csr))
		se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
		assert.Equal(t, "the subject contains the unsupported attribute 1.2.840.113549.1.9.2", se.Detail)
		assert.Empty(t, *calls)
	})
}

func TestIssue_RegisterBoundOverrideValidated(t *testing.T) {
	e, calls := enrollEnv(t, nil, map[string]string{"findUser": foundUser(t, registeredUser)})
	req := signRequest(e, t, pkcs10(t, "alice"))
	req.Meta = attr.CertificateMeta("ee-registered", testRA)
	req.RequestContent = structuredContent("bob", "b.example")
	req.RequestContent.Subject = append(req.RequestContent.Subject, mdl.RdnEntry{Type: "C", Value: "DE"})

	_, _, err := enrollProvider(t).Issue(context.Background(), req)
	se := requireProblem(t, err, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	assert.Equal(t, "The request does not satisfy the EJBCA end entity profile: data_dn_C", se.Detail)
	assert.Equal(t, []string{"getProfile"}, ops(*calls), "no end entity is touched")
}

// cvcFixture reads a CVC request or certificate of the cvc package's testdata.
func cvcFixture(t *testing.T, name string) []byte {
	t.Helper()
	der, err := os.ReadFile("../cvc/testdata/" + name)
	require.NoError(t, err)
	return der
}

// cvcSignRequest is an issue request of the CVC request der.
func cvcSignRequest(e *ejbcaEnv, t *testing.T, der []byte) *mdl.CertificateSignRequestDtoV3 {
	t.Helper()
	req := signRequest(e, t, der)
	req.SetFormat(mdl.CERTIFICATEREQUESTFORMAT_CVC)
	return req
}

func TestIssue_CVC(t *testing.T) {
	cert := cvcFixture(t, "terminal-00001.cvc-der")
	e, calls := enrollEnv(t, cert, nil)
	der := cvcFixture(t, "request-00001.cvreq")

	resp, accepted, err := enrollProvider(t).Issue(context.Background(), cvcSignRequest(e, t, der))
	requireIssuedType(t, resp, accepted, err, cert, "ee-ILMTERM", mdl.CERTIFICATETYPE_CVC)

	assert.Equal(t, []string{"getProfile", "findUser", "editUser", "cvcRequest"}, ops(*calls))
	password := editedPassword(t, *calls)
	u := editedUser(t, *calls)
	assert.Equal(t, "CN=ILMTERM,C=SE", u.SubjectDN)
	assert.Empty(t, u.SubjectAltName)
	assert.Equal(t, soap.StatusNew, u.Status)
	assert.Equal(t, []soap.ExtendedInformation{csrEntry(der)}, u.ExtendedInformation)
	assert.Equal(t, []string{"ee-ILMTERM", password, base64.StdEncoding.EncodeToString(der)},
		parseCall(t, find(t, *calls, "cvcRequest").raw).Args)
}

// TestIssue_CVCDenied: EJBCA refuses an authenticated CVC request it cannot
// verify as an authorization failure, after the end entity write succeeded.
func TestIssue_CVCDenied(t *testing.T) {
	for name, tc := range map[string]struct {
		request, detail string
	}{
		"authenticated": {"request-authenticated-00004.cvreq", "EJBCA refused the authenticated CVC request: neither an " +
			"earlier certificate of the end entity nor a CA certificate verifies its outer signature, its public key " +
			"is the key of an earlier certificate of the end entity, or the client certificate in data_clientKeystore " +
			"lacks the access rule /ca_functionality/create_certificate/"},
		"plain": {"request-00001.cvreq", "EJBCA denied the request: the client certificate in data_clientKeystore " +
			"lacks the access rules it needs"},
	} {
		t.Run(name, func(t *testing.T) {
			e, calls := enrollEnv(t, nil, map[string]string{"cvcRequest": soapFault(t, "AuthorizationDeniedException")})

			_, _, err := enrollProvider(t).Issue(context.Background(), cvcSignRequest(e, t, cvcFixture(t, tc.request)))
			se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
			assert.Equal(t, tc.detail, se.Detail)
			assert.Equal(t, []string{"getProfile", "findUser", "editUser", "cvcRequest"}, ops(*calls))
		})
	}
}

func TestIssue_RegisterBoundCVC(t *testing.T) {
	cert := cvcFixture(t, "terminal-00001.cvc-der")
	e, calls := enrollEnv(t, cert, map[string]string{"findUser": foundUser(t, registeredUser)})
	der := cvcFixture(t, "request-00001.cvreq")
	req := cvcSignRequest(e, t, der)
	req.Meta = attr.CertificateMeta("ee-registered", testRA)

	resp, accepted, err := enrollProvider(t).Issue(context.Background(), req)
	requireIssuedType(t, resp, accepted, err, cert, "ee-registered", mdl.CERTIFICATETYPE_CVC)

	assert.Equal(t, []string{"findUser", "editUser", "cvcRequest"}, ops(*calls))
	u := editedUser(t, *calls)
	assert.Equal(t, registeredUser.SubjectDN, u.SubjectDN, "the registered subject is kept")
	assert.Equal(t, []string{"ee-registered", u.Password, base64.StdEncoding.EncodeToString(der)},
		parseCall(t, find(t, *calls, "cvcRequest").raw).Args)
}

func TestIssue_CVCWithContent_Refused(t *testing.T) {
	unsupported := &mdl.X509RequestContent{Subject: []mdl.RdnEntry{{Type: "PSEUDONYM", Value: "x"}}}
	for name, tc := range map[string]struct {
		meta    []mdl.MetadataAttribute
		content *mdl.X509RequestContent
	}{
		"new end entity":        {nil, structuredContent("bob", "b.example")},
		"registered end entity": {attr.CertificateMeta("ee-registered", testRA), structuredContent("bob", "b.example")},
		"unsupported content":   {nil, unsupported},
	} {
		t.Run(name, func(t *testing.T) {
			e, calls := enrollEnv(t, nil, nil)
			req := cvcSignRequest(e, t, cvcFixture(t, "request-00001.cvreq"))
			req.Meta = tc.meta
			req.RequestContent = tc.content

			_, _, err := enrollProvider(t).Issue(context.Background(), req)
			se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
			assert.Equal(t, "structured request content applies to X.509 requests only", se.Detail)
			assert.Empty(t, *calls)
		})
	}
}
