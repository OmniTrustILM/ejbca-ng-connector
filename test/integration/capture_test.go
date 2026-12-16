//go:build integration

package integration

import (
	"crypto/ecdsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// capturer writes EJBCA answers to the suite's own raw requests into dir,
// one file per answer, named like the unit test fixture it corresponds to.
type capturer struct {
	t       *testing.T
	dir     string
	c       *rawClient
	secrets []string
}

// write stores body as name, with every secret the capture used replaced.
func (k *capturer) write(name string, body []byte) {
	k.t.Helper()
	s := string(body)
	for _, sec := range k.secrets {
		if sec != "" && strings.Contains(s, sec) {
			k.t.Logf("%s contained a secret: redacted", name)
			s = strings.ReplaceAll(s, sec, "<redacted>")
		}
	}
	if err := os.WriteFile(filepath.Join(k.dir, name), []byte(s), 0o600); err != nil {
		k.t.Fatal(err)
	}
}

// soap calls op, writes the answer as name and returns it; wantFault says
// whether the answer must be a fault.
func (k *capturer) soap(name, op, args string, wantFault bool) []byte {
	k.t.Helper()
	status, body, err := soapRaw(k.t.Context(), k.c, op, args)
	if err != nil {
		k.t.Fatalf("%s: %v", op, err)
	}
	var fault *soapFault
	isFault := errors.As(decodeSOAP(op, status, body, nil), &fault)
	if isFault != wantFault {
		k.t.Errorf("%s for %s: fault %t, want %t: HTTP %d %.300s", op, name, isFault, wantFault, status, body)
	}
	k.write(name, body)
	return body
}

// rest calls the REST API, writes the answer as name and returns it.
func (k *capturer) rest(name, method, path string, body any, want int) []byte {
	k.t.Helper()
	status, out, err := k.c.rest(k.t.Context(), method, path, body)
	if err != nil {
		k.t.Fatalf("%s %s: %v", method, path, err)
	}
	if status != want {
		k.t.Errorf("%s %s for %s: HTTP %d, want %d: %.300s", method, path, name, status, want, out)
	}
	k.write(name, out)
	return out
}

// newUser returns an end entity of the suite's end entity profile on cp.
func newUser(cp nameID, password string) userData {
	username := unique("it-cap")
	return userData{Username: username, Password: password, SubjectDN: "CN=" + username + ",C=CZ",
		CAName: st.ejbca.IssuingCA.Name, Status: endEntityStatusNew, TokenType: "USERGENERATED",
		EEPName: st.ejbca.EEPTest.Name, CPName: cp.Name}
}

// TestCapture writes EJBCA's answers for the unit test fixtures into
// EJBCA_CAPTURE_DIR.
func TestCapture(t *testing.T) {
	dir := os.Getenv("EJBCA_CAPTURE_DIR")
	if dir == "" {
		t.Skip("EJBCA_CAPTURE_DIR is not set")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	e := st.ejbca
	c, err := e.adminClient()
	if err != nil {
		t.Fatal(err)
	}
	password := randomSecret()
	k := &capturer{t: t, dir: dir, c: c, secrets: []string{password, e.AdminPass, e.ApproverPass}}

	doc, err := c.profile(t.Context(), e.EEPTest.ID, "eep")
	if err != nil {
		t.Fatal(err)
	}
	k.write("eep-live.xml", doc)

	captureEnrollment(t, k, password)
	captureFaults(k, password)
	captureCA(t, k)
	captureApprovals(t, k, password)
}

// captureEnrollment captures an end entity's life: edit, find, enroll,
// revoke twice, revocation status, and the certificate searches.
func captureEnrollment(t *testing.T, k *capturer, password string) {
	e := st.ejbca
	u := newUser(e.CPTest, password)
	args, err := editUserArgs(u)
	if err != nil {
		t.Fatal(err)
	}
	k.soap("editUser-response.xml", "editUser", args, false)
	k.soap("findUser-response.xml", "findUser", findUserArgs(u.Username), false)
	req := pkcs10For(t, u.Username)
	k.soap("fault-EjbcaException-LOGIN_ERROR.xml", "pkcs10Request", pkcs10Args(u.Username, "wrong", req), true)
	body := k.soap("pkcs10Request-response.xml", "pkcs10Request", pkcs10Args(u.Username, password, req), false)
	k.soap("fault-EjbcaException-USER_WRONG_STATUS.xml", "pkcs10Request", pkcs10Args(u.Username, password, req), true)
	var out struct {
		Return struct {
			Data string `xml:"data"`
		} `xml:"return"`
	}
	if err := decodeSOAP("pkcs10Request", http.StatusOK, body, &out); err != nil {
		t.Fatal(err)
	}
	der, err := decodeTwice(out.Return.Data)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	serial := fmt.Sprintf("%X", cert.SerialNumber)
	k.soap("revokeCert-response.xml", "revokeCert", revokeArgs(issuingCADN, serial, 1), false)
	k.soap("fault-AlreadyRevokedException.xml", "revokeCert", revokeArgs(issuingCADN, serial, 1), true)
	k.soap("checkRevokationStatus-response.xml", "checkRevokationStatus", revocationStatusArgs(issuingCADN, serial), false)
	k.soap("checkRevokationStatus-empty-response.xml", "checkRevokationStatus",
		revocationStatusArgs(issuingCADN, "7A11CAFE"), false)
	k.soap("findUser-empty-response.xml", "findUser", findUserArgs(unique("it-nobody")), false)

	until := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	k.rest("search-response.json", http.MethodPost, "/v2/certificate/search", map[string]any{
		"criteria": []map[string]string{
			{"property": "QUERY", "value": fmt.Sprintf("%08X", cert.SerialNumber), "operation": "EQUAL"},
			{"property": "CA", "value": e.IssuingCA.Name, "operation": "EQUAL"},
		},
		"pagination": map[string]int{"page_size": 10, "current_page": 1},
	}, http.StatusOK)
	discovery := []map[string]string{
		{"property": "CERTIFICATE_PROFILE", "value": e.CPTest.Name, "operation": "EQUAL"},
		{"property": "UPDATE_TIME", "value": until, "operation": "BEFORE"},
	}
	k.rest("search-page-response.json", http.MethodPost, "/v2/certificate/search", map[string]any{
		"criteria":   discovery,
		"pagination": map[string]int{"page_size": 3, "current_page": 1},
		"sort":       map[string]string{"property": "UPDATE_TIME", "operation": "ASC"},
	}, http.StatusOK)
	k.rest("search-count-response.json", http.MethodPost, "/v2/certificate/search", map[string]any{
		"criteria":   discovery,
		"pagination": map[string]int{"page_size": 1, "current_page": -1},
	}, http.StatusOK)
}

// decodeTwice decodes the Base64 of a Base64 DER certificate.
func decodeTwice(s string) ([]byte, error) {
	inner, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(string(inner))
}

// captureFaults captures the faults of calls EJBCA refuses.
func captureFaults(k *capturer, password string) {
	e := st.ejbca
	k.soap("fault-NotFoundException.xml", "revokeCert", revokeArgs(issuingCADN, "7A11CAFE", 1), true)

	bad := newUser(e.CPTest, password)
	bad.SubjectDN = "CN=" + bad.Username + ",L=Prague,C=CZ"
	args, err := editUserArgs(bad)
	if err != nil {
		k.t.Fatal(err)
	}
	k.soap("fault-UserDoesntFullfillEndEntityProfile.xml", "editUser", args, true)

	denied := newUser(e.CPTest, password)
	denied.EEPName, denied.CPName = "EMPTY", "ENDUSER"
	if args, err = editUserArgs(denied); err != nil {
		k.t.Fatal(err)
	}
	k.soap("fault-AuthorizationDeniedException.xml", "editUser", args, true)

	ext := newUser(e.CPTest, password)
	ext.ExtendedInfo = []extInfo{{Name: "1.2.3.4", Value: "integration"}}
	if args, err = editUserArgs(ext); err != nil {
		k.t.Fatal(err)
	}
	k.soap("editUser-extension-response.xml", "editUser", args, false)
	k.soap("fault-EjbcaException-CUSTOM_CERTIFICATE_EXTENSION_ERROR.xml", "pkcs10Request",
		pkcs10Args(ext.Username, password, pkcs10For(k.t, ext.Username)), true)

	pop := newUser(e.CPTest, password)
	if args, err = editUserArgs(pop); err != nil {
		k.t.Fatal(err)
	}
	k.soap("editUser-crmf-response.xml", "editUser", args, false)
	broken := crmfMessage(k.t, pkix.Name{CommonName: pop.Username, Country: []string{"CZ"}}, true)
	k.soap("fault-EjbcaException-BAD_REQUEST_SIGNATURE.xml", "crmfRequest", pkcs10Args(pop.Username, password, broken), true)

	captureUniqueness(k, password)
}

// captureUniqueness captures the refusals of a subject DN and of a public key
// that another end entity already holds a certificate for.
func captureUniqueness(k *capturer, password string) {
	e := st.ejbca
	first := newUser(e.CPTest, password)
	key := newKey(k.t)
	enroll := func(name string, u userData, k2 *ecdsa.PrivateKey, wantFault bool) {
		args, err := editUserArgs(u)
		if err != nil {
			k.t.Fatal(err)
		}
		k.soap("editUser-response.xml", "editUser", args, false)
		req := pkcs10(k.t, csr{subject: pkix.Name{CommonName: u.Username, Country: []string{"CZ"}}, key: k2})
		k.soap(name, "pkcs10Request", pkcs10Args(u.Username, password, req), wantFault)
	}
	enroll("pkcs10Request-response.xml", first, key, false)

	sameDN := newUser(e.CPTest, password)
	sameDN.SubjectDN = first.SubjectDN
	enroll("fault-EjbcaException-CERTIFICATE_WITH_THIS_SUBJECTDN_ALREADY_EXISTS_FOR_ANOTHER_USER.xml", sameDN, nil, true)

	sameKey := newUser(e.CPTest, password)
	enroll("fault-EjbcaException-CERTIFICATE_FOR_THIS_KEY_ALREADY_EXISTS_FOR_ANOTHER_USER.xml", sameKey, key, true)
}

// captureCA captures the CA chain and the latest CRL.
func captureCA(t *testing.T, k *capturer) {
	if _, err := st.ejbca.cli(t.Context(), "ca", "createcrl", "--caname", issuingCAName); err != nil {
		t.Fatal(err)
	}
	k.soap("getLastCAChain-response.xml", "getLastCAChain", "<arg0>"+issuingCAName+"</arg0>", false)
	k.soap("getLatestCRL-response.xml", "getLatestCRL", "<arg0>"+issuingCAName+"</arg0><arg1>false</arg1>", false)
}

// captureApprovals captures an add waiting for approval, a repeated add, the
// remaining approvals while pending, approved and rejected, and the finalize
// answer.
func captureApprovals(t *testing.T, k *capturer, password string) {
	e := st.ejbca
	waiting := func(name string) int {
		u := newUser(e.CPApproval, password)
		// EJBCA issues from the request kept in the end entity once approved.
		u.ExtendedInfo = []extInfo{{Name: "CERTIFICATE_REQUEST", Value: pkcs10For(t, u.Username)}}
		args, err := editUserArgs(u)
		if err != nil {
			t.Fatal(err)
		}
		body := k.soap(name, "editUser", args, true)
		var fault *soapFault
		if !errors.As(decodeSOAP("editUser", http.StatusInternalServerError, body, nil), &fault) {
			t.Fatal("editUser on the approval profile answered no fault")
		}
		id, ok := fault.approvalRequestID()
		if !ok {
			t.Fatalf("editUser fault has no approval request id: %s", fault.Detail.Inner)
		}
		k.soap("fault-ApprovalException.xml", "editUser", args, true)
		return id
	}
	remaining := func(name string, id int) {
		k.soap(name, "getRemainingNumberOfApprovals", fmt.Sprintf("<arg0>%d</arg0>", id), false)
	}

	approved := waiting("fault-WaitingForApprovalException.xml")
	remaining("getRemainingNumberOfApprovals-pending-response.xml", approved)
	e.approve(t, approved)
	remaining("getRemainingNumberOfApprovals-approved-response.xml", approved)
	k.rest("finalize-login-response.json", http.MethodPost, fmt.Sprintf("/v1/certificate/%d/finalize", approved),
		map[string]string{"password": "wrong", "response_format": "DER"}, http.StatusForbidden)
	k.rest("finalize-response.json", http.MethodPost, fmt.Sprintf("/v1/certificate/%d/finalize", approved),
		map[string]string{"password": password, "response_format": "DER"}, http.StatusCreated)
	k.rest("finalize-again-response.json", http.MethodPost, fmt.Sprintf("/v1/certificate/%d/finalize", approved),
		map[string]string{"password": password, "response_format": "DER"}, http.StatusBadRequest)

	rejected := waiting("fault-WaitingForApprovalException-2.xml")
	e.reject(t, rejected)
	remaining("getRemainingNumberOfApprovals-rejected-response.xml", rejected)
}
