package provider

import (
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
)

const overtakenText = "Another request or an administrator changed the EJBCA end entity while this request was " +
	"enrolling, so no certificate was issued: retry the request"

// awaitTimeout bounds each step of the interleaving.
const awaitTimeout = 10 * time.Second

// statusGenerated is the status EJBCA sets after it issued a certificate.
const statusGenerated = 40

// endEntityStore is an EJBCA that keeps one end entity: editUser replaces it
// and pkcs10Request issues for the stored subject once its password matches.
// before runs ahead of each pkcs10Request, numbered from 1.
type endEntityStore struct {
	mu      sync.Mutex
	user    soap.UserData
	enrolls int
	before  func(enroll int)
	certs   map[string][]byte // by subject DN
}

func (s *endEntityStore) answer(t *testing.T, raw []byte) string {
	c := parseCall(t, raw)
	switch c.Op {
	case "getProfile":
		return getProfileAnswer(t, "eep-basic.xml")
	case "editUser":
		var env struct {
			User soap.UserData `xml:"Body>editUser>arg0"`
		}
		assert.NoError(t, xml.Unmarshal(raw, &env))
		s.mu.Lock()
		defer s.mu.Unlock()
		s.user = env.User
		return soapBody("editUser", "")
	case "pkcs10Request":
		s.mu.Lock()
		s.enrolls++
		n := s.enrolls
		s.mu.Unlock()
		s.before(n)
		s.mu.Lock()
		defer s.mu.Unlock()
		switch {
		case s.user.Status != soap.StatusNew:
			return soapFault(t, "EjbcaException-USER_WRONG_STATUS")
		case s.user.Password != c.Args[1]:
			return soapFault(t, "EjbcaException-LOGIN_ERROR")
		}
		s.user.Status = statusGenerated
		return soapBody("pkcs10Request", `<return><data>`+double(s.certs[s.user.SubjectDN])+`</data></return>`)
	}
	return soapBody(c.Op, "")
}

type issueResult struct {
	resp *mdl.CertificateDataResponseDtoV3
	err  error
}

// await waits for ch to close; it fails the test when that takes too long.
func await(t *testing.T, ch <-chan struct{}, what string) {
	select {
	case <-ch:
	case <-time.After(awaitTimeout):
		t.Errorf("timed out waiting until %s", what)
	}
}

// TestIssue_OvertakenByConcurrentRequest interleaves two requests for one end
// entity: the second writes the end entity after the first did and before the
// first enrolls. Both send the same PKCS#10 request and differ in content only.
func TestIssue_OvertakenByConcurrentRequest(t *testing.T) {
	for name, secondEnrollsFirst := range map[string]bool{
		"second has written":  false,
		"second has enrolled": true,
	} {
		t.Run(name, func(t *testing.T) {
			secondCert := issue(t, "second", nil, false).cert.Raw
			firstAtEnroll, secondAtEnroll := make(chan struct{}), make(chan struct{})
			firstDone, secondDone := make(chan struct{}), make(chan struct{})
			store := &endEntityStore{
				certs: map[string][]byte{"CN=alice,O=First": issue(t, "first", nil, false).cert.Raw, "CN=alice,O=Second": secondCert},
				before: func(enroll int) {
					switch {
					case enroll == 1 && secondEnrollsFirst:
						close(firstAtEnroll)
						await(t, secondDone, "the second request is done")
					case enroll == 1:
						close(firstAtEnroll)
						await(t, secondAtEnroll, "the second request enrolls")
					case !secondEnrollsFirst:
						close(secondAtEnroll)
						await(t, firstDone, "the first request is done")
					}
				},
			}
			e := startEJBCAHandler(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				_, _ = io.WriteString(w, store.answer(t, raw))
			}), acceptOwnClientCA)
			csr := pkcs10(t, "alice")
			request := func(org string) *mdl.CertificateSignRequestDtoV3 {
				req := signRequest(e, t, csr)
				req.RequestContent = &mdl.X509RequestContent{Subject: []mdl.RdnEntry{{Type: "CN", Value: "alice"}, {Type: "O", Value: org}}}
				return req
			}
			firstRequest, secondRequest := request("First"), request("Second")
			p := enrollProvider(t)

			first := make(chan issueResult, 1)
			go func() {
				defer close(firstDone)
				resp, _, err := p.Issue(context.Background(), firstRequest)
				first <- issueResult{resp, err}
			}()
			select {
			case <-firstAtEnroll:
			case got := <-first:
				t.Fatalf("the first request ended before it enrolled: %v", got.err)
			case <-time.After(awaitTimeout):
				t.Fatal("timed out waiting until the first request enrolls")
			}
			resp, accepted, err := p.Issue(context.Background(), secondRequest)
			close(secondDone)
			requireIssued(t, resp, accepted, err, secondCert, "ee-alice")

			await(t, firstDone, "the first request is done")
			require.Len(t, first, 1)
			got := <-first
			assert.Nil(t, got.resp, "the first request must not get a certificate for the second one's subject")
			se := requireProblem(t, got.err, http.StatusConflict, "POLICY_VIOLATION")
			assert.Equal(t, overtakenText, se.Detail)
		})
	}
}

// TestIssueStatus_PasswordOfTheWaitingRequest: the password the end entity was
// written with is recovered from the approval metadata alone, and the metadata
// does not show it.
func TestIssueStatus_PasswordOfTheWaitingRequest(t *testing.T) {
	e, calls := enrollEnv(t, nil, map[string]string{"editUser": soapFault(t, "WaitingForApprovalException")})
	written := func() (string, []mdl.MetadataAttribute) {
		*calls = nil
		resp, accepted, err := enrollProvider(t).Issue(context.Background(), signRequest(e, t, pkcs10(t, "alice")))
		require.NoError(t, err)
		require.True(t, accepted)
		return editedUser(t, *calls).Password, resp.Meta
	}
	password, meta := written()
	other, _ := written()
	assert.NotEqual(t, password, other, "every request has its own password")
	for _, m := range meta {
		assert.NotContains(t, m.MetadataAttributeV3.Content[0].StringAttributeContentV3.Data, password)
	}

	leaf := issue(t, "alice", nil, false).cert.Raw
	for i, m := range meta {
		if m.MetadataAttributeV3.Name == attr.NameMetaApprovalRequestID {
			meta[i] = attr.ApprovalMeta(attr.OperationIssue, approvalID)[1]
		}
	}
	s, finalizes := statusEnv(t, http.StatusCreated, map[string]string{opFinalize: finalized(leaf)})
	resp, err := enrollProvider(t).IssueStatus(context.Background(), statusRequest(s, t, meta))
	requireStatus(t, resp, err, mdl.CERTIFICATEOPERATIONSTATUSV3_COMPLETED)
	assert.Equal(t, password, finalizePassword(t, *finalizes))
}
