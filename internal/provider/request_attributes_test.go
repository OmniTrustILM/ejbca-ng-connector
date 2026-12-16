package provider

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"net/http"
	"os"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr/attrtest"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/eep"
)

// eepFixture reads an end entity profile export of the eep package tests.
func eepFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../eep/testdata/" + name)
	require.NoError(t, err)
	return b
}

// getProfileAnswer is a getProfile answer carrying the end entity profile
// export name.
func getProfileAnswer(t *testing.T, name string) string {
	t.Helper()
	return soapBody("getProfile", "<return>"+base64.StdEncoding.EncodeToString(eepFixture(t, name))+"</return>")
}

func attributeListRequest(e *ejbcaEnv, t *testing.T) *mdl.CertificateAttributeListRequestDtoV3 {
	t.Helper()
	return mdl.NewCertificateAttributeListRequestDtoV3(e.attrs(t, e.serverCA), enrollRAProfile(attr.UsernameCN))
}

func TestRequestAttributesRoute(t *testing.T) {
	e, calls := caEnv(t, map[string]string{"getProfile": getProfileAnswer(t, "eep-repeated.xml")})

	got, err := newProvider(t).RequestAttributes(context.Background(), attributeListRequest(e, t))
	require.NoError(t, err)

	profile, err := eep.Parse(context.Background(), eepFixture(t, "eep-repeated.xml"))
	require.NoError(t, err)
	assert.Equal(t, eep.RequestAttributes(profile), got)
	assert.Len(t, got, 5)
	assert.Equal(t, []call{{Op: "getProfile", Args: []string{"5", "eep"}}}, *calls)
}

func TestRequestAttributesRoute_Problems(t *testing.T) {
	notXML := soapBody("getProfile", "<return>"+base64.StdEncoding.EncodeToString([]byte("not xml"))+"</return>")
	for name, tc := range map[string]struct {
		answer string
		mutate func(*mdl.CertificateAttributeListRequestDtoV3)
		status int
		code   string
		detail string
	}{
		"fault":               {answer: authzFault, status: http.StatusBadRequest, code: "INVALID_REQUEST", detail: attr.NameClientKeystore},
		"unreadable profile":  {answer: notXML, status: http.StatusBadGateway, code: "UPSTREAM_ERROR"},
		"missing EEP":         {mutate: func(r *mdl.CertificateAttributeListRequestDtoV3) { r.RaProfileAttributes = nil }, status: http.StatusBadRequest, code: "INVALID_REQUEST", detail: attr.NameEndEntityProfile},
		"missing EJBCA URL":   {mutate: func(r *mdl.CertificateAttributeListRequestDtoV3) { r.AuthorityAttributes = nil }, status: http.StatusBadRequest, code: "INVALID_REQUEST", detail: attr.NameEjbcaURL},
		"not a profile reply": {answer: soapBody("getProfile", "<return>!!</return>"), status: http.StatusBadGateway, code: "UPSTREAM_ERROR"},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := caEnv(t, map[string]string{"getProfile": tc.answer})
			req := attributeListRequest(e, t)
			if tc.mutate != nil {
				tc.mutate(req)
			}
			_, err := newProvider(t).RequestAttributes(context.Background(), req)
			se := requireProblem(t, err, tc.status, tc.code)
			if tc.detail != "" {
				assert.Contains(t, se.Detail, tc.detail)
			}
		})
	}
}

func TestIssueAttributes_EmailOnlyWhenProfileHasEmail(t *testing.T) {
	for fixture, want := range map[string][]mdl.BaseAttributeDto{
		"eep-email.xml": attr.IssueAttributes(&attr.Email{Required: true, Domains: "Usually ends with @example.com."}),
		"eep-basic.xml": attr.IssueAttributes(nil),
	} {
		t.Run(fixture, func(t *testing.T) {
			e, calls := caEnv(t, map[string]string{"getProfile": getProfileAnswer(t, fixture)})

			got, err := newProvider(t).IssueAttributes(context.Background(), attributeListRequest(e, t))
			require.NoError(t, err)
			assert.Equal(t, want, got)
			assert.Equal(t, []call{{Op: "getProfile", Args: []string{"5", "eep"}}}, *calls)
		})
	}

	e, _ := caEnv(t, map[string]string{"getProfile": authzFault})
	_, err := newProvider(t).IssueAttributes(context.Background(), attributeListRequest(e, t))
	_ = requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
}

func TestIssue_ValidationFailureListsFields(t *testing.T) {
	// eep-basic: CN required, C fixed to SE; the request has no CN and C=DE.
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{Country: []string{"DE"}, Organization: []string{"Acme"}},
	}, issue(t, "key", nil, false).key)
	require.NoError(t, err)
	e, calls := enrollEnv(t, nil, nil)
	req := signRequest(e, t, csr)
	req.RaProfileAttributes = append(req.RaProfileAttributes[:3], attrtest.String(attr.NameUsernameGenMethod, string(attr.UsernameRandom)))

	_, _, err = enrollProvider(t).Issue(context.Background(), req)
	se := requireProblem(t, err, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	assert.Equal(t, "The request does not satisfy the EJBCA end entity profile: data_dn_CN, data_dn_C", se.Detail)
	assert.NotContains(t, se.Detail, "DE")
	assert.NotContains(t, se.Detail, "Acme")
	assert.Equal(t, []string{"getProfile"}, ops(*calls), "no end entity is touched")
}

func TestIssue_ProfileRefused(t *testing.T) {
	e, calls := enrollEnv(t, nil, map[string]string{"getProfile": authzFault})

	_, _, err := enrollProvider(t).Issue(context.Background(), signRequest(e, t, pkcs10(t, "alice")))
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Contains(t, se.Detail, attr.NameClientKeystore)
	assert.Equal(t, []string{"getProfile"}, ops(*calls))
}
