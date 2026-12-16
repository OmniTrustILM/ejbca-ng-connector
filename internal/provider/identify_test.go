package provider

import (
	"context"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/rest"
)

const notX509 = "the certificate is not a valid X.509 certificate"

// searchHit is the search result of der issued to username under the
// profiles of ra; EJBCA encodes the certificate twice.
func searchHit(der []byte, username string, ra attr.RAProfile) rest.Certificate {
	return rest.Certificate{
		Username: username, EndEntityProfileID: ra.EEP.ID, CertificateProfileID: ra.CP.ID,
		Base64Cert: double(der),
	}
}

// searchAnswer is a certificate search answer holding hits.
func searchAnswer(t *testing.T, hits ...rest.Certificate) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"certificates": hits,
		"pagination_summary": map[string]int{"total_certs": len(hits)}})
	require.NoError(t, err)
	return string(b)
}

func identifyRequest(e *ejbcaEnv, t *testing.T, der []byte) *mdl.CertificateIdentificationRequestDtoV3 {
	t.Helper()
	return mdl.NewCertificateIdentificationRequestDtoV3(e.attrs(t, e.serverCA), enrollRAProfile(attr.UsernameCN),
		base64.StdEncoding.EncodeToString(der))
}

func TestIdentify_Match(t *testing.T) {
	ca := issue(t, "issuing-ca", nil, true)
	cert := issue(t, "alice", ca, false).cert
	other := issue(t, "bob", ca, false).cert.Raw
	e, calls := enrollEnv(t, nil, map[string]string{opSearch: searchAnswer(t,
		searchHit(other, "ee-bob", testRA), searchHit(cert.Raw, "ee-alice", testRA))})

	resp, err := enrollProvider(t).Identify(context.Background(), identifyRequest(e, t, cert.Raw))
	require.NoError(t, err)
	assert.Equal(t, attr.CertificateMeta("ee-alice", testRA), resp.Meta)

	require.Equal(t, []string{opSearch}, ops(*calls))
	assert.JSONEq(t, fmt.Sprintf(`{"criteria":[`+
		`{"property":"QUERY","value":"%s","operation":"EQUAL"},`+
		`{"property":"CA","value":"Management CA","operation":"EQUAL"}],`+
		`"pagination":{"page_size":100,"current_page":1},`+
		`"sort":{"property":"UPDATE_TIME","operation":"ASC"}}`, searchSerial(cert.SerialNumber)), string((*calls)[0].raw))
}

func TestIdentify_SingleEncodedCertificate(t *testing.T) {
	cert := issue(t, "alice", nil, false).cert.Raw
	hit := searchHit(cert, "ee-alice", testRA)
	hit.Base64Cert = base64.StdEncoding.EncodeToString(cert)
	e, _ := enrollEnv(t, nil, map[string]string{opSearch: searchAnswer(t, hit)})

	resp, err := enrollProvider(t).Identify(context.Background(), identifyRequest(e, t, cert))
	require.NoError(t, err)
	assert.Equal(t, attr.CertificateMeta("ee-alice", testRA), resp.Meta)
}

func TestIdentify_ProfileMismatch(t *testing.T) {
	cert := issue(t, "alice", nil, false).cert.Raw
	for name, ra := range map[string]attr.RAProfile{
		"other end entity profile":  {EEP: attr.NameID{ID: 6}, CP: testRA.CP},
		"other certificate profile": {EEP: testRA.EEP, CP: attr.NameID{ID: 10}},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := enrollEnv(t, nil, map[string]string{opSearch: searchAnswer(t, searchHit(cert, "ee-alice", ra))})
			_, err := enrollProvider(t).Identify(context.Background(), identifyRequest(e, t, cert))
			_ = requireProblem(t, err, http.StatusNotFound, "CERTIFICATE_NOT_FOUND")
		})
	}
}

func TestIdentify_NoResult(t *testing.T) {
	cert := issue(t, "alice", nil, false).cert.Raw
	for name, answer := range map[string]string{
		"empty search":   searchAnswer(t),
		"other cert":     searchAnswer(t, searchHit(issue(t, "bob", nil, false).cert.Raw, "ee-bob", testRA)),
		"not base64":     searchAnswer(t, rest.Certificate{Username: "ee-x", Base64Cert: "!!!"}),
		"no certificate": `{"certificates":[{"username":"ee-x"}],"pagination_summary":{"total_certs":1}}`,
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := enrollEnv(t, nil, map[string]string{opSearch: answer})
			_, err := enrollProvider(t).Identify(context.Background(), identifyRequest(e, t, cert))
			_ = requireProblem(t, err, http.StatusNotFound, "CERTIFICATE_NOT_FOUND")
		})
	}
}

func TestIdentify_SearchRefused(t *testing.T) {
	cert := issue(t, "alice", nil, false).cert.Raw
	e, _ := enrollEnv(t, nil, map[string]string{opSearch: "not json"})
	_, err := enrollProvider(t).Identify(context.Background(), identifyRequest(e, t, cert))
	_ = requireProblem(t, err, http.StatusBadGateway, "UPSTREAM_ERROR")
}

func TestIdentify_InvalidInput(t *testing.T) {
	for name, mutate := range map[string]func(*mdl.CertificateIdentificationRequestDtoV3){
		"not X.509":     func(r *mdl.CertificateIdentificationRequestDtoV3) { r.Certificate = "Zm9v" },
		"not base64":    func(r *mdl.CertificateIdentificationRequestDtoV3) { r.Certificate = "!!!" },
		"no RA profile": func(r *mdl.CertificateIdentificationRequestDtoV3) { r.RaProfileAttributes = nil },
		"no authority":  func(r *mdl.CertificateIdentificationRequestDtoV3) { r.AuthorityAttributes = nil },
	} {
		t.Run(name, func(t *testing.T) {
			e, calls := enrollEnv(t, nil, nil)
			req := identifyRequest(e, t, issue(t, "alice", nil, false).cert.Raw)
			mutate(req)
			_, err := enrollProvider(t).Identify(context.Background(), req)
			_ = requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
			assert.Empty(t, *calls)
		})
	}
}

func TestSearchSerial_PaddedForEJBCA(t *testing.T) {
	// EJBCA reads a query as a hex serial number only from 8 characters on.
	assert.Equal(t, "0000001A", searchSerial(big.NewInt(0x1a)))
	assert.Equal(t, "1A2B3C4D5E6F", searchSerial(big.NewInt(0x1a2b3c4d5e6f)))
}

func TestIdentify_ShortSerialPadded(t *testing.T) {
	cert := leafUnder(t, pkix.Name{CommonName: "issuing-ca"}.ToRDNSequence(), 0x1a)
	e, calls := enrollEnv(t, nil, map[string]string{opSearch: searchAnswer(t, searchHit(cert.Raw, "ee-alice", testRA))})

	_, err := enrollProvider(t).Identify(context.Background(), identifyRequest(e, t, cert.Raw))
	require.NoError(t, err)
	assert.Contains(t, string((*calls)[0].raw), `"value":"0000001A"`)
}

// TestIdentify_ManyMatches: EJBCA also finds the certificates of an end entity
// named like the serial number, so the certificate can be on a later page.
func TestIdentify_ManyMatches(t *testing.T) {
	cert := issue(t, "alice", nil, false).cert.Raw
	h := &holderSearch{}
	for n := range 120 {
		h.rows = append(h.rows, at(otherCVC(t, n), "ee-other", int64(n)))
	}
	h.rows = append(h.rows, at(cert, "ee-alice", 1000))
	username, err := identifyHolder(t, h, cert)
	require.NoError(t, err)
	assert.Equal(t, "ee-alice", username)
}
