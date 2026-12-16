package rest_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/rest"
)

// liveCertificate is the revoked certificate of the search answers EJBCA CE
// gave: extra keys such as certificateProfile and invalidity_date are ignored.
var liveCertificate = rest.Certificate{
	Fingerprint: "4d3c6d72640cbbf42f6a71697b7dde36699da405", IssuerDN: "CN=ILM Integration CA,O=Integration Test",
	SerialNumber: "7E10872F9A868102A768B036F1DDD7951E88299D", Username: "it-cap-cdd1d08f",
	CertificateProfileID: 70001, EndEntityProfileID: 70011, Status: 40, UpdateTime: 1797281541623,
	Base64Cert: "TUlJQjREQ0NBWWFnQXdJQkFnSVVmaENITDVxR2dRS25hTEEyOGQzWGxSNklLWjB3Q2dZSUtvWkl6ajBFQXdJdwpPREViTUJrR0ExVUVBd3dTU1V4TklFbHVkR1ZuY21GMGFXOXVJRU5CTVJrd0Z3WURWUVFLREJCSmJuUmxaM0poCmRHbHZiaUJVWlhOME1CNFhEVEkyTVRJeE5ESXdOVEV6TUZvWERUSTRNVEl4TXpJd05URXlPVm93SnpFWU1CWUcKQTFVRUF3d1BhWFF0WTJGd0xXTmtaREZrTURobU1Rc3dDUVlEVlFRR0V3SkRXakJaTUJNR0J5cUdTTTQ5QWdFRwpDQ3FHU000OUF3RUhBMElBQkpMSzlWbUphb2FNckpOVWY4ejR5TUlRUkgxczJkSWtRemV0MDRQSXVVMlpzSC9TCmVWcDg0anQyZlJ1bjJBS2tXcUl3T0NmQzY1SXRTM015TTFaeExuMmpmekI5TUF3R0ExVWRFd0VCL3dRQ01BQXcKSHdZRFZSMGpCQmd3Rm9BVTlBaWlEQW9wTmRGSmlyYnY4MlEyRXkzc212a3dIUVlEVlIwbEJCWXdGQVlJS3dZQgpCUVVIQXdJR0NDc0dBUVVGQndNRU1CMEdBMVVkRGdRV0JCUXVnK1E0dlhFdDg4OWE3cGwrRFI2d09UejR3VEFPCkJnTlZIUThCQWY4RUJBTUNCc0F3Q2dZSUtvWkl6ajBFQXdJRFNBQXdSUUlnSlZSWFN4aHlRMk9CSElMcEJPRXUKTEZlZys4TWZhV29WanlyU3NDRVBvaWNDSVFDTzdzckNsUjNseS9HN25LSWhPQnVIeVJXM0RaaHpXVVhBcGdKRwpHK25aNkE9PQ==",
}

func TestSearchBySerial(t *testing.T) {
	answer, err := os.ReadFile("testdata/search-response.json")
	require.NoError(t, err)
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/base/v2/certificate/search", r.URL.Path)
		body, _ = io.ReadAll(r.Body)
		_, _ = w.Write(answer)
	}))
	defer srv.Close()

	got, err := rest.New(srv.Client(), srv.URL+"/base").SearchBySerial(context.Background(),
		"7E10872F9A868102A768B036F1DDD7951E88299D", "ILMIssuingCA")
	require.NoError(t, err)

	assert.JSONEq(t, `{"criteria":[`+
		`{"property":"QUERY","value":"7E10872F9A868102A768B036F1DDD7951E88299D","operation":"EQUAL"},`+
		`{"property":"CA","value":"ILMIssuingCA","operation":"EQUAL"}],`+
		`"pagination":{"page_size":10,"current_page":1}}`, string(body))
	require.Len(t, got, 1)
	assert.Equal(t, liveCertificate, got[0])
}

func TestSearchBySerial_ErrorStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	_, err := rest.New(srv.Client(), srv.URL).SearchBySerial(context.Background(), "01", "Unknown CA")
	var se *rest.StatusError
	require.ErrorAs(t, err, &se)
	assert.Equal(t, http.StatusBadRequest, se.Status)
}

// searchServer answers every search with answer(n) (n counts requests from 1)
// and records the request bodies.
func searchServer(t *testing.T, answer func(n int, w http.ResponseWriter)) (*rest.Client, *[]string) {
	t.Helper()
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/v2/certificate/search", r.URL.Path)
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		answer(len(bodies), w)
	}))
	t.Cleanup(srv.Close)
	return rest.New(srv.Client(), srv.URL), &bodies
}

func serveFile(t *testing.T, name string) func(int, http.ResponseWriter) {
	t.Helper()
	answer, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	return func(_ int, w http.ResponseWriter) { _, _ = w.Write(answer) }
}

func oversized(w http.ResponseWriter) {
	_, _ = w.Write(append([]byte(`{"certificates":[]}`), []byte(strings.Repeat(" ", rest.MaxResponseBytes))...))
}

var fullQuery = rest.SearchQuery{
	CAs:           []string{"Mgmt CA", "Sub CA"},
	EEPs:          []string{"EEP"},
	CPs:           []string{"CP1", "CP2"},
	Statuses:      []string{"CERT_ACTIVE", "CERT_REVOKED"},
	IssuedAfter:   time.Date(2025, 12, 31, 23, 59, 59, 900_000_000, time.UTC),
	UpdatedAfter:  time.Date(2026, 1, 2, 4, 4, 5, 999_000_000, time.FixedZone("x", 3600)),
	UpdatedBefore: time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC),
}

const fullCriteria = `[` +
	`{"property":"CA","value":"Mgmt CA","operation":"EQUAL"},` +
	`{"property":"CA","value":"Sub CA","operation":"EQUAL"},` +
	`{"property":"END_ENTITY_PROFILE","value":"EEP","operation":"EQUAL"},` +
	`{"property":"CERTIFICATE_PROFILE","value":"CP1","operation":"EQUAL"},` +
	`{"property":"CERTIFICATE_PROFILE","value":"CP2","operation":"EQUAL"},` +
	`{"property":"STATUS","value":"CERT_ACTIVE","operation":"EQUAL"},` +
	`{"property":"STATUS","value":"CERT_REVOKED","operation":"EQUAL"},` +
	`{"property":"ISSUED_DATE","value":"2025-12-31T23:59:59Z","operation":"AFTER"},` +
	`{"property":"UPDATE_TIME","value":"2026-01-02T03:04:05Z","operation":"AFTER"},` +
	`{"property":"UPDATE_TIME","value":"2026-01-03T00:00:00Z","operation":"BEFORE"}]`

func TestSearchCertificates(t *testing.T) {
	c, bodies := searchServer(t, serveFile(t, "search-page-response.json"))

	got, err := c.SearchCertificates(context.Background(), fullQuery, 3, 2)
	require.NoError(t, err)

	require.Len(t, *bodies, 1)
	assert.JSONEq(t, `{"criteria":`+fullCriteria+`,`+
		`"pagination":{"page_size":2,"current_page":3},`+
		`"sort":{"property":"UPDATE_TIME","operation":"ASC"}}`, (*bodies)[0])
	assert.Equal(t, 3, got.Page)
	assert.Equal(t, 2, got.Size)
	assert.Equal(t, []rest.Certificate{liveCertificate}, got.Certificates)
}

func TestSearchCertificates_Rows(t *testing.T) {
	cert := `{"fingerprint":"ab","udpateTime":1}`
	for name, tc := range map[string]struct {
		body string
		want int
	}{
		// EJBCA read three rows on page 2 at size 4 and left two out.
		"rows left out":  {`{"certificates":[` + cert + `],"pagination_summary":{"page_size":4,"current_page":2,"total_certs":7}}`, 3},
		"no rows":        {`{"certificates":[],"pagination_summary":{"page_size":4,"current_page":2}}`, 0},
		"no summary":     {`{"certificates":[` + cert + `]}`, 1},
		"total too low":  {`{"certificates":[` + cert + `],"pagination_summary":{"total_certs":1}}`, 1},
		"total too high": {`{"certificates":[` + cert + `],"pagination_summary":{"total_certs":99}}`, 4},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := searchServer(t, func(_ int, w http.ResponseWriter) { _, _ = w.Write([]byte(tc.body)) })
			got, err := c.SearchCertificates(context.Background(), fullQuery, 2, 4)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got.Rows)
		})
	}
}

func TestSearchCertificates_OptionalCriteria(t *testing.T) {
	before := time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)
	for name, q := range map[string]rest.SearchQuery{
		"zero times":       {UpdatedBefore: before},
		"epoch":            {UpdatedAfter: time.Unix(0, 0), UpdatedBefore: before},
		"before the epoch": {UpdatedAfter: time.Unix(-5, 0), UpdatedBefore: before},
	} {
		t.Run(name, func(t *testing.T) {
			c, bodies := searchServer(t, serveFile(t, "search-page-response.json"))
			_, err := c.SearchCertificates(context.Background(), q, 1, 10)
			require.NoError(t, err)
			assert.JSONEq(t, `{"criteria":[{"property":"UPDATE_TIME","value":"2026-01-03T00:00:00Z","operation":"BEFORE"}],`+
				`"pagination":{"page_size":10,"current_page":1},`+
				`"sort":{"property":"UPDATE_TIME","operation":"ASC"}}`, (*bodies)[0])
		})
	}
}

func TestSearchCertificates_QueryWithoutTimes(t *testing.T) {
	c, bodies := searchServer(t, serveFile(t, "search-page-response.json"))
	_, err := c.SearchCertificates(context.Background(), rest.SearchQuery{Query: "CN=ILMTERM,C=SE", CAs: []string{"CVCA"}}, 1, 10)
	require.NoError(t, err)
	assert.JSONEq(t, `{"criteria":[`+
		`{"property":"QUERY","value":"CN=ILMTERM,C=SE","operation":"EQUAL"},`+
		`{"property":"CA","value":"CVCA","operation":"EQUAL"}],`+
		`"pagination":{"page_size":10,"current_page":1},`+
		`"sort":{"property":"UPDATE_TIME","operation":"ASC"}}`, (*bodies)[0])
}

func TestSearchCertificates_HalvesOversizedPage(t *testing.T) {
	page := serveFile(t, "search-page-response.json")
	c, bodies := searchServer(t, func(n int, w http.ResponseWriter) {
		if n < 3 {
			oversized(w)
			return
		}
		page(n, w)
	})

	got, err := c.SearchCertificates(context.Background(), fullQuery, 4, 100)
	require.NoError(t, err)

	require.Len(t, *bodies, 3)
	for i, size := range []string{"100", "50", "25"} {
		assert.Contains(t, (*bodies)[i], `"pagination":{"page_size":`+size+`,"current_page":4}`)
	}
	assert.Equal(t, 4, got.Page)
	assert.Equal(t, 25, got.Size)
	assert.Len(t, got.Certificates, 1)
}

func TestSearchCertificates_TooLargeAtSizeOne(t *testing.T) {
	c, bodies := searchServer(t, func(_ int, w http.ResponseWriter) { oversized(w) })

	_, err := c.SearchCertificates(context.Background(), fullQuery, 2, 3)

	require.ErrorIs(t, err, rest.ErrResponseTooLarge)
	require.Len(t, *bodies, 2) // sizes 3, then 1
	assert.Contains(t, (*bodies)[1], `"pagination":{"page_size":1,"current_page":2}`)
}

func TestSearchCertificates_PageSizeBelowOne(t *testing.T) {
	for _, size := range []int{0, -3} {
		c, bodies := searchServer(t, func(_ int, w http.ResponseWriter) { oversized(w) })

		_, err := c.SearchCertificates(context.Background(), fullQuery, 1, size)

		require.ErrorIs(t, err, rest.ErrInvalidPageSize)
		assert.Empty(t, *bodies, "nothing is sent")
	}
}

func TestSearchCertificates_ErrorStatus(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusInternalServerError} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			c, bodies := searchServer(t, func(_ int, w http.ResponseWriter) { w.WriteHeader(status) })
			_, err := c.SearchCertificates(context.Background(), fullQuery, 1, 100)
			var se *rest.StatusError
			require.ErrorAs(t, err, &se)
			assert.Equal(t, status, se.Status)
			assert.Len(t, *bodies, 1)
		})
	}
}

func TestCountCertificates(t *testing.T) {
	c, bodies := searchServer(t, serveFile(t, "search-count-response.json"))

	total, err := c.CountCertificates(context.Background(), fullQuery)

	require.NoError(t, err)
	assert.Equal(t, int64(1), total)
	assert.JSONEq(t, `{"criteria":`+fullCriteria+`,"pagination":{"page_size":1,"current_page":-1}}`, (*bodies)[0])
}

func TestCountCertificates_NoSummary(t *testing.T) {
	for name, body := range map[string]string{
		"no summary": `{"certificates":[]}`,
		"no total":   `{"pagination_summary":{"page_size":1}}`,
		"not JSON":   `x`,
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := searchServer(t, func(_ int, w http.ResponseWriter) { _, _ = w.Write([]byte(body)) })
			_, err := c.CountCertificates(context.Background(), fullQuery)
			require.ErrorIs(t, err, rest.ErrMalformedResponse)
		})
	}
}
