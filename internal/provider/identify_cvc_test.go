package provider

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/rest"
)

// terminalHolder is the search value of the holder of terminal-00001.cvc-der.
const terminalHolder = "CN=ILMTERM,C=SE"

// holderAnswers answers the first page of a CVC holder search with rows.
func holderAnswers(t *testing.T, rows ...rest.Certificate) map[string]string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"certificates": rows,
		"pagination_summary": map[string]int{"total_certs": len(rows)}})
	require.NoError(t, err)
	return map[string]string{opSearch + " 1": string(b)}
}

// otherCVC is a card verifiable certificate other than the terminal's; n
// makes it unique.
func otherCVC(t *testing.T, n int) []byte {
	return append(cvcFixture(t, "dv.cvc-der"), byte(n))
}

// base is an update time on a whole second.
const base = int64(1_765_000_000_000)

// at is a search hit of der updated ms after base.
func at(der []byte, username string, ms int64) rest.Certificate {
	c := searchHit(der, username, testRA)
	sum := sha1.Sum(der)
	c.Fingerprint, c.UpdateTime = hex.EncodeToString(sum[:]), base+ms
	return c
}

// bodyless is a row EJBCA holds without certificate data, updated ms after
// base: EJBCA counts it on its page but leaves it out.
func bodyless(n int, ms int64) rest.Certificate {
	return rest.Certificate{Fingerprint: fmt.Sprintf("%040d", n), UpdateTime: base + ms}
}

// holderSearch is a fake EJBCA certificate search over rows, as EJBCA runs
// it: rows sort by update time with ties in stored order (reversed on every second request with
// flipTies, as EJBCA has no tiebreaker), the page size is clamped to clamp,
// rows without certificate data are counted but left out, and total_certs
// counts the rows read up to and on the page. With query set, only that QUERY
// value finds rows. Before answering search n (from 1), before(n, h) may
// change the rows; search failAt is answered with a body that is not JSON.
type holderSearch struct {
	mu       sync.Mutex
	rows     []rest.Certificate
	clamp    int
	query    string
	flipTies bool
	before   func(n int, h *holderSearch)
	failAt   int
	requests []searchRequest
}

type searchRequest struct {
	Criteria []struct {
		Property, Value, Operation string
	} `json:"criteria"`
	Pagination struct {
		PageSize    int `json:"page_size"`
		CurrentPage int `json:"current_page"`
	} `json:"pagination"`
}

func (h *holderSearch) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	var req searchRequest
	if json.Unmarshal(raw, &req) != nil {
		http.Error(w, "not a search", http.StatusBadRequest)
		return
	}
	h.requests = append(h.requests, req)
	if h.before != nil {
		h.before(len(h.requests), h)
	}
	if len(h.requests) == h.failAt {
		_, _ = io.WriteString(w, "not json")
		return
	}
	query := ""
	for _, c := range req.Criteria {
		if c.Property == "QUERY" {
			query = c.Value
		}
	}
	var found []rest.Certificate
	for _, c := range h.rows {
		if h.query == "" || h.query == query {
			found = append(found, c)
		}
	}
	if h.flipTies && len(h.requests)%2 == 0 {
		slices.Reverse(found)
	}
	slices.SortStableFunc(found, func(a, b rest.Certificate) int { return cmp.Compare(a.UpdateTime, b.UpdateTime) })
	answer := map[string]any{"certificates": []rest.Certificate{}, "pagination_summary": map[string]int{"total_certs": len(found)}}
	if req.Pagination.CurrentPage != -1 {
		size := min(req.Pagination.PageSize, cmp.Or(h.clamp, req.Pagination.PageSize))
		from := min((req.Pagination.CurrentPage-1)*size, len(found))
		page := found[from:min(from+size, len(found))]
		served := []rest.Certificate{}
		for _, c := range page {
			if c.Base64Cert != "" {
				served = append(served, c)
			}
		}
		answer = map[string]any{"certificates": served, "pagination_summary": map[string]int{"total_certs": from + len(page)}}
	}
	_ = json.NewEncoder(w).Encode(answer)
}

// identifyHolder identifies der against h and returns the username or the
// error.
func identifyHolder(t *testing.T, h *holderSearch, der []byte) (string, error) {
	t.Helper()
	e := startEJBCAHandler(t, h, acceptOwnClientCA)
	resp, err := enrollProvider(t).Identify(context.Background(), identifyRequest(e, t, der))
	if err != nil {
		return "", err
	}
	username, _ := attr.MetaValue(resp.Meta, attr.NameMetaEjbcaUsername)
	return username, nil
}

// pageSizes returns the page size of each page read of h, and 0 for a
// count.
func pageSizes(h *holderSearch) []int {
	var out []int
	for _, r := range h.requests {
		if r.Pagination.CurrentPage == -1 {
			out = append(out, 0)
			continue
		}
		out = append(out, r.Pagination.PageSize)
	}
	return out
}

func TestIdentify_CVC(t *testing.T) {
	term := cvcFixture(t, "terminal-00001.cvc-der")
	e, calls := enrollEnv(t, nil, holderAnswers(t, searchHit(otherCVC(t, 0), "ee-other", testRA), searchHit(term, "ee-term", testRA)))

	resp, err := enrollProvider(t).Identify(context.Background(), identifyRequest(e, t, term))
	require.NoError(t, err)
	assert.Equal(t, attr.CertificateMeta("ee-term", testRA), resp.Meta)

	require.Equal(t, []string{opSearch}, ops(*calls))
	assert.JSONEq(t, `{"criteria":[`+
		`{"property":"QUERY","value":"`+terminalHolder+`","operation":"EQUAL"},`+
		`{"property":"CA","value":"Management CA","operation":"EQUAL"}],`+
		`"pagination":{"page_size":100,"current_page":1},`+
		`"sort":{"property":"UPDATE_TIME","operation":"ASC"}}`, string((*calls)[0].raw))
}

func TestIdentify_CVCHolderScan(t *testing.T) {
	term := cvcFixture(t, "terminal-00001.cvc-der")
	others := func(n int) []rest.Certificate {
		var out []rest.Certificate
		for i := range n {
			out = append(out, at(otherCVC(t, i), "ee-term", int64(i+1)*1_000))
		}
		return out
	}
	t.Run("not found in one page", func(t *testing.T) {
		h := &holderSearch{rows: others(2)}
		_, err := identifyHolder(t, h, term)
		_ = requireProblem(t, err, http.StatusNotFound, "CERTIFICATE_NOT_FOUND")
		assert.Equal(t, []int{100, 0}, pageSizes(h))
	})
	t.Run("page size clamped by EJBCA", func(t *testing.T) {
		h := &holderSearch{clamp: 2, rows: append(others(3), at(term, "ee-term", 9_000))}
		username, err := identifyHolder(t, h, term)
		require.NoError(t, err)
		assert.Equal(t, "ee-term", username)
		assert.Equal(t, []int{100, 0, 0, 2, 2}, pageSizes(h), "read again at the size EJBCA served")
	})
	t.Run("not found over several pages", func(t *testing.T) {
		h := &holderSearch{clamp: 2, rows: others(5)}
		_, err := identifyHolder(t, h, term)
		_ = requireProblem(t, err, http.StatusNotFound, "CERTIFICATE_NOT_FOUND")
		assert.Equal(t, []int{100, 0, 0, 2, 2, 2, 0}, pageSizes(h))
	})
	t.Run("page cap 1, certificates minutes apart", func(t *testing.T) {
		h := &holderSearch{clamp: 1, rows: []rest.Certificate{at(otherCVC(t, 1), "ee-term", 1_000), at(term, "ee-term", 121_000)}}
		username, err := identifyHolder(t, h, term)
		require.NoError(t, err)
		assert.Equal(t, "ee-term", username)
	})
	t.Run("ties reordered between reads", func(t *testing.T) {
		h := &holderSearch{clamp: 2, flipTies: true, rows: []rest.Certificate{
			at(otherCVC(t, 1), "ee-term", 5_100), at(otherCVC(t, 2), "ee-term", 5_100),
			at(otherCVC(t, 3), "ee-term", 5_100), at(term, "ee-term", 5_100)}}
		username, err := identifyHolder(t, h, term)
		require.NoError(t, err)
		assert.Equal(t, "ee-term", username)
	})
	t.Run("a read row moves during the pass", func(t *testing.T) {
		// The first row moves after the terminal before page 2 is read: the
		// terminal shifts onto page 1, the moved row comes back twice, and
		// the pass is read again.
		h := &holderSearch{clamp: 2, rows: []rest.Certificate{at(otherCVC(t, 1), "ee-term", 1_000),
			at(otherCVC(t, 2), "ee-term", 2_000), at(term, "ee-term", 3_000), at(otherCVC(t, 3), "ee-term", 4_000)}}
		h.before = func(n int, h *holderSearch) {
			if n == 5 {
				h.rows[0].UpdateTime = base + 10_000
			}
		}
		username, err := identifyHolder(t, h, term)
		require.NoError(t, err)
		assert.Equal(t, "ee-term", username)
		assert.Len(t, h.requests, 8)
	})
	t.Run("the count changes during the pass", func(t *testing.T) {
		h := &holderSearch{clamp: 2, rows: others(3)}
		h.before = func(n int, h *holderSearch) {
			if n == 6 {
				h.rows = append(h.rows, at(otherCVC(t, 9), "ee-term", 5_000))
			}
		}
		_, err := identifyHolder(t, h, term)
		_ = requireProblem(t, err, http.StatusNotFound, "CERTIFICATE_NOT_FOUND")
		assert.Len(t, h.requests, 10, "one pass more")
	})
	t.Run("changed on every pass", func(t *testing.T) {
		h := &holderSearch{clamp: 2, rows: others(3)}
		h.before = func(n int, h *holderSearch) {
			if n > 2 && h.requests[n-1].Pagination.CurrentPage == -1 {
				h.rows = append(h.rows, at(otherCVC(t, 10+n), "ee-term", 5_000))
			}
		}
		_, err := identifyHolder(t, h, term)
		se := requireProblem(t, err, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR")
		assert.Contains(t, se.Detail, "identify the certificate again")
	})
	t.Run("certificates without data, no match", func(t *testing.T) {
		for name, h := range map[string]*holderSearch{
			"one page":      {rows: []rest.Certificate{bodyless(1, 1_000), at(otherCVC(t, 1), "ee-term", 2_000)}},
			"several pages": {clamp: 2, rows: append(others(3), bodyless(1, 500))},
		} {
			t.Run(name, func(t *testing.T) {
				_, err := identifyHolder(t, h, term)
				se := requireProblem(t, err, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR")
				assert.Contains(t, se.Detail, "without certificate data")
			})
		}
	})
	t.Run("certificates without data, a match", func(t *testing.T) {
		h := &holderSearch{clamp: 2, rows: []rest.Certificate{bodyless(1, 1_000), bodyless(2, 2_000), at(term, "ee-term", 3_000)}}
		username, err := identifyHolder(t, h, term)
		require.NoError(t, err)
		assert.Equal(t, "ee-term", username)
	})
	t.Run("a read of the pass fails", func(t *testing.T) {
		// Requests 3 to 6: the count before, pages 1 and 2, the count after.
		for _, n := range []int{3, 4, 6} {
			h := &holderSearch{clamp: 2, rows: others(3), failAt: n}
			_, err := identifyHolder(t, h, term)
			se := requireProblem(t, err, http.StatusBadGateway, "UPSTREAM_ERROR")
			assert.NotContains(t, se.Detail, "not json")
			assert.Len(t, h.requests, n)
		}
	})
	t.Run("empty", func(t *testing.T) {
		h := &holderSearch{}
		_, err := identifyHolder(t, h, term)
		_ = requireProblem(t, err, http.StatusNotFound, "CERTIFICATE_NOT_FOUND")
		assert.Equal(t, []int{100, 0}, pageSizes(h))
	})
}

func TestSearchHolder_EscapedDN(t *testing.T) {
	term := cvcFixture(t, "terminal-00001.cvc-der")
	for name, query := range map[string]string{
		"backslash as LIKE escape": `CN=PA\\+B,C=CZ`,
		"no LIKE escape":           `CN=PA\+B,C=CZ`,
	} {
		t.Run(name, func(t *testing.T) {
			h := &holderSearch{query: query, rows: []rest.Certificate{at(term, "ee-term", 1_000)}}
			e := startEJBCAHandler(t, h, acceptOwnClientCA)
			_, clients, err := enrollProvider(t).connect(e.attrs(t, e.serverCA))
			require.NoError(t, err)
			defer clients.Close()
			username, err := identify(context.Background(), clients, identified{der: term, holder: `CN=PA\+B,C=CZ`}, testRA)
			require.NoError(t, err)
			assert.Equal(t, "ee-term", username)
		})
	}
}

func TestHolderDN(t *testing.T) {
	// The DNs EJBCA 9.4.2 stored for these holder references.
	for chr, want := range map[string]string{
		"SEILMTERM00001": "CN=ILMTERM,C=SE",
		"CZPA+B00007":    `CN=PA\+B,C=CZ`,
		`CZPA\=B00007`:   `CN=PA\=B,C=CZ`,
		`CZPA\+B00007`:   `CN=PA\+B,C=CZ`,
		`CZA+B\=C00007`:  `CN=A\+B\=C,C=CZ`,
		`CZ\#PAB00007`:   `CN=\#PAB,C=CZ`,
		"CZPA<B00007":    `CN=PA\<B,C=CZ`,
		"CZPA>B00007":    `CN=PA\>B,C=CZ`,
		"CZ PAB00007":    "CN=PAB,C=CZ",
		"CZPA B00007":    "CN=PA B,C=CZ",
		"CZPA#B00007":    "CN=PA#B,C=CZ",
		"CZPA/B00007":    "CN=PA/B,C=CZ",
		"CZpab00007":     "CN=pab,C=CZ",
		"CZMÜLLER00007":  "CN=MÜLLER,C=CZ",
		"CZÆØÅ00007":     "CN=ÆØÅ,C=CZ",
	} {
		got, ok := holderDN(chr)
		assert.True(t, ok, chr)
		assert.Equal(t, want, got, chr)
	}
	for _, chr := range []string{"CZÜ0007", "12ILMTERM00001", "czILMTERM00001", "CZÆØÅÆØÅÆØÅÆ00001", "CZILM\x00TERM00001"} {
		_, ok := holderDN(chr)
		assert.False(t, ok, chr)
	}
}

func TestHolderQueries(t *testing.T) {
	assert.Equal(t, []string{terminalHolder}, holderQueries(terminalHolder))
	assert.Equal(t, []string{`CN=PA\\+B,C=CZ`, `CN=PA\+B,C=CZ`}, holderQueries(`CN=PA\+B,C=CZ`))
}

func TestIdentify_CVCSharedSerial(t *testing.T) {
	// EJBCA gives many CVCs of one CA the same serial number: only the
	// certificate itself tells them apart.
	term := cvcFixture(t, "terminal-00001.cvc-der")
	twin := searchHit(otherCVC(t, 0), "ee-twin", testRA)
	twin.SerialNumber = "00001"
	ours := searchHit(term, "ee-term", testRA)
	ours.SerialNumber = "00001"

	e, _ := enrollEnv(t, nil, holderAnswers(t, twin, ours))
	resp, err := enrollProvider(t).Identify(context.Background(), identifyRequest(e, t, term))
	require.NoError(t, err)
	assert.Equal(t, attr.CertificateMeta("ee-term", testRA), resp.Meta)

	answers := holderAnswers(t, twin)
	answers[opSearch+" -1"] = `{"certificates":[],"pagination_summary":{"total_certs":1}}`
	e, _ = enrollEnv(t, nil, answers)
	_, err = enrollProvider(t).Identify(context.Background(), identifyRequest(e, t, term))
	_ = requireProblem(t, err, http.StatusNotFound, "CERTIFICATE_NOT_FOUND")
}

func TestIdentify_CVCProfileMismatch(t *testing.T) {
	term := cvcFixture(t, "terminal-00001.cvc-der")
	for name, ra := range map[string]attr.RAProfile{
		"other end entity profile":  {EEP: attr.NameID{ID: 99}, CP: testRA.CP},
		"other certificate profile": {EEP: testRA.EEP, CP: attr.NameID{ID: 99}},
	} {
		t.Run(name, func(t *testing.T) {
			e, calls := enrollEnv(t, nil, holderAnswers(t, searchHit(term, "ee-term", ra)))
			_, err := enrollProvider(t).Identify(context.Background(), identifyRequest(e, t, term))
			se := requireProblem(t, err, http.StatusNotFound, "CERTIFICATE_NOT_FOUND")
			assert.Equal(t, detailNotIdentified, se.Detail)
			assert.Len(t, *calls, 1)
		})
	}
}

func TestIdentify_CVCSearchRefused(t *testing.T) {
	term := cvcFixture(t, "terminal-00001.cvc-der")
	short := holderAnswers(t, searchHit(otherCVC(t, 0), "ee-other", testRA))
	short[opSearch+" -1"] = "not json"
	for name, answers := range map[string]map[string]string{
		"page":  {opSearch + " 1": "not json"},
		"count": short,
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := enrollEnv(t, nil, answers)
			_, err := enrollProvider(t).Identify(context.Background(), identifyRequest(e, t, term))
			se := requireProblem(t, err, http.StatusBadGateway, "UPSTREAM_ERROR")
			assert.NotContains(t, se.Detail, "not json")
		})
	}
}

func TestIdentify_MalformedCVC(t *testing.T) {
	term := cvcFixture(t, "terminal-00001.cvc-der")
	for name, der := range map[string][]byte{
		"request":         cvcFixture(t, "request-00001.cvreq"),
		"numeric country": bytes.Replace(term, []byte("SEILMTERM00001"), []byte("12ILMTERM00001"), 1),
		"invalid UTF-8":   bytes.Replace(term, []byte("SEILMTERM00001"), []byte("SEILM\xffERM00001"), 1),
		// Fourteen bytes, but five characters.
		"short in characters": bytes.Replace(term, []byte("SEILMTERM00001"), []byte("SE\U0001F600\U0001F600\U0001F600"), 1),
	} {
		t.Run(name, func(t *testing.T) {
			require.NotEqual(t, term, der)
			e, calls := enrollEnv(t, nil, nil)
			_, err := enrollProvider(t).Identify(context.Background(), identifyRequest(e, t, der))
			se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
			assert.Equal(t, detailNotCVC, se.Detail)
			assert.Empty(t, *calls)
		})
	}
}
