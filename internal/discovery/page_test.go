package discovery

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/discovery/v2"
	sdk "github.com/OmniTrustILM/go-sdk/connector/provider/discovery/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/config"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/rest"
)

// testNow is the connector's clock in tests; a run initiated then pins
// testPin.
var (
	testNow = time.UnixMilli(1_700_001_000_250).UTC()
	testPin = int64(1_700_001_000_000)
)

// t0 is a whole second before testPin that test rows are updated from.
const t0 = int64(1_700_000_000_000)

var (
	x509DER = mustRead("testdata/x509.der")
	cvcDER  = mustRead("../cvc/testdata/terminal-00001.cvc-der")
)

func mustRead(name string) []byte {
	b, err := os.ReadFile(name)
	if err != nil {
		panic(err)
	}
	return b
}

// ejbcaRow is a certificate the fake EJBCA holds. A nil der is a row EJBCA
// counts but leaves out of its pages, as it does a row without a stored
// certificate.
type ejbcaRow struct {
	fp      string
	updated int64
	der     []byte
	status  int
}

// rowsAt returns X.509 rows updated at the given times, with distinct
// fingerprints in order.
func rowsAt(updated ...int64) []ejbcaRow {
	rows := make([]ejbcaRow, len(updated))
	for i, u := range updated {
		rows[i] = ejbcaRow{fp: fmt.Sprintf("%040x", i+1), updated: u, der: x509DER, status: 20}
	}
	return rows
}

type criterion struct {
	Property  string `json:"property"`
	Value     string `json:"value"`
	Operation string `json:"operation"`
}

// searchCall is one request the fake EJBCA received; Page -1 is a count.
type searchCall struct {
	Criteria []criterion
	Page     int
	Size     int
	Sorted   bool
}

func (c searchCall) count() bool { return c.Page == -1 }

type fakeEJBCA struct {
	rows  []ejbcaRow
	clamp int
	// hook runs first on request n (from 1); true means it answered.
	hook func(n int, w http.ResponseWriter, r *http.Request) bool
	// change edits the rows before request changeAt is answered.
	changeAt int
	change   func(rows []ejbcaRow)
	seed     uint64
	stable   bool
	rnd      *rand.Rand
	mu       sync.Mutex
	calls    []searchCall
}

type serverOption func(*fakeEJBCA)

// withClamp makes EJBCA serve at most n rows a page, whatever was asked.
func withClamp(n int) serverOption { return func(f *fakeEJBCA) { f.clamp = n } }

// withSeed sets the seed of the order of rows sharing an update time.
func withSeed(seed uint64) serverOption { return func(f *fakeEJBCA) { f.seed = seed } }

// withStableTies keeps rows sharing an update time in the order given.
func withStableTies() serverOption { return func(f *fakeEJBCA) { f.stable = true } }

// withChange edits the rows before request n is answered.
func withChange(n int, change func(rows []ejbcaRow)) serverOption {
	return func(f *fakeEJBCA) { f.changeAt, f.change = n, change }
}

// withHook lets a test answer a request itself.
func withHook(h func(n int, w http.ResponseWriter, r *http.Request) bool) serverOption {
	return func(f *fakeEJBCA) { f.hook = h }
}

// searchServer starts a fake EJBCA certificate search over rows and returns a
// provider that reaches it, with page size 3, and the requests it records.
// The fake applies UPDATE_TIME AFTER and BEFORE strictly, sorts by update
// time with ties in a new seeded order each request, and answers counts.
func searchServer(t *testing.T, rows []ejbcaRow, opts ...serverOption) (*Provider, *[]searchCall) {
	t.Helper()
	f := &fakeEJBCA{rows: slices.Clone(rows), seed: 1}
	for _, o := range opts {
		o(f)
	}
	f.rnd = rand.New(rand.NewPCG(f.seed, 2)) //nolint:gosec // test order, not security
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	p := New(nil, config.Config{HTTPTimeout: 5 * time.Second, SearchPageSize: 3})
	p.now = func() time.Time { return testNow }
	p.connect = func(attr.Authority) (*rest.Client, func(), error) {
		return rest.New(srv.Client(), srv.URL), func() {}, nil
	}
	return p, &f.calls
}

func (f *fakeEJBCA) serve(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Criteria   []criterion `json:"criteria"`
		Pagination struct {
			PageSize    int `json:"page_size"`
			CurrentPage int `json:"current_page"`
		} `json:"pagination"`
		Sort *struct {
			Property  string `json:"property"`
			Operation string `json:"operation"`
		} `json:"sort"`
	}
	if r.URL.Path != "/v2/certificate/search" || json.NewDecoder(r.Body).Decode(&req) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	call := searchCall{Criteria: req.Criteria, Page: req.Pagination.CurrentPage, Size: req.Pagination.PageSize,
		Sorted: req.Sort != nil && req.Sort.Property == "UPDATE_TIME" && req.Sort.Operation == "ASC"}
	f.mu.Lock()
	f.calls = append(f.calls, call)
	n := len(f.calls)
	if n == f.changeAt {
		f.change(f.rows)
	}
	f.mu.Unlock()
	if f.hook != nil && f.hook(n, w, r) {
		return
	}
	rows, ok := f.match(req.Criteria)
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if call.count() {
		_ = json.NewEncoder(w).Encode(map[string]any{"certificates": []any{},
			"pagination_summary": map[string]int{"total_certs": len(rows)}})
		return
	}
	size := call.Size
	if f.clamp > 0 {
		size = min(size, f.clamp)
	}
	from := min((call.Page-1)*size, len(rows))
	read := rows[from:min(from+size, len(rows))]
	certs := []rest.Certificate{}
	for _, row := range read {
		if row.der != nil {
			certs = append(certs, rest.Certificate{Fingerprint: row.fp, IssuerDN: "CN=Test CA", Username: "user-" + row.fp,
				EndEntityProfileID: 1, CertificateProfileID: 2, Status: row.status, UpdateTime: row.updated,
				Base64Cert: base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString(row.der)))})
		}
	}
	// As EJBCA: the summary echoes the page size asked for and totals the
	// rows read, those without a stored certificate included.
	summary := map[string]int{"page_size": call.Size, "current_page": call.Page}
	if len(read) > 0 {
		summary["total_certs"] = call.Size*(call.Page-1) + len(read)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"certificates": certs, "pagination_summary": summary})
}

// match returns the rows the UPDATE_TIME criteria select, sorted by update
// time. A date not in whole seconds fails, as in EJBCA.
func (f *fakeEJBCA) match(criteria []criterion) ([]ejbcaRow, bool) {
	after, before := int64(-1<<62), int64(1<<62)
	for _, c := range criteria {
		if c.Property != "UPDATE_TIME" {
			continue
		}
		at, err := time.Parse("2006-01-02T15:04:05Z", c.Value)
		if err != nil {
			return nil, false
		}
		if c.Operation == "AFTER" {
			after = at.UnixMilli()
		} else {
			before = at.UnixMilli()
		}
	}
	var rows []ejbcaRow
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, row := range f.rows {
		if row.updated > after && row.updated < before {
			rows = append(rows, row)
		}
	}
	if !f.stable {
		f.rnd.Shuffle(len(rows), func(i, j int) { rows[i], rows[j] = rows[j], rows[i] })
	}
	slices.SortStableFunc(rows, func(a, b ejbcaRow) int { return cmp.Compare(a.updated, b.updated) })
	return rows, true
}

// fullRun is the checkpoint a full run initiated at testNow starts from.
func fullRun(sc scope) checkpoint {
	return checkpoint{Version: checkpointVersion, RunID: testRunID, Scope: sc.fingerprint, Pin: testPin,
		Page: 1, Size: 3}
}

func drainRequest(t *testing.T, cp checkpoint, b bounds) *mdl.DiscoveryDrainRequestDto {
	t.Helper()
	items, after := int32(b.items), cp.Seq
	return &mdl.DiscoveryDrainRequestDto{RunId: testRunID, Resources: certificates, Checkpoint: cp.encode(),
		Attributes: runAttributes(t), DeliveryModes: []string{string(mdl.DISCOVERYDELIVERYMODE_CHECKPOINTED)},
		AfterSequence: &after, MaxItems: &items, MaxBytes: &b.bytes}
}

// results serves one page from cp and returns it with its checkpoint.
func results(t *testing.T, p *Provider, cp checkpoint, b bounds) (*mdl.DiscoveryResultsResponseDto, checkpoint) {
	t.Helper()
	resp, err := p.Results(context.Background(), drainRequest(t, cp, b))
	require.NoError(t, err)
	next, err := decodeCheckpoint(resp.Checkpoint, testRunID, testScope(t), sdk.ErrInvalidRequest)
	require.NoError(t, err)
	assert.Equal(t, next.Seq, resp.HighestSequence)
	assert.Equal(t, !next.Done, resp.More)
	return resp, next
}

// drainAll serves pages from cp until more is false and returns every item.
func drainAll(t *testing.T, p *Provider, cp checkpoint, b bounds) []mdl.DiscoveredItemDto {
	t.Helper()
	var items []mdl.DiscoveredItemDto
	for range 1000 {
		resp, next := results(t, p, cp, b)
		items = append(items, resp.Items...)
		if !resp.More {
			return items
		}
		cp = next
	}
	t.Fatal("the run did not end")
	return nil
}

func refs(items []mdl.DiscoveredItemDto) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.UniqueRef
	}
	return out
}

func fps(rows []ejbcaRow) []string {
	var out []string
	for _, r := range rows {
		if r.der != nil {
			out = append(out, r.fp)
		}
	}
	return out
}

// requireOnce asserts that items deliver each row with a certificate once,
// with sequences dense from first.
func requireOnce(t *testing.T, rows []ejbcaRow, items []mdl.DiscoveredItemDto, first int64) {
	t.Helper()
	assert.ElementsMatch(t, fps(rows), refs(items))
	for i, it := range items {
		assert.Equal(t, first+int64(i), it.Sequence)
	}
}

var wide = bounds{items: 1000, bytes: maxPageBytes}

// seeds is the number of tie orders a test runs under.
const seeds = 40

func TestPager_FullRunDeliversEachRowOnce(t *testing.T) {
	// Groups sharing a millisecond are no larger than a page and no older row
	// shares a page with them in the second before: offsets cannot split them.
	rows := rowsAt(0, t0, t0, t0+500, t0+3000, t0+3000, t0+3000, t0+3001, t0+3500, t0+6000, t0+6000,
		t0+6200, t0+9000, t0+9000, t0+9000, t0+9999)
	for seed := range uint64(seeds) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			p, calls := searchServer(t, rows, withSeed(seed))
			items := drainAll(t, p, fullRun(testScope(t)), bounds{items: 2, bytes: maxPageBytes})

			requireOnce(t, rows, items, 1)
			assert.True(t, (*calls)[len(*calls)-1].count(), "the run ends on a count")
			for i, c := range *calls {
				if c.count() {
					require.Positive(t, i)
					assert.False(t, (*calls)[i-1].count(), "a count follows a page read")
				} else {
					assert.True(t, c.Sorted)
				}
			}
		})
	}
}

func TestPager_KeysetDedupeAtTiedMillisecond(t *testing.T) {
	rows := rowsAt(t0+7, t0+7, t0+7, t0+7, t0+7)
	for seed := range uint64(seeds) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			p, _ := searchServer(t, rows, withSeed(seed))
			p.cfg.SearchPageSize = 5
			cp := fullRun(testScope(t))
			cp.Size = 5

			first, cp := results(t, p, cp, bounds{items: 2, bytes: maxPageBytes})
			require.Len(t, first.Items, 2)
			assert.Equal(t, t0+7, cp.Cursor)
			assert.ElementsMatch(t, refs(first.Items), cp.Seen)

			rest, _ := results(t, p, cp, wide)
			assert.Len(t, rest.Items, 3)
			requireOnce(t, rows, append(first.Items, rest.Items...), 1)
		})
	}
}

func TestPager_GroupSpanningPagesDelivered(t *testing.T) {
	// Four rows share t0+5 behind one row: no page of three holds them all.
	rows := rowsAt(t0+1, t0+5, t0+5, t0+5, t0+5, t0+6)
	logs := captureWarnings(t)
	p, _ := searchServer(t, rows, withStableTies())

	items := drainAll(t, p, fullRun(testScope(t)), wide)

	requireOnce(t, rows, items, 1)
	assert.Contains(t, logs.String(), "certificates sharing one update time span EJBCA pages")
}

func TestPager_BurstKeepsPage(t *testing.T) {
	// Twelve rows within one second: the lower bound of the query stays.
	rows := rowsAt(t0+1, t0+2, t0+3, t0+4, t0+5, t0+6, t0+7, t0+8, t0+9, t0+10, t0+11, t0+12)
	p, calls := searchServer(t, rows)

	items := drainAll(t, p, fullRun(testScope(t)), wide)

	requireOnce(t, rows, items, 1)
	page := 0
	for _, c := range *calls {
		if c.count() || c.Size == 1 {
			continue
		}
		assert.GreaterOrEqual(t, c.Page, page, "no page read goes back")
		page = c.Page
	}
	assert.LessOrEqual(t, len(*calls), 17, "each page is read at most twice, plus probes and the end")
}

func TestPager_ShiftProbe(t *testing.T) {
	rows := rowsAt(t0+1, t0+2, t0+3, t0+4, t0+5, t0+6, t0+7, t0+8, t0+9)
	var cp checkpoint
	// Before the second call reads, row 2 is updated past the pin and leaves
	// the query: every later row moves one place up, row 4 onto page 1.
	p, calls := searchServer(t, rows, withChange(3, func(rows []ejbcaRow) { rows[1].updated = testPin + 1 }))

	first, cp := results(t, p, fullRun(testScope(t)), bounds{items: 3, bytes: maxPageBytes})
	require.Equal(t, fps(rows[:3]), refs(first.Items))
	require.Equal(t, 2, cp.Page)
	require.Len(t, *calls, 2)

	rest := drainAll(t, p, cp, wide)

	assert.Equal(t, fps(rows[3:]), refs(rest))
	assert.Equal(t, []int{2, 3, 1}, []int{(*calls)[2].Page, (*calls)[3].Page, (*calls)[4].Page},
		"page 2, the probe of the row before it, then page 1 again")
	assert.Equal(t, 1, (*calls)[3].Size)
}

func TestPager_ShiftProbeOnEmptyPage(t *testing.T) {
	rows := rowsAt(t0+1, t0+2, t0+3, t0+4)
	// Before the second call reads, row 1 leaves the query: row 4 moves onto
	// page 1 and page 2 comes back empty, with a count of 3.
	p, calls := searchServer(t, rows, withChange(3, func(rows []ejbcaRow) { rows[0].updated = testPin + 1 }))

	first, cp := results(t, p, fullRun(testScope(t)), bounds{items: 3, bytes: maxPageBytes})
	require.Equal(t, fps(rows[:3]), refs(first.Items))
	require.Equal(t, 2, cp.Page)

	next, cp := results(t, p, cp, wide)

	assert.Equal(t, fps(rows[3:]), refs(next.Items))
	assert.Equal(t, []int{2, 3, 1}, []int{(*calls)[2].Page, (*calls)[3].Page, (*calls)[4].Page},
		"empty page 2, the probe of the row before it, then page 1 again")
	assert.Equal(t, 1, (*calls)[3].Size)
	assert.True(t, cp.Done)
}

func TestPager_ShiftProbeFindsDeliveredRowGone(t *testing.T) {
	rows := rowsAt(t0+1, t0+2, t0+3, t0+4)
	// Before the second call reads, rows 2 and 3 leave the query: row 4 moves
	// onto page 1, and page 2 and the row before it both come back empty.
	p, _ := searchServer(t, rows, withChange(3, func(rows []ejbcaRow) {
		rows[1].updated, rows[2].updated = testPin+1, testPin+1
	}))

	first, cp := results(t, p, fullRun(testScope(t)), bounds{items: 3, bytes: maxPageBytes})
	require.Equal(t, fps(rows[:3]), refs(first.Items))
	require.Equal(t, 2, cp.Page)

	next, cp := results(t, p, cp, wide)

	assert.Equal(t, fps(rows[3:]), refs(next.Items))
	assert.True(t, cp.Done)
}

func TestPager_PageWithNothingNewAdvancesPage(t *testing.T) {
	rows := rowsAt(t0+1, t0+2, t0+3, t0+4)
	p, calls := searchServer(t, rows)
	cp := fullRun(testScope(t))
	cp.Cursor, cp.Seen = t0+3, []string{rows[2].fp}

	resp, _ := results(t, p, cp, bounds{items: 1, bytes: maxPageBytes})

	assert.Equal(t, []string{rows[3].fp}, refs(resp.Items))
	require.GreaterOrEqual(t, len(*calls), 2)
	assert.Equal(t, 1, (*calls)[0].Page)
	assert.Equal(t, 2, (*calls)[1].Page)
	assert.Equal(t, (*calls)[0].Criteria, (*calls)[1].Criteria, "same cursor")
}

func TestPager_ShortPageDoesNotEndRun(t *testing.T) {
	rows := rowsAt(t0+1, t0+2, t0+3, t0+4, t0+5, t0+6, t0+7)
	for i := 1; i <= 5; i++ {
		rows[i].der = nil
	}
	p, calls := searchServer(t, rows, withClamp(3))

	items := drainAll(t, p, fullRun(testScope(t)), wide)

	requireOnce(t, rows, items, 1)
	reads := slices.DeleteFunc(slices.Clone(*calls), func(c searchCall) bool { return c.Size == 1 && !c.count() }) // no probes
	beyond := false
	for i, c := range reads[:len(reads)-1] {
		if i > 0 && c.count() && reads[i+1].Page == reads[i-1].Page+1 {
			beyond = true
		}
	}
	assert.True(t, beyond, "an empty page with rows counted beyond it moves to the next page")
	assert.True(t, (*calls)[len(*calls)-1].count())
}

func TestPager_ClampedPageSizeKept(t *testing.T) {
	// Rows updated in one second; EJBCA serves two rows a page of three.
	rows := rowsAt(t0+1, t0+2, t0+3, t0+4, t0+5, t0+6, t0+7, t0+8)
	p, calls := searchServer(t, rows, withClamp(2))

	first, cp := results(t, p, fullRun(testScope(t)), bounds{items: 2, bytes: maxPageBytes})
	assert.Equal(t, []int{2, 2}, []int{cp.Size, cp.Clamp}, "the page size EJBCA served")
	n := len(*calls)
	items := drainAll(t, p, cp, bounds{items: 2, bytes: maxPageBytes})

	requireOnce(t, rows, append(first.Items, items...), 1)
	for _, c := range (*calls)[n:] {
		if !c.count() {
			assert.LessOrEqual(t, c.Size, 2, "later reads ask for the served size")
		}
	}
	assert.Less(t, len(*calls), 20, "no restarts")
}

func TestPager_ShortFirstPageIsNoClamp(t *testing.T) {
	rows := rowsAt(t0+1, t0+2)
	p, _ := searchServer(t, rows)

	resp, cp := results(t, p, fullRun(testScope(t)), wide)

	assert.Equal(t, fps(rows), refs(resp.Items))
	assert.Equal(t, []int{3, 0}, []int{cp.Size, cp.Clamp})
}

func TestPager_CutRereadsTheRest(t *testing.T) {
	rows := rowsAt(t0+1, t0+2, t0+3, t0+4, t0+5, t0+6)
	one, err := sizeOf(mustItem(t, rows[0]), false)
	require.NoError(t, err)

	// maxItems cuts the first EJBCA page; maxBytes cuts the second, read after
	// a page of rows delivered before, with the cursor where it was.
	for name, tc := range map[string]struct {
		b bounds
		n int
	}{
		"maxItems": {bounds{items: 2, bytes: maxPageBytes}, 2},
		"maxBytes": {bounds{items: 1000, bytes: 2 + 3*one + 2}, 3},
	} {
		t.Run(name, func(t *testing.T) {
			p, _ := searchServer(t, rows)
			first, cp := results(t, p, fullRun(testScope(t)), tc.b)
			assert.Equal(t, fps(rows[:tc.n]), refs(first.Items))
			assert.Equal(t, rows[tc.n-1].updated, cp.Cursor)
			assert.Equal(t, []string{rows[tc.n-1].fp}, cp.Seen)

			rest := drainAll(t, p, cp, wide)
			assert.Equal(t, fps(rows[tc.n:]), refs(rest))
			requireOnce(t, rows, append(first.Items, rest...), 1)
		})
	}
}

func mustItem(t *testing.T, row ejbcaRow) mdl.DiscoveredItemDto {
	t.Helper()
	it, err := item(rest.Certificate{Fingerprint: row.fp, Username: "user-" + row.fp, IssuerDN: "CN=Test CA",
		EndEntityProfileID: 1, CertificateProfileID: 2, Status: row.status, UpdateTime: row.updated}, row.der, 1)
	require.NoError(t, err)
	return it
}

func TestPager_CutBetweenGroups(t *testing.T) {
	rows := rowsAt(t0+1, t0+2, t0+5, t0+5, t0+5, t0+6)
	p, _ := searchServer(t, rows)
	p.cfg.SearchPageSize = 10
	cp := fullRun(testScope(t))
	cp.Size = 10

	// maxItems 3 lands inside the group at t0+5: the page ends before it.
	first, cp := results(t, p, cp, bounds{items: 3, bytes: maxPageBytes})
	assert.Equal(t, fps(rows[:2]), refs(first.Items))
	assert.Equal(t, t0+2, cp.Cursor)

	next, _ := results(t, p, cp, bounds{items: 3, bytes: maxPageBytes})
	assert.ElementsMatch(t, fps(rows[2:5]), refs(next.Items), "the whole group in one call")

	// The first new group of a page is split rather than never delivered.
	p, _ = searchServer(t, rows[2:5])
	p.cfg.SearchPageSize = 10
	cp = fullRun(testScope(t))
	cp.Size = 10
	split, cp := results(t, p, cp, bounds{items: 2, bytes: maxPageBytes})
	assert.Len(t, split.Items, 2)
	assert.Len(t, cp.Seen, 2)
	rest := drainAll(t, p, cp, wide)
	requireOnce(t, rows[2:5], append(split.Items, rest...), 1)
}

func TestPager_ItemTooLargeForEmptyPage(t *testing.T) {
	p, _ := searchServer(t, rowsAt(t0+1))
	_, err := p.Results(context.Background(), drainRequest(t, fullRun(testScope(t)), bounds{items: 10, bytes: 100}))
	se := requireProblem(t, err, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	assert.Contains(t, se.Detail, "maxBytes")
}

// oversizedOn answers request n with more than the REST client accepts.
func oversizedOn(n int) serverOption {
	return withHook(func(i int, w http.ResponseWriter, _ *http.Request) bool {
		if i != n {
			return false
		}
		_, _ = w.Write([]byte(`{"certificates":[],"pad":"` + strings.Repeat("x", rest.MaxResponseBytes) + `"}`))
		return true
	})
}

func TestPager_HalvedSizeKeptForPageOnly(t *testing.T) {
	rows := rowsAt(t0+1, t0+2, t0+3, t0+4, t0+5, t0+6, t0+7, t0+8)
	p, calls := searchServer(t, rows, oversizedOn(1))
	p.cfg.SearchPageSize = 4
	cp := fullRun(testScope(t))
	cp.Size = 4

	first, cp := results(t, p, cp, bounds{items: 3, bytes: maxPageBytes})
	assert.Equal(t, 2, cp.Size, "the halved size is kept for the page numbers")
	assert.Equal(t, []int{4, 2}, []int{(*calls)[0].Size, (*calls)[1].Size})

	n := len(*calls)
	rest := drainAll(t, p, cp, wide)
	assert.Equal(t, 4, (*calls)[n].Size, "the next call reads at the configured size")
	requireOnce(t, rows, append(first.Items, rest...), 1)
}

func TestPager_HalvedPageConverted(t *testing.T) {
	rows := rowsAt(t0+1, t0+2, t0+3, t0+4, t0+5, t0+6, t0+7, t0+8, t0+9, t0+10)
	p, calls := searchServer(t, rows)
	p.cfg.SearchPageSize = 4
	// Pages 1 and 2 at size 2 held rows delivered before.
	cp := fullRun(testScope(t))
	cp.Cursor, cp.Seen, cp.Page, cp.Size, cp.Seq = t0+4, []string{rows[3].fp}, 3, 2, 4

	items := drainAll(t, p, cp, wide)

	assert.Equal(t, []int{2, 4}, []int{(*calls)[0].Page, (*calls)[0].Size}, "page 3 at size 2 is page 2 at size 4")
	requireOnce(t, rows[4:], items, 5)
}

func TestPageAt(t *testing.T) {
	for _, tc := range []struct{ page, from, to, want int }{
		{1, 100, 100, 1},
		{7, 100, 100, 7},
		{3, 100, 50, 3},
		{1, 100, 50, 1},
		{5, 50, 100, 3},
		{4, 50, 100, 2},
		{2, 50, 100, 1},
		{1, 50, 100, 1},
		{4, 3, 7, 2},
	} {
		assert.Equal(t, tc.want, pageAt(tc.page, tc.from, tc.to), "%+v", tc)
	}
	// Under a silent clamp c ≤ from, page p at from starts at (p−1)·min(from, c);
	// the page returned never starts later.
	for from := 1; from <= 12; from++ {
		for to := 1; to <= 12; to++ {
			for c := 1; c <= 12; c++ {
				for page := 1; page <= 20; page++ {
					got := pageAt(page, from, to)
					assert.LessOrEqual(t, (got-1)*min(to, c), (page-1)*min(from, c), "page %d %d→%d clamp %d", page, from, to, c)
				}
			}
		}
	}
}

func TestPager_CVCTyped(t *testing.T) {
	rows := rowsAt(t0+1, t0+2)
	rows[1].der = cvcDER
	p, _ := searchServer(t, rows)

	items := drainAll(t, p, fullRun(testScope(t)), wide)

	require.Len(t, items, 2)
	for i, want := range []mdl.CertificateType{mdl.CERTIFICATETYPE_X_509, mdl.CERTIFICATETYPE_CVC} {
		c := items[i].Payload.DiscoveredCertificateDto
		require.NotNil(t, c)
		assert.Equal(t, mdl.RESOURCE_CERTIFICATES, c.Resource)
		assert.Equal(t, base64.StdEncoding.EncodeToString(rows[i].der), c.CertificateData)
		require.NotNil(t, c.CertificateType)
		assert.Equal(t, want, *c.CertificateType)
	}
}

func TestPager_UndecodableRowSkipped(t *testing.T) {
	rows := rowsAt(t0+1, t0+2, t0+3, t0+4)
	rows[1].der = []byte("not a certificate")
	rows[2].fp, rows[2].updated = "", rows[1].updated // at the cursor once row 2 is skipped
	logs := captureWarnings(t)
	p, _ := searchServer(t, rows, withStableTies()) // the row without fingerprint is read again at the cursor

	resp, cp := results(t, p, fullRun(testScope(t)), wide)

	assert.Equal(t, []string{rows[0].fp, rows[3].fp}, refs(resp.Items))
	assert.Equal(t, int64(2), cp.Skipped)
	assert.Equal(t, int64(2), cp.Seq)
	assert.Equal(t, rows[3].updated, cp.Cursor)
	assert.Contains(t, logs.String(), rows[1].fp)
	bad := base64.StdEncoding.EncodeToString(rows[1].der)
	assert.NotContains(t, logs.String(), bad[:12])
	assert.NotContains(t, logs.String(), "certificateData")
}

func TestPager_SeenOverflow(t *testing.T) {
	at := make([]int64, maxSeen+1)
	for i := range at {
		at[i] = t0 + 3
	}
	p, _ := searchServer(t, rowsAt(at...))
	p.cfg.SearchPageSize = 2 * maxSeen
	p.cfg.HTTPTimeout = time.Minute // reading this many rows is slow under the race detector

	_, err := p.Results(context.Background(), drainRequest(t, fullRun(testScope(t)), bounds{items: 2 * maxSeen, bytes: maxPageBytes}))
	se := requireProblem(t, err, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	assert.Equal(t, "more than 1400 certificates share one update time in EJBCA; the discovery cannot page through them", se.Detail)
}

func metaOf(t *testing.T, it mdl.DiscoveredItemDto) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, m := range it.Meta {
		v := m.MetadataAttributeV3
		require.NotNil(t, v)
		require.Len(t, v.Content, 1)
		out[v.Name] = v.Content[0].StringAttributeContentV3.Data
	}
	return out
}

func TestPager_ItemMeta(t *testing.T) {
	rows := rowsAt(t0+1, t0+2, t0+3, t0+4)
	for i, s := range []int{20, 21, 40, 60} {
		rows[i].status = s
	}
	p, _ := searchServer(t, rows)

	items := drainAll(t, p, fullRun(testScope(t)), wide)

	require.Len(t, items, 4)
	for i, status := range []string{"ACTIVE", "ACTIVE", "REVOKED", "60"} {
		assert.Equal(t, map[string]string{
			attr.NameMetaEjbcaUsername: "user-" + rows[i].fp, attr.NameMetaEndEntityProfileID: "1",
			attr.NameMetaCertificateProfileID: "2", attr.NameMetaIssuerDN: "CN=Test CA", attr.NameMetaStatus: status,
		}, metaOf(t, items[i]))
	}
}

// failOn answers request n with status and a body EJBCA might send.
func failOn(n, status int) serverOption {
	return withHook(func(i int, w http.ResponseWriter, _ *http.Request) bool {
		if i != n {
			return false
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error_code":` + fmt.Sprint(status) + `,"error_message":"secret EJBCA text"}`))
		return true
	})
}

func TestPager_FailureAfterProgressEndsPage(t *testing.T) {
	rows := rowsAt(t0+1, t0+2, t0+3, t0+4, t0+5, t0+6)
	logs := captureWarnings(t)
	p, _ := searchServer(t, rows, failOn(2, http.StatusInternalServerError))

	resp, cp := results(t, p, fullRun(testScope(t)), wide)
	assert.Equal(t, fps(rows[:2]), refs(resp.Items), "row 3 is held back with its update-time group")
	assert.False(t, cp.Done)
	assert.Contains(t, logs.String(), "UPSTREAM_ERROR")
	assert.NotContains(t, logs.String(), "secret")

	p, _ = searchServer(t, rows, failOn(1, http.StatusInternalServerError))
	_, err := p.Results(context.Background(), drainRequest(t, fullRun(testScope(t)), wide))
	se := requireProblem(t, err, http.StatusBadGateway, "UPSTREAM_ERROR")
	assert.NotContains(t, se.Detail, "secret")
}

// stallOn holds request n until the client gives up.
func stallOn(n int) serverOption {
	return withHook(func(i int, _ http.ResponseWriter, r *http.Request) bool {
		if i != n {
			return false
		}
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
		return true
	})
}

func TestPager_ReadBudget(t *testing.T) {
	rows := rowsAt(t0+1, t0+2, t0+3, t0+4, t0+5, t0+6)

	t.Run("soft budget spent", func(t *testing.T) {
		var clock atomic.Int64
		clock.Store(testNow.UnixMilli())
		p, calls := searchServer(t, rows, withHook(func(n int, _ http.ResponseWriter, _ *http.Request) bool {
			if n == 1 {
				clock.Add(maxReadBudget.Milliseconds())
			}
			return false
		}))
		p.now = func() time.Time { return time.UnixMilli(clock.Load()) }
		resp, _ := results(t, p, fullRun(testScope(t)), wide)
		assert.Equal(t, fps(rows[:2]), refs(resp.Items))
		assert.Len(t, *calls, 1, "no read starts after the soft budget")
	})
	t.Run("slow read after progress", func(t *testing.T) {
		p, _ := searchServer(t, rows, stallOn(2))
		p.readBudget = 300 * time.Millisecond
		resp, _ := results(t, p, fullRun(testScope(t)), wide)
		assert.Equal(t, fps(rows[:2]), refs(resp.Items))
	})
	t.Run("slow first read", func(t *testing.T) {
		p, _ := searchServer(t, rows, stallOn(1))
		p.readBudget = 300 * time.Millisecond
		_, err := p.Results(context.Background(), drainRequest(t, fullRun(testScope(t)), wide))
		se := requireProblem(t, err, http.StatusServiceUnavailable, "CONNECTION_FAILED")
		assert.Equal(t, "EJBCA did not answer in time", se.Detail)
	})
}
