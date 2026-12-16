//go:build integration

package integration

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	amdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	mdl "github.com/OmniTrustILM/go-sdk/connector/model/discovery/v2"
	"github.com/google/uuid"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr/attrtest"
)

const (
	discoveriesPath = "/v2/discoveryProvider/discoveries"
	discoveredCount = 8
	// pinWait outlasts the second a run's pin is truncated to, so certificates
	// changed just before a run belong to it.
	pinWait = 2 * time.Second
)

// discovered is the suite's set of certificates on the discovery
// certificate profile, issued once for every discovery test.
var discovered struct {
	once   sync.Once
	ready  bool
	before time.Time // just before the first was issued
	certs  []*x509.Certificate
}

// discoveryCertificates issues discoveredCount certificates on the discovery
// certificate profile in a tight loop, once.
func discoveryCertificates(t *testing.T) []*x509.Certificate {
	t.Helper()
	discovered.once.Do(func() {
		f := newFlow(t, st.ejbca.CPDiscovery, st.ejbca.IssuingCA, "it-disc-")
		discovered.before = time.Now()
		for range discoveredCount {
			req := f.signRequest(pkcs10For(t, unique("disc")), amdl.CERTIFICATEREQUESTFORMAT_PKCS10)
			discovered.certs = append(discovered.certs, certificate(t, f.issue(req, http.StatusOK).CertificateData))
		}
		time.Sleep(pinWait)
		discovered.ready = true
	})
	if !discovered.ready {
		t.Fatal("the discovery certificates could not be issued")
	}
	return discovered.certs
}

// discoveryRun is one discovery run, its calls sent to A and B in turn.
type discoveryRun struct {
	t     *testing.T
	id    string
	attrs []mdl.RequestAttribute
	n     int
}

// newRun returns a run on the discovery certificate profile with extra run
// attributes.
func newRun(t *testing.T, extra ...amdl.RequestAttribute) *discoveryRun {
	return newRunOn(t, st.ejbca.CPDiscovery, extra...)
}

// newRunOn returns a run on the certificate profile cp with extra run
// attributes.
func newRunOn(t *testing.T, cp nameID, extra ...amdl.RequestAttribute) *discoveryRun {
	e := st.ejbca
	in := append([]amdl.RequestAttribute{
		attrtest.Authority(uuid.NewString(), "EJBCA integration", authorityAttrs(e, adminKeystore(e))...),
		attrtest.Objects(attr.NameDiscoveryCPs, attr.NameID{ID: cp.ID, Name: cp.Name}),
	}, extra...)
	return &discoveryRun{t: t, id: uuid.NewString(), attrs: toDiscovery(t, in)}
}

func toDiscovery(t *testing.T, in []amdl.RequestAttribute) []mdl.RequestAttribute {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	return decode[[]mdl.RequestAttribute](t, raw)
}

var checkpointed = []string{string(mdl.DISCOVERYDELIVERYMODE_CHECKPOINTED)}

func (r *discoveryRun) post(op string, body any) (int, []byte) {
	r.t.Helper()
	r.n++
	c := st.a
	if r.n%2 == 0 {
		c = st.b
	}
	return post(r.t, c, discoveriesPath+"/"+op, body)
}

// initiate starts the run, incremental from since when it is not zero.
func (r *discoveryRun) initiate(since time.Time) (int, []byte) {
	r.t.Helper()
	req := mdl.DiscoveryInitiateRequestDto{RunId: r.id, Resources: []mdl.Resource{mdl.RESOURCE_CERTIFICATES},
		Attributes: r.attrs, DeliveryModes: checkpointed}
	if !since.IsZero() {
		req.DiscoverSince = &since
	}
	return r.post("initiate", req)
}

// start initiates the run and returns its checkpoint.
func (r *discoveryRun) start(since time.Time) []mdl.MetadataAttribute {
	r.t.Helper()
	status, body := r.initiate(since)
	if status != http.StatusOK && status != http.StatusAccepted {
		r.t.Fatalf("initiate: HTTP %d %s", status, body)
	}
	return decode[mdl.DiscoveryInitiateResponseDto](r.t, body).Checkpoint
}

func (r *discoveryRun) runRequest(cp []mdl.MetadataAttribute) mdl.DiscoveryRunRequestDto {
	return mdl.DiscoveryRunRequestDto{RunId: r.id, Resources: []mdl.Resource{mdl.RESOURCE_CERTIFICATES},
		Checkpoint: cp, Attributes: r.attrs, DeliveryModes: checkpointed}
}

func (r *discoveryRun) status(cp []mdl.MetadataAttribute) mdl.DiscoveryStatusResponseDto {
	r.t.Helper()
	status, body := r.post("status", r.runRequest(cp))
	if status != http.StatusOK {
		r.t.Fatalf("status: HTTP %d %s", status, body)
	}
	return decode[mdl.DiscoveryStatusResponseDto](r.t, body)
}

// results reads the page after seq, of at most maxItems items when it is
// not zero.
func (r *discoveryRun) results(cp []mdl.MetadataAttribute, seq int64, maxItems int32) mdl.DiscoveryResultsResponseDto {
	r.t.Helper()
	req := mdl.DiscoveryDrainRequestDto{RunId: r.id, Resources: []mdl.Resource{mdl.RESOURCE_CERTIFICATES},
		Checkpoint: cp, Attributes: r.attrs, DeliveryModes: checkpointed, AfterSequence: &seq}
	if maxItems > 0 {
		req.MaxItems = &maxItems
	}
	status, body := r.post("results", req)
	if status != http.StatusOK {
		r.t.Fatalf("results after %d: HTTP %d %s", seq, status, body)
	}
	return decode[mdl.DiscoveryResultsResponseDto](r.t, body)
}

// drain reads every page from cp after seq until the run has no more.
func (r *discoveryRun) drain(cp []mdl.MetadataAttribute, seq int64) []mdl.DiscoveredItemDto {
	r.t.Helper()
	var items []mdl.DiscoveredItemDto
	for range 100 {
		page := r.results(cp, seq, 0)
		items = append(items, page.Items...)
		cp, seq = page.Checkpoint, page.HighestSequence
		if !page.More {
			return items
		}
	}
	r.t.Fatal("the run did not end within 100 pages")
	return nil
}

// totalEstimate returns the certificates the run counted at initiate.
func totalEstimate(t *testing.T, s mdl.DiscoveryStatusResponseDto) int64 {
	t.Helper()
	if s.Progress == nil {
		t.Fatal("status without progress")
	}
	p, ok := s.Progress.ByResource[string(mdl.RESOURCE_CERTIFICATES)]
	if !ok || p.TotalEstimate == nil {
		t.Fatal("status without a total estimate")
	}
	return *p.TotalEstimate
}

// delivered is a discovered certificate: its serial number and status meta.
type delivered struct {
	serial, status string
}

// readItems checks that items carry sequence numbers from first on, each
// certificate once, and returns them by serial number.
func readItems(t *testing.T, items []mdl.DiscoveredItemDto, first int64) map[string]delivered {
	t.Helper()
	out := map[string]delivered{}
	for i, it := range items {
		if it.Sequence != first+int64(i) {
			t.Errorf("item %d has sequence %d, want %d", i, it.Sequence, first+int64(i))
		}
		p := it.Payload.DiscoveredCertificateDto
		if p == nil {
			t.Fatalf("item %d is not a certificate", it.Sequence)
		}
		der, err := base64.StdEncoding.DecodeString(p.CertificateData)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		serial := fmt.Sprintf("%X", cert.SerialNumber)
		if _, dup := out[serial]; dup {
			t.Errorf("certificate %s delivered twice", serial)
		}
		raw, err := json.Marshal(it.Meta)
		if err != nil {
			t.Fatal(err)
		}
		status, _ := attr.MetaValue(decode[[]amdl.MetadataAttribute](t, raw), attr.NameMetaStatus)
		out[serial] = delivered{serial: serial, status: status}
	}
	return out
}

func requireDeliveredSet(t *testing.T, got map[string]delivered, certs []*x509.Certificate) {
	t.Helper()
	if len(got) != len(certs) {
		t.Errorf("delivered %d certificates, want %d", len(got), len(certs))
	}
	for _, c := range certs {
		if _, ok := got[fmt.Sprintf("%X", c.SerialNumber)]; !ok {
			t.Errorf("certificate %X not delivered", c.SerialNumber)
		}
	}
}

func TestDiscovery_FullThenIncremental(t *testing.T) {
	certs := discoveryCertificates(t)
	r := newRun(t)
	cp := r.start(time.Time{})
	if got := totalEstimate(t, r.status(cp)); got != discoveredCount {
		t.Errorf("initiate counted %d certificates, want %d", got, discoveredCount)
	}
	full := readItems(t, r.drain(cp, 0), 1)
	requireDeliveredSet(t, full, certs)
	for serial, d := range full {
		if d.status != string(attr.DiscoveryActive) {
			t.Errorf("certificate %s has status %q, want %s", serial, d.status, attr.DiscoveryActive)
		}
	}

	// Revoke a certificate of its own, on another profile, so the shared
	// discovery set stays untouched for the other tests.
	f := newFlow(t, st.ejbca.CPTest, st.ejbca.IssuingCA, "it-inc-")
	since := time.Now()
	revoked := certificate(t, f.issue(f.signRequest(pkcs10For(t, unique("inc")), amdl.CERTIFICATEREQUESTFORMAT_PKCS10),
		http.StatusOK).CertificateData)
	time.Sleep(pinWait)
	if status, body := f.revoke(revoked.Raw, nil); status != http.StatusNoContent {
		t.Fatalf("revoke: HTTP %d %s", status, body)
	}
	time.Sleep(pinWait)
	inc := newRunOn(t, st.ejbca.CPTest)
	incremental := readItems(t, inc.drain(inc.start(since), 0), 1)
	got, ok := incremental[fmt.Sprintf("%X", revoked.SerialNumber)]
	if !ok || got.status != string(attr.DiscoveryRevoked) {
		t.Errorf("incremental run delivered the revoked certificate as %+v (found %t), want %s", got, ok, attr.DiscoveryRevoked)
	}
}

func TestDiscovery_IssuedAfter(t *testing.T) {
	certs := discoveryCertificates(t)
	for _, tc := range []struct {
		name  string
		after time.Time
		want  int
	}{
		{"an hour ago", time.Now().Add(-time.Hour), len(certs)},
		{"in an hour", time.Now().Add(time.Hour), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRun(t, attrtest.DateTime(attr.NameDiscoveryIssuedAfter, tc.after))
			cp := r.start(time.Time{})
			if got := totalEstimate(t, r.status(cp)); got != int64(tc.want) {
				t.Errorf("initiate counted %d, want %d", got, tc.want)
			}
			if got := readItems(t, r.drain(cp, 0), 1); len(got) != tc.want {
				t.Errorf("delivered %d certificates, want %d", len(got), tc.want)
			}
		})
	}
}

func TestDiscovery_UnknownFilterName(t *testing.T) {
	r := newRun(t, attrtest.Objects(attr.NameDiscoveryCAs, attr.NameID{ID: 4242, Name: "NoSuchCA"}))
	status, body := r.initiate(time.Time{})
	requireProblem(t, status, body, http.StatusUnprocessableEntity, "VALIDATION_FAILED",
		"CA, end entity profile or certificate profile")
}

func TestDiscovery_SearchProtocolDisabled(t *testing.T) {
	e := st.ejbca
	e.setProtocol(t, protoRESTv2, false)
	t.Cleanup(func() { e.setProtocol(t, protoRESTv2, true) })
	status, body := newRun(t).initiate(time.Time{})
	requireProblem(t, status, body, http.StatusUnprocessableEntity, "VALIDATION_FAILED", `"`+protoRESTv2+`"`)
}

func TestDiscovery_StatusStopResume(t *testing.T) {
	certs := discoveryCertificates(t)
	r := newRun(t)
	cp := r.start(time.Time{})
	first := r.results(cp, 0, 3)
	if !first.More || len(first.Items) == 0 {
		t.Fatalf("first page: %d items, more %t", len(first.Items), first.More)
	}
	cp = first.Checkpoint
	s := r.status(cp)
	if s.State != mdl.DISCOVERYRUNSTATE_RUNNING || s.HighestSequence != first.HighestSequence {
		t.Errorf("status after the first page: %s at %d, want running at %d", s.State, s.HighestSequence, first.HighestSequence)
	}
	if status, body := r.post("stop", r.runRequest(cp)); status != http.StatusOK {
		t.Fatalf("stop: HTTP %d %s", status, body)
	}
	if status, body := r.post("resume", r.runRequest(cp)); status != http.StatusOK && status != http.StatusAccepted {
		t.Fatalf("resume: HTTP %d %s", status, body)
	}
	rest := r.drain(cp, first.HighestSequence)
	all := readItems(t, append(first.Items, rest...), 1)
	requireDeliveredSet(t, all, certs)
}
