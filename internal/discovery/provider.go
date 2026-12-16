// Package discovery implements the Discovery Provider v2 interface: it
// discovers the certificates an EJBCA holds, in checkpointed delivery.
//
// The connector holds nothing between calls: each results call reads the
// certificates after the position its replayed checkpoint names and returns
// them with the next position, so any connector instance can serve a run.
package discovery

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/discovery/v2"
	sdk "github.com/OmniTrustILM/go-sdk/connector/provider/discovery/v2"
	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/config"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/rest"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/problem"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/tlstrust"
)

const checkpointed = mdl.DISCOVERYDELIVERYMODE_CHECKPOINTED

const (
	// minimumPlatform is the first ILM platform release whose Core drives
	// checkpointed delivery, the only mode this connector serves.
	minimumPlatform = "2.21.0"
	// sinceMargin is how much earlier than Core's discoverSince a run starts
	// reading, so that clocks that differ a little lose nothing.
	sinceMargin = 15 * time.Minute
	// maxReadBudget bounds a results call, which must answer within Core's
	// own response timeout with room to spare.
	maxReadBudget = 15 * time.Second
)

// EJBCA search answers mapped to fixed details.
const (
	detailProtocol = "EJBCA refused the certificate search: enable the protocol \"REST Certificate Management V2\" " +
		"in EJBCA's System Configuration and check the access rules of the client certificate in " + attr.NameClientKeystore
	detailFilters = "EJBCA refused the search filters: a selected CA, end entity profile or certificate profile " +
		"is unknown to EJBCA or not available to the client certificate"
	detailTooLarge = "EJBCA answered more than 16 MiB for one certificate"
)

// errDeadline is the cause of the deadline a results call runs under, so that
// a read it cut off is reported as EJBCA not answering in time.
var errDeadline = errors.New("discovery: read budget spent")

// Provider is the Discovery Provider v2 implementation.
type Provider struct {
	cfg        config.Config
	now        func() time.Time
	readBudget time.Duration
	// connect builds the REST client of one call and its close; tests replace it.
	connect func(attr.Authority) (*rest.Client, func(), error)
}

var _ sdk.Provider = (*Provider)(nil)

// New returns the Provider. Each call reaches EJBCA with the client
// certificate of the run's authority and the anchors of trust.
func New(trust *tlstrust.Trust, cfg config.Config) *Provider {
	return &Provider{cfg: cfg, now: time.Now, readBudget: min(maxReadBudget, cfg.HTTPTimeout),
		connect: func(a attr.Authority) (*rest.Client, func(), error) {
			clients, err := ejbca.New(a, trust, cfg)
			if err != nil {
				return nil, nil, validation(problem.FromEJBCA(err))
			}
			return clients.REST, clients.Close, nil
		}}
}

// Initiate starts a run: it pins the time that bounds the run, so certificates
// updated later are left for a later run, and counts what the run's query
// holds, which checks that EJBCA answers it. A run whose request carries
// discoverSince reads only what was updated from sinceMargin before it.
func (p *Provider) Initiate(ctx context.Context, req *mdl.DiscoveryInitiateRequestDto) (*mdl.DiscoveryInitiateResponseDto, error) {
	sc, err := readScope(req.Resources, req.Attributes, req.ResourceAttributes)
	if err != nil {
		return nil, err
	}
	if len(req.Checkpoint) > 0 {
		return nil, invalid("an initiate carries no checkpoint")
	}
	mode, err := chooseMode(req.DeliveryModes)
	if err != nil {
		return nil, err
	}
	a, client, done, err := p.open(sc)
	if err != nil {
		return nil, err
	}
	defer done()

	log := shared.LoggerFromContext(ctx)
	pin := p.now().UTC().Truncate(time.Second)
	var since int64
	if ds := req.GetDiscoverSince(); !ds.IsZero() {
		at := ds.Add(-sinceMargin).Truncate(time.Second)
		if at.After(pin) {
			log.WarnContext(ctx, "discoverSince is after the connector's clock: check the clocks of Core and the connector",
				"run_id", req.RunId, "discover_since", ds, "now", pin)
			at = pin
		}
		since = at.UnixMilli()
	}
	cp := checkpoint{Version: checkpointVersion, RunID: req.RunId, Scope: sc.fingerprint,
		Since: since, Pin: pin.UnixMilli(), Cursor: since, Page: 1, Size: p.cfg.SearchPageSize}
	if cp.Total, err = client.CountCertificates(ctx, sc.query(cp)); err != nil {
		return nil, ejbcaError(err)
	}
	log.InfoContext(ctx, "discovery run initiated", "run_id", req.RunId,
		"authority", sc.authority.Name, "authority_uuid", sc.authority.UUID, "host", a.BaseURL.Host,
		"cas", len(sc.filter.CAs), "eeps", len(sc.filter.EEPs), "cps", len(sc.filter.CPs),
		"statuses", sc.filter.Statuses, "issued_after", sc.filter.IssuedAfter,
		"since", cp.Since, "pin", cp.Pin, "total", cp.Total)
	return accepted(mode, cp.encode()), nil
}

// Status reports the run from its checkpoint, without reaching EJBCA.
func (p *Provider) Status(_ context.Context, req *mdl.DiscoveryRunRequestDto) (*mdl.DiscoveryStatusResponseDto, error) {
	_, cp, err := replay(req, sdk.ErrInvalidRequest)
	if err != nil {
		return nil, err
	}
	state := mdl.DISCOVERYRUNSTATE_RUNNING
	phase := fmt.Sprintf("delivered %d of about %d certificates EJBCA held when the run started (%d could not be read)",
		cp.Seq, cp.Total, cp.Skipped)
	if cp.Done {
		state, phase = mdl.DISCOVERYRUNSTATE_COMPLETED, "completed"
	}
	produced, total := cp.Seq, cp.Total
	return &mdl.DiscoveryStatusResponseDto{
		State:           state,
		HighestSequence: cp.Seq,
		Progress: &mdl.DiscoveryProgressDto{
			Phase: &phase,
			ByResource: map[string]mdl.DiscoveryResourceProgressDto{
				string(mdl.RESOURCE_CERTIFICATES): {Produced: &produced, TotalEstimate: &total},
			},
		},
	}, nil
}

// Results serves the next page after the replayed checkpoint.
func (p *Provider) Results(ctx context.Context, req *mdl.DiscoveryDrainRequestDto) (resp *mdl.DiscoveryResultsResponseDto, err error) {
	run := &mdl.DiscoveryRunRequestDto{RunId: req.RunId, Resources: req.Resources, Checkpoint: req.Checkpoint,
		Attributes: req.Attributes, ResourceAttributes: req.ResourceAttributes}
	sc, cp, err := replay(run, sdk.ErrInvalidRequest)
	if err != nil {
		return nil, err
	}
	if !sdk.Offers(req.DeliveryModes, checkpointed) {
		return nil, sdk.ErrCheckpointedNotOffered
	}
	if req.GetAfterSequence() != cp.Seq {
		return nil, sdk.ErrDiscoveryNotFound
	}
	if cp.Done {
		return page(cp, nil), nil
	}
	_, client, done, err := p.open(sc)
	if err != nil {
		return nil, err
	}
	defer done()

	start := p.now()
	ctx, finish := bound(ctx, p.readBudget, &err)
	defer finish()
	log := shared.LoggerFromContext(ctx)
	pg := &pager{client: client, scope: sc, limits: drainBounds(req), size: p.cfg.SearchPageSize,
		softBudget: p.readBudget * 2 / 3, now: p.now, log: log, cp: cp}
	if err := pg.fill(ctx); err != nil {
		return nil, err
	}
	level := slog.LevelDebug
	if pg.cp.Done {
		level = slog.LevelInfo
	}
	log.Log(ctx, level, "discovery page served", "run_id", req.RunId, "items", len(pg.items), "bytes", pg.bytes,
		"seq", pg.cp.Seq, "skipped", pg.cp.Skipped, "page", pg.cp.Page, "size", pg.cp.Size, "done", pg.cp.Done,
		"elapsed", p.now().Sub(start))
	return page(pg.cp, pg.items), nil
}

// Stop has nothing to halt between calls; Core keeps the checkpoint it holds.
func (p *Provider) Stop(_ context.Context, req *mdl.DiscoveryRunRequestDto) (*mdl.DiscoveryStopResponseDto, error) {
	_, cp, err := replay(req, sdk.ErrInvalidRequest)
	if err != nil {
		return nil, err
	}
	if cp.Done {
		return nil, sdk.ErrPastPointOfNoReturn
	}
	return &mdl.DiscoveryStopResponseDto{}, nil
}

// Resume continues a stopped run from the checkpoint Core holds.
func (p *Provider) Resume(_ context.Context, req *mdl.DiscoveryRunRequestDto) (*mdl.DiscoveryInitiateResponseDto, error) {
	_, cp, err := replay(req, sdk.ErrCheckpointLost)
	if err != nil {
		return nil, err
	}
	mode, err := chooseMode(req.DeliveryModes)
	if err != nil {
		return nil, err
	}
	if cp.Done {
		return nil, invalid("the discovery has already completed")
	}
	return accepted(mode, nil), nil
}

// Cancel discards nothing: the run lives only in the checkpoint Core holds. It
// does not read the authority, so a run whose authority can no longer be used
// can still be cancelled.
func (p *Provider) Cancel(_ context.Context, req *mdl.DiscoveryRunRequestDto) error {
	return checkResources(req.Resources, req.ResourceAttributes)
}

// SupportedResources lists the one resource this connector discovers.
func (*Provider) SupportedResources(context.Context) ([]mdl.DiscoverySupportedResourceDto, error) {
	return []mdl.DiscoverySupportedResourceDto{{Resource: mdl.RESOURCE_CERTIFICATES}}, nil
}

// runAttributeDefs is attr.DiscoveryAttributes in the discovery model, converted
// once.
var runAttributeDefs = sync.OnceValues(func() ([]mdl.BaseAttributeDto, error) {
	return convert[[]mdl.BaseAttributeDto](attr.DiscoveryAttributes())
})

// RunAttributes returns the run attributes attr.DiscoveryAttributes defines.
func (*Provider) RunAttributes(context.Context) ([]mdl.BaseAttributeDto, error) {
	defs, err := runAttributeDefs()
	if err != nil {
		return nil, shared.Internal("INTERNAL_SERVER_ERROR", "discovery attribute schema: %v", err)
	}
	return defs, nil
}

// ResourceAttributes returns none: the run attributes cover everything.
func (*Provider) ResourceAttributes(_ context.Context, r mdl.Resource) ([]mdl.BaseAttributeDto, error) {
	if r != mdl.RESOURCE_CERTIFICATES {
		return nil, sdk.ErrResourceNotSupported
	}
	return []mdl.BaseAttributeDto{}, nil
}

// open parses the run's authority and builds its REST client.
func (p *Provider) open(sc scope) (attr.Authority, *rest.Client, func(), error) {
	a, err := sc.authority.Authority()
	if err != nil {
		return attr.Authority{}, nil, nil, validation(err)
	}
	client, done, err := p.connect(a)
	if err != nil {
		return attr.Authority{}, nil, nil, err
	}
	return a, client, done, nil
}

// query is the run's search from cp: the filters, update times after the
// second before the cursor's (EJBCA compares whole seconds, strictly) and
// before the pin, and on a full run the issue date.
func (sc scope) query(cp checkpoint) rest.SearchQuery {
	q := rest.SearchQuery{CAs: sc.filter.CAs, EEPs: sc.filter.EEPs, CPs: sc.filter.CPs,
		UpdatedAfter:  time.UnixMilli(cp.Cursor).Truncate(time.Second).Add(-time.Second),
		UpdatedBefore: time.UnixMilli(cp.Pin)}
	for _, s := range sc.filter.Statuses {
		q.Statuses = append(q.Statuses, "CERT_"+string(s))
	}
	if cp.Since == 0 {
		q.IssuedAfter = sc.filter.IssuedAfter
	}
	return q
}

// ejbcaError maps a search or count failure to a problem without EJBCA's text.
func ejbcaError(err error) error {
	var status *rest.StatusError
	switch {
	case errors.As(err, &status) && status.Status == http.StatusForbidden:
		return invalid("%s", detailProtocol)
	case errors.As(err, &status) && status.Status == http.StatusBadRequest:
		return invalid("%s", detailFilters)
	case errors.Is(err, rest.ErrResponseTooLarge):
		return invalid("%s", detailTooLarge)
	}
	return validation(problem.FromEJBCA(err))
}

// bound runs a call under d. The returned function, deferred with the address
// of the call's error result, releases the deadline and reports a call it cut
// off as EJBCA not answering in time.
func bound(ctx context.Context, d time.Duration, errp *error) (context.Context, func()) {
	ctx, cancel := context.WithTimeoutCause(ctx, d, errDeadline)
	return ctx, func() {
		if *errp != nil && errors.Is(context.Cause(ctx), errDeadline) {
			*errp = problem.FromEJBCA(context.DeadlineExceeded)
		}
		cancel()
	}
}

// replay validates a lifecycle call and reads its checkpoint.
func replay(req *mdl.DiscoveryRunRequestDto, unreadable *shared.Error) (scope, checkpoint, error) {
	sc, err := readScope(req.Resources, req.Attributes, req.ResourceAttributes)
	if err != nil {
		return scope{}, checkpoint{}, err
	}
	cp, err := decodeCheckpoint(req.Checkpoint, req.RunId, sc, unreadable)
	return sc, cp, err
}

// chooseMode agrees checkpointed delivery, the only mode this connector serves.
// A Core that does not offer it is too old, and the refusal says which platform
// release the connector needs.
func chooseMode(offer []string) (mdl.DiscoveryDeliveryMode, error) {
	mode, err := sdk.ChooseDeliveryMode(offer, checkpointed)
	if err == nil {
		return mode, nil
	}
	offered := make([]string, 0, len(offer))
	for _, m := range sdk.OfferedDeliveryModes(offer) {
		offered = append(offered, string(m))
	}
	return "", invalid("this connector discovers in checkpointed delivery, which needs ILM platform %s or later; "+
		"the platform offered [%s]", minimumPlatform, strings.Join(offered, ", "))
}

func accepted(mode mdl.DiscoveryDeliveryMode, cp []mdl.MetadataAttribute) *mdl.DiscoveryInitiateResponseDto {
	stoppable := true
	return &mdl.DiscoveryInitiateResponseDto{Checkpoint: cp, DeliveryMode: &mode, Stoppable: &stoppable}
}

func page(cp checkpoint, items []mdl.DiscoveredItemDto) *mdl.DiscoveryResultsResponseDto {
	if items == nil {
		items = []mdl.DiscoveredItemDto{}
	}
	return &mdl.DiscoveryResultsResponseDto{Items: items, HighestSequence: cp.Seq, More: !cp.Done,
		Checkpoint: cp.encode()}
}
