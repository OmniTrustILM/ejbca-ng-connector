package discovery

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"time"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/discovery/v2"
	sdk "github.com/OmniTrustILM/go-sdk/connector/provider/discovery/v2"
	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/cvc"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/certdata"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/rest"
)

const (
	// defaultMaxItems bounds a page when the drain sets no maxItems.
	defaultMaxItems = 500
	// maxPageBytes bounds a page when the drain sets no maxBytes: Core keeps
	// the room the contract reserves for the checkpoint.
	maxPageBytes = sdk.MaxResultBytes - sdk.CheckpointedResponseReserve
)

// EJBCA certificate statuses.
const (
	ejbcaActive          = 20
	ejbcaNotifiedExpired = 21
	ejbcaRevoked         = 40
)

// bounds are a drain's limits on the page it receives.
type bounds struct {
	items int
	bytes int64
}

// drainBounds reads the drain's limits.
func drainBounds(req *mdl.DiscoveryDrainRequestDto) bounds {
	b := bounds{items: defaultMaxItems, bytes: maxPageBytes}
	if req.MaxItems != nil {
		b.items = int(*req.MaxItems)
	}
	if req.MaxBytes != nil && *req.MaxBytes < b.bytes {
		b.bytes = *req.MaxBytes
	}
	return b
}

// pager fills one results page from cp, advancing the checkpoint past every
// row it takes. A row is taken whole or left for the next call.
type pager struct {
	client *rest.Client
	scope  scope
	limits bounds
	size   int // the configured EJBCA page size
	// softBudget is how long fill keeps starting EJBCA reads.
	softBudget time.Duration
	now        func() time.Time
	log        *slog.Logger

	cp    checkpoint
	items []mdl.DiscoveredItemDto
	bytes int64 // serialized size of items as a JSON array
	full  bool
	// progressed is set once a row was taken or skipped in this call.
	progressed bool
}

// refusal marks the error of a page that cannot be served at all, which ends
// the call whatever was read before it.
type refusal struct{ err *shared.Error }

func (r refusal) Error() string { return r.err.Error() }

// fill reads EJBCA pages until the page is full, the run is done or the soft
// budget is spent. A read that fails after progress ends the page instead of
// the call; the next call continues from the checkpoint.
func (p *pager) fill(ctx context.Context) error {
	start := p.now()
	p.bytes = 2 // []
	size := p.size
	if p.cp.Clamp > 0 {
		size = min(size, p.cp.Clamp)
	}
	if p.cp.Size != size {
		p.cp.Page, p.cp.Size = pageAt(p.cp.Page, p.cp.Size, size), size
		p.cp.PrevFull = false
	}
	for first := true; !p.cp.Done && !p.full && len(p.items) < p.limits.items; first = false {
		if !first && p.now().Sub(start) >= p.softBudget {
			return nil
		}
		if err := p.read(ctx); err != nil {
			var r refusal
			if errors.As(err, &r) {
				return r.err
			}
			mapped := ejbcaError(err)
			if !p.progressed {
				return mapped
			}
			p.log.WarnContext(ctx, "discovery page ended early", "reason", failureCode(mapped), "items", len(p.items))
			return nil
		}
	}
	return nil
}

// failureCode names why a read failed without the text of the failure.
func failureCode(err error) string {
	var se *shared.Error
	if errors.As(err, &se) {
		return se.ErrorCode
	}
	return "read failed"
}

// read reads the page of the checkpoint and takes its new rows. An empty page
// ends the run only when the count of the same query holds no row past it:
// EJBCA leaves rows without a stored certificate out of its pages.
//
// EJBCA orders rows sharing one update time differently from request to
// request, so a full page holds back its last update-time group for the next
// read, unless that group is all the page holds that is new. A page past the
// first, or an empty one, is trusted only while the row before it is old: a
// new one there means a row left the query and the offsets moved.
func (p *pager) read(ctx context.Context) error {
	q := p.scope.query(p.cp)
	res, err := p.client.SearchCertificates(ctx, q, p.cp.Page, p.cp.Size)
	if err != nil {
		return err
	}
	p.cp.Size = res.Size
	if err := p.learnClamp(ctx, q, res); err != nil {
		return err
	}
	rows := res.Certificates
	if len(rows) > 0 && !slices.ContainsFunc(rows, func(c rest.Certificate) bool { return !p.old(c) }) {
		p.nextPage(len(rows))
		return nil
	}
	if p.cp.Page > 1 {
		shifted, err := p.shifted(ctx, q)
		if err != nil {
			return err
		}
		if shifted {
			p.log.DebugContext(ctx, "discovery offsets shifted; reading from the first page again", "page", p.cp.Page)
			p.cp.Page, p.cp.PrevFull = 1, false
			return nil
		}
	}
	if len(rows) == 0 {
		return p.emptyPage(ctx, q)
	}
	return p.takePage(ctx, rows)
}

// emptyPage goes past an empty page, or ends the run when q holds no row past
// it.
func (p *pager) emptyPage(ctx context.Context, q rest.SearchQuery) error {
	total, err := p.client.CountCertificates(ctx, q)
	if err != nil {
		return err
	}
	if total > int64(p.cp.Page-1)*int64(p.cp.Size) {
		p.nextPage(0)
	} else {
		p.cp.Done = true
	}
	return nil
}

// takePage takes the new rows of a page, one update-time group at a time, and moves
// the checkpoint to the next read.
func (p *pager) takePage(ctx context.Context, rows []rest.Certificate) error {
	end := p.takeable(ctx, rows)
	second := p.cp.Cursor / 1000
	cut, first := false, true
	for i := 0; i < end && !cut; {
		j := i + 1
		for j < end && rows[j].UpdateTime == rows[i].UpdateTime {
			j++
		}
		group := rows[i:j]
		hasNew := slices.ContainsFunc(group, func(c rest.Certificate) bool { return !p.old(c) })
		var err error
		if cut, err = p.takeGroup(ctx, group, first && hasNew); err != nil {
			return err
		}
		first = first && !hasNew
		i = j
	}
	p.full = cut
	switch {
	case p.cp.Cursor/1000 != second:
		p.cp.Page, p.cp.PrevFull = 1, false // the query starts a second before the new cursor's
	case cut || end < len(rows):
		// Rows are left on this page: read it again.
	default:
		p.nextPage(len(rows))
	}
	return nil
}

// takeable returns how many of rows can be taken: all but the last update-time
// group of a full page that holds an earlier new row.
func (p *pager) takeable(ctx context.Context, rows []rest.Certificate) int {
	if len(rows) != p.cp.Size {
		return len(rows)
	}
	firstNew := slices.IndexFunc(rows, func(c rest.Certificate) bool { return !p.old(c) })
	group := groupStart(rows)
	if firstNew < group {
		return group
	}
	if group < len(rows)-1 {
		p.log.WarnContext(ctx, "certificates sharing one update time span EJBCA pages; "+
			"EJBCA may order them differently from page to page", "update_time", rows[group].UpdateTime)
	}
	return len(rows)
}

// learnClamp keeps the page size EJBCA served when a first page held fewer
// rows than asked although the query holds more: EJBCA clamps the page size
// silently and counts its offsets in the size it served.
func (p *pager) learnClamp(ctx context.Context, q rest.SearchQuery, res rest.SearchPage) error {
	if res.Page != 1 || res.Rows < 1 || res.Rows >= res.Size {
		return nil
	}
	total, err := p.client.CountCertificates(ctx, q)
	if err != nil {
		return err
	}
	if total > int64(res.Rows) {
		p.log.InfoContext(ctx, "EJBCA served fewer certificates a page than asked; reading at its page size",
			"asked", res.Size, "served", res.Rows)
		p.cp.Size, p.cp.Clamp = res.Rows, res.Rows
	}
	return nil
}

// nextPage moves to the page after the one read, which held n rows.
func (p *pager) nextPage(n int) {
	p.cp.Page++
	p.cp.PrevFull = n == p.cp.Size
}

// takeGroup takes the rows of one update-time group and reports whether the
// page was cut. A group that does not fit is left whole for the next call,
// unless split is set (the first new group of the page, which would never fit
// otherwise): then it is cut where it stops fitting and finished with Seen.
func (p *pager) takeGroup(ctx context.Context, group []rest.Certificate, split bool) (bool, error) {
	items, bytes, cp, progressed := len(p.items), p.bytes, p.cp, p.progressed
	cp.Seen = slices.Clone(p.cp.Seen)
	for _, c := range group {
		taken, err := p.take(ctx, c)
		if err != nil {
			return false, err
		}
		if !taken {
			if !split {
				p.items, p.bytes, p.cp, p.progressed = p.items[:items], bytes, cp, progressed
			}
			return true, nil
		}
	}
	return false, nil
}

// groupStart is the index of the first row of the last update-time group.
func groupStart(rows []rest.Certificate) int {
	last := rows[len(rows)-1].UpdateTime
	i := len(rows) - 1
	for i > 0 && rows[i-1].UpdateTime == last {
		i--
	}
	return i
}

// shifted reports whether the row just before the checkpoint's page is new,
// or is gone although the page before came back full: rows that were read
// left the query and unread ones moved onto earlier pages. A row without a
// stored certificate also leaves the probe empty, so a gone row counts only
// when the count no longer reaches its offset.
func (p *pager) shifted(ctx context.Context, q rest.SearchQuery) (bool, error) {
	offset := (p.cp.Page - 1) * p.cp.Size
	res, err := p.client.SearchCertificates(ctx, q, offset, 1)
	if err != nil {
		return false, err
	}
	if len(res.Certificates) == 1 {
		return !p.old(res.Certificates[0]), nil
	}
	if !p.cp.PrevFull {
		return false, nil
	}
	total, err := p.client.CountCertificates(ctx, q)
	if err != nil {
		return false, err
	}
	return total < int64(offset), nil
}

// old reports whether c was taken before or is left for the next run.
func (p *pager) old(c rest.Certificate) bool {
	return c.UpdateTime < p.cp.Cursor || c.UpdateTime >= p.cp.Pin ||
		c.UpdateTime == p.cp.Cursor && slices.Contains(p.cp.Seen, key(c))
}

// key identifies a row in Seen: its fingerprint, or for a row without a
// usable one a digest of what it carries, so that it is skipped once.
func key(c rest.Certificate) string {
	if isFingerprint(c.Fingerprint) {
		return c.Fingerprint
	}
	sum := sha256.Sum256([]byte(c.IssuerDN + "\x00" + c.SerialNumber + "\x00" + c.Base64Cert))
	return hex.EncodeToString(sum[:20])
}

// take processes one row and reports whether the page had room for it. An old
// row is passed over; one that does not decode is skipped and counted.
func (p *pager) take(ctx context.Context, c rest.Certificate) (bool, error) {
	if p.old(c) {
		return true, nil
	}
	der, err := certdata.DER(c.Base64Cert)
	if err != nil || !isFingerprint(c.Fingerprint) {
		p.log.WarnContext(ctx, "discovery skipped a certificate EJBCA returned without a readable certificate",
			"fingerprint", c.Fingerprint)
		p.cp.Skipped++
		return true, p.advance(c)
	}
	it, err := item(c, der, p.cp.Seq+1)
	if err != nil {
		return false, refusal{shared.Internal("INTERNAL_SERVER_ERROR", "discovered item: %v", err)}
	}
	if len(p.items) >= p.limits.items {
		return false, p.noRoom("maxItems")
	}
	n, err := sizeOf(it, len(p.items) > 0)
	if err != nil {
		return false, refusal{shared.Internal("INTERNAL_SERVER_ERROR", "discovered item: %v", err)}
	}
	if p.bytes+n > p.limits.bytes {
		return false, p.noRoom("maxBytes")
	}
	p.items = append(p.items, it)
	p.bytes += n
	p.cp.Seq++
	return true, p.advance(c)
}

// advance moves the position past c.
func (p *pager) advance(c rest.Certificate) error {
	p.progressed = true
	if c.UpdateTime > p.cp.Cursor {
		p.cp.Cursor, p.cp.Seen = c.UpdateTime, nil
	}
	p.cp.Seen = append(p.cp.Seen, key(c))
	if len(p.cp.Seen) > maxSeen {
		return refusal{invalid("more than %d certificates share one update time in EJBCA; "+
			"the discovery cannot page through them", maxSeen)}
	}
	return nil
}

// noRoom is the answer when a row does not fit the page: the call fails when
// the page is empty, as the row fits no page, and otherwise the row waits for
// the next one.
func (p *pager) noRoom(limit string) error {
	if len(p.items) == 0 {
		return refusal{invalid("%s cannot fit one certificate on a page", limit)}
	}
	return nil
}

// pageAt returns the page at size to that starts no later than page at size
// from, under EJBCA's silent clamp of the page size too.
func pageAt(page, from, to int) int {
	return (page-1)*min(from, to)/to + 1
}

// item builds the discovered item of the row c holding der.
func item(c rest.Certificate, der []byte, seq int64) (mdl.DiscoveredItemDto, error) {
	meta, err := convert[[]mdl.MetadataAttribute](attr.DiscoveredMeta(c.Username, c.EndEntityProfileID,
		c.CertificateProfileID, c.IssuerDN, statusName(c.Status)))
	if err != nil {
		return mdl.DiscoveredItemDto{}, err
	}
	payload := mdl.NewDiscoveredCertificateDto(mdl.RESOURCE_CERTIFICATES, base64.StdEncoding.EncodeToString(der))
	typ := mdl.CERTIFICATETYPE_X_509
	if cvc.IsCVC(der) {
		typ = mdl.CERTIFICATETYPE_CVC
	}
	payload.CertificateType = &typ
	return mdl.DiscoveredItemDto{
		Sequence:  seq,
		UniqueRef: c.Fingerprint,
		Payload:   mdl.DiscoveredCertificateDtoAsDiscoveredItemPayload(payload),
		Meta:      meta,
	}, nil
}

// statusName names an EJBCA certificate status as the status metadata.
func statusName(status int) string {
	switch status {
	case ejbcaActive, ejbcaNotifiedExpired:
		return string(attr.DiscoveryActive)
	case ejbcaRevoked:
		return string(attr.DiscoveryRevoked)
	}
	return strconv.Itoa(status)
}

// sizeOf is how many bytes item adds to a page's JSON array.
func sizeOf(item mdl.DiscoveredItemDto, afterOthers bool) (int64, error) {
	raw, err := json.Marshal(item)
	if err != nil {
		return 0, err
	}
	n := int64(len(raw))
	if afterOthers {
		n++ // the separating comma
	}
	return n, nil
}
