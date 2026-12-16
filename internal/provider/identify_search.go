package provider

import (
	"context"
	"errors"

	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/rest"
)

// searchPageSize is the page size of a search for a certificate. A CVC holder
// has one certificate per renewal, and EJBCA matches a serial number against
// usernames and subjects too.
const searchPageSize = 100

// searchPasses bounds the reads of a search over more than one page.
const searchPasses = 3

var (
	// errUnsettled reports that no read of the found certificates over
	// several pages found them unchanged.
	errUnsettled = errors.New("the found certificates changed on every read")
	// errWithoutData reports that EJBCA counted certificates it did not
	// return for want of certificate data.
	errWithoutData = errors.New("EJBCA finds certificates without certificate data")
)

// search looks for cert among the certificates of q. A first page that
// holds them all settles it; EJBCA may clamp the page size silently, and then
// the size it served is used. Otherwise readPages reads them all.
func search(ctx context.Context, rc *rest.Client, cert identified, ra attr.RAProfile, q rest.SearchQuery) (string, bool, error) {
	res, err := rc.SearchCertificates(ctx, q, 1, searchPageSize)
	if err != nil {
		return "", false, err
	}
	if username, matched := match(ctx, res.Certificates, cert, ra); matched {
		return username, true, nil
	}
	size := res.Size
	if res.Rows < res.Size {
		total, err := rc.CountCertificates(ctx, q)
		if err != nil {
			return "", false, err
		}
		if total <= int64(res.Rows) {
			return "", false, omitted(res.Rows - len(res.Certificates))
		}
		size = max(res.Rows, 1)
	}
	return readPages(ctx, rc, cert, ra, q, size)
}

// readPages reads every page of q by offset, up to searchPasses times, until
// a pass reads as many rows as q counts before and after it with no
// certificate twice. q has no time bound, so an update keeps a row in it:
// only a new or deleted certificate changes the count, and a row that moves
// while it is read comes back twice.
func readPages(ctx context.Context, rc *rest.Client, cert identified, ra attr.RAProfile, q rest.SearchQuery, size int) (string, bool, error) {
	for range searchPasses {
		before, err := rc.CountCertificates(ctx, q)
		if err != nil {
			return "", false, err
		}
		read, left, seen, twice := 0, 0, map[string]bool{}, false
		for page := 1; int64(page-1)*int64(size) < before; page++ {
			res, err := rc.SearchCertificates(ctx, q, page, size)
			if err != nil {
				return "", false, err
			}
			if username, matched := match(ctx, res.Certificates, cert, ra); matched {
				return username, true, nil
			}
			size, read, left = res.Size, read+res.Rows, left+res.Rows-len(res.Certificates)
			for _, c := range res.Certificates {
				twice = twice || seen[c.Fingerprint]
				seen[c.Fingerprint] = true
			}
		}
		after, err := rc.CountCertificates(ctx, q)
		if err != nil {
			return "", false, err
		}
		if before == after && int64(read) == before && !twice {
			return "", false, omitted(left)
		}
	}
	return "", false, errUnsettled
}

// omitted is errWithoutData when EJBCA left out n > 0 certificates.
func omitted(n int) error {
	if n > 0 {
		return errWithoutData
	}
	return nil
}

// searchProblem is the problem of a search that could not decide,
// or nil for any other error.
func searchProblem(err error) *shared.Error {
	switch {
	case errors.Is(err, errUnsettled):
		return shared.Internal("INTERNAL_SERVER_ERROR",
			"The certificates EJBCA finds for this one changed while they were read; identify the certificate again")
	case errors.Is(err, errWithoutData):
		return shared.Internal("INTERNAL_SERVER_ERROR",
			"EJBCA finds certificates without certificate data for this one, so the certificate cannot be identified")
	}
	return nil
}
