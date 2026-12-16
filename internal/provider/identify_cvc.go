package provider

import (
	"context"
	"errors"
	"strings"

	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/cvc"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/rest"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
)

// holderPageSize is the page size of a search for a CVC holder's
// certificates: the holder has one per renewal.
const holderPageSize = 100

// holderPasses bounds the reads of a holder's certificates over more than
// one page.
const holderPasses = 3

var (
	// errHolderUnsettled reports that no read of a holder's certificates
	// over several pages found them unchanged.
	errHolderUnsettled = errors.New("the holder's certificates changed on every read")
	// errHolderWithoutData reports that EJBCA counted certificates of the
	// holder it did not return for want of certificate data.
	errHolderWithoutData = errors.New("EJBCA holds certificates of the holder without certificate data")
)

// holderDN returns the subject DN EJBCA stores for a CVC with holder
// reference chr: CN is the mnemonic read as a DN value (an escape is dropped
// and surrounding spaces are trimmed), rendered per RFC 4514, and C is the
// country.
func holderDN(chr string) (string, bool) {
	country, mnemonic, _, err := cvc.SplitIssuedHolderReference(chr)
	if err != nil {
		return "", false
	}
	var cn strings.Builder
	escaped := false
	for _, r := range mnemonic {
		if r == '\\' && !escaped {
			escaped = true
			continue
		}
		escaped = false
		cn.WriteRune(r)
	}
	id := request.Identity{DN: []request.Entry{{Type: "CN", Value: strings.TrimSpace(cn.String())}, {Type: "C", Value: country}}}
	return id.DNString(), true
}

// holderQueries are the QUERY values that find the subject DN dn. EJBCA
// matches QUERY with SQL LIKE, whose escape character is the backslash on
// most databases and none on others: a DN holding a backslash is tried with
// it doubled, then as it is.
func holderQueries(dn string) []string {
	if !strings.Contains(dn, `\`) {
		return []string{dn}
	}
	return []string{strings.ReplaceAll(dn, `\`, `\\`), dn}
}

// searchHolder looks for cert among the certificates of its CVC holder under
// the RA profile's CA and returns what match returns for it.
func searchHolder(ctx context.Context, rc *rest.Client, cert identified, ra attr.RAProfile) (string, bool, error) {
	for _, query := range holderQueries(cert.holder) {
		username, matched, err := scanHolder(ctx, rc, cert, ra, rest.SearchQuery{Query: query, CAs: []string{ra.CA.Name}})
		if err != nil || matched {
			return username, matched, err
		}
	}
	return "", false, nil
}

// scanHolder looks for cert among the certificates of q. A first page that
// holds them all settles it; EJBCA may clamp the page size silently, and then
// the size it served is used. Otherwise readHolder reads them all.
func scanHolder(ctx context.Context, rc *rest.Client, cert identified, ra attr.RAProfile, q rest.SearchQuery) (string, bool, error) {
	res, err := rc.SearchCertificates(ctx, q, 1, holderPageSize)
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
	return readHolder(ctx, rc, cert, ra, q, size)
}

// readHolder reads every page of q by offset, up to holderPasses times, until
// a pass reads as many rows as q counts before and after it with no
// certificate twice. q has no time bound, so an update keeps a row in it:
// only a new or deleted certificate changes the count, and a row that moves
// while it is read comes back twice.
func readHolder(ctx context.Context, rc *rest.Client, cert identified, ra attr.RAProfile, q rest.SearchQuery, size int) (string, bool, error) {
	for range holderPasses {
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
	return "", false, errHolderUnsettled
}

// omitted is errHolderWithoutData when EJBCA left out n > 0 certificates.
func omitted(n int) error {
	if n > 0 {
		return errHolderWithoutData
	}
	return nil
}

// holderProblem is the problem of a holder search that could not decide,
// or nil for any other error.
func holderProblem(err error) *shared.Error {
	switch {
	case errors.Is(err, errHolderUnsettled):
		return shared.Internal("INTERNAL_SERVER_ERROR",
			"EJBCA changed the certificates of this holder while they were read; identify the certificate again")
	case errors.Is(err, errHolderWithoutData):
		return shared.Internal("INTERNAL_SERVER_ERROR",
			"EJBCA holds certificates of this holder without certificate data, so the certificate cannot be identified")
	}
	return nil
}
