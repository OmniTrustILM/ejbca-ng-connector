package provider

import (
	"context"
	"strings"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/cvc"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/rest"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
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
		username, matched, err := search(ctx, rc, cert, ra, rest.SearchQuery{Query: query, CAs: []string{ra.CA.Name}})
		if err != nil || matched {
			return username, matched, err
		}
	}
	return "", false, nil
}
