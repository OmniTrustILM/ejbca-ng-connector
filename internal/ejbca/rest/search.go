package rest

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// ErrInvalidPageSize reports a search asked for a page size below one.
var ErrInvalidPageSize = errors.New("a certificate search needs a page size of at least one")

const searchPath = "/v2/certificate/search"

// searchTimeLayout is the date format of EJBCA search criteria.
const searchTimeLayout = "2006-01-02T15:04:05Z"

// searchPageSize bounds a search by serial number: one serial number names
// one certificate per CA.
const searchPageSize = 10

// Certificate is one certificate of a search answer. Base64Cert holds the
// Base64 of the Base64 DER.
type Certificate struct {
	Fingerprint          string `json:"fingerprint"`
	IssuerDN             string `json:"issuerDN"`
	SerialNumber         string `json:"serialNumber"`
	Username             string `json:"username"`
	CertificateProfileID int    `json:"certificateProfileId"`
	EndEntityProfileID   int    `json:"endEntityProfileId"`
	Status               int    `json:"status"`
	UpdateTime           int64  `json:"udpateTime"` // EJBCA's spelling; epoch ms
	Base64Cert           string `json:"base64Cert"`
}

type searchCriterion struct {
	Property  string `json:"property"`
	Value     string `json:"value"`
	Operation string `json:"operation"`
}

type pagination struct {
	PageSize    int `json:"page_size"`
	CurrentPage int `json:"current_page"`
}

type sortOrder struct {
	Property  string `json:"property"`
	Operation string `json:"operation"`
}

type searchRequest struct {
	Criteria   []searchCriterion `json:"criteria"`
	Pagination pagination        `json:"pagination"`
	Sort       *sortOrder        `json:"sort,omitempty"`
}

type searchResponse struct {
	Certificates      []Certificate      `json:"certificates"`
	PaginationSummary *paginationSummary `json:"pagination_summary"`
}

type paginationSummary struct {
	TotalCerts *int64 `json:"total_certs"`
}

// SearchBySerial returns the certificates of the CA caName that EJBCA finds
// for serialHex. The query also matches usernames and subjects equal to it,
// so the caller picks the certificate it looks for.
func (c *Client) SearchBySerial(ctx context.Context, serialHex, caName string) ([]Certificate, error) {
	req := searchRequest{
		Criteria: []searchCriterion{
			{Property: "QUERY", Value: serialHex, Operation: "EQUAL"},
			{Property: "CA", Value: caName, Operation: "EQUAL"},
		},
		Pagination: pagination{PageSize: searchPageSize, CurrentPage: 1},
	}
	var resp searchResponse
	if err := c.Do(ctx, http.MethodPost, searchPath, req, &resp); err != nil {
		return nil, err
	}
	return resp.Certificates, nil
}

// SearchQuery is a certificate search. Query, when set, is sent as a QUERY
// EQUAL criterion (EJBCA matches it against subject DN, SAN, username and
// serial number). Names are sent as given, one criterion each (EJBCA ORs
// repeats of one property). Zero times are left out, and so is an
// UpdatedAfter at or before the epoch. Times go out as yyyy-MM-ddTHH:mm:ssZ,
// UTC, truncated to the second.
type SearchQuery struct {
	Query          string
	CAs, EEPs, CPs []string
	Statuses       []string // EJBCA STATUS values: CERT_ACTIVE, CERT_REVOKED
	IssuedAfter    time.Time
	UpdatedAfter   time.Time
	UpdatedBefore  time.Time
}

// SearchPage is one page of a search and the page size it was read at. Rows
// is how many rows EJBCA read for the page, rows it left out for want of a
// stored certificate included; fewer than Size means the query ended or EJBCA
// clamped the page size.
type SearchPage struct {
	Certificates     []Certificate
	Page, Size, Rows int
}

func (q SearchQuery) criteria() []searchCriterion {
	var out []searchCriterion
	add := func(property, operation string, values ...string) {
		for _, v := range values {
			out = append(out, searchCriterion{Property: property, Value: v, Operation: operation})
		}
	}
	if q.Query != "" {
		add("QUERY", "EQUAL", q.Query)
	}
	add("CA", "EQUAL", q.CAs...)
	add("END_ENTITY_PROFILE", "EQUAL", q.EEPs...)
	add("CERTIFICATE_PROFILE", "EQUAL", q.CPs...)
	add("STATUS", "EQUAL", q.Statuses...)
	if !q.IssuedAfter.IsZero() {
		add("ISSUED_DATE", "AFTER", q.IssuedAfter.UTC().Format(searchTimeLayout))
	}
	if q.UpdatedAfter.After(time.Unix(0, 0)) {
		add("UPDATE_TIME", "AFTER", q.UpdatedAfter.UTC().Format(searchTimeLayout))
	}
	if !q.UpdatedBefore.IsZero() {
		add("UPDATE_TIME", "BEFORE", q.UpdatedBefore.UTC().Format(searchTimeLayout))
	}
	return out
}

// SearchCertificates reads page (1-based) of q at size, sorted UPDATE_TIME ASC.
// A response over MaxResponseBytes halves the size and reads the same page
// number again (an earlier or equal offset: rows are re-read, never passed
// over, whatever EJBCA's silent page size clamp); at size 1 it returns
// ErrResponseTooLarge. A size below one is ErrInvalidPageSize. Other errors
// return at once.
func (c *Client) SearchCertificates(ctx context.Context, q SearchQuery, page, size int) (SearchPage, error) {
	if size < 1 {
		return SearchPage{}, ErrInvalidPageSize
	}
	for {
		req := searchRequest{
			Criteria:   q.criteria(),
			Pagination: pagination{PageSize: size, CurrentPage: page},
			Sort:       &sortOrder{Property: "UPDATE_TIME", Operation: "ASC"},
		}
		var resp searchResponse
		err := c.Do(ctx, http.MethodPost, searchPath, req, &resp)
		switch {
		case errors.Is(err, ErrResponseTooLarge) && size > 1:
			size /= 2
		case err != nil:
			return SearchPage{}, err
		default:
			return SearchPage{Certificates: resp.Certificates, Page: page, Size: size,
				Rows: resp.rows(page, size)}, nil
		}
	}
}

// rows is how many rows EJBCA read for page at size. EJBCA echoes the page
// size asked for and sets total_certs to size·(page−1) plus the rows read, or
// leaves it out when it read none.
func (r searchResponse) rows(page, size int) int {
	if r.PaginationSummary == nil || r.PaginationSummary.TotalCerts == nil {
		return len(r.Certificates)
	}
	n := *r.PaginationSummary.TotalCerts - int64(size)*int64(page-1)
	return int(min(max(n, int64(len(r.Certificates))), int64(size)))
}

// CountCertificates returns pagination_summary.total_certs of q (current_page
// -1, page_size 1, no sort). A response without it is ErrMalformedResponse.
func (c *Client) CountCertificates(ctx context.Context, q SearchQuery) (int64, error) {
	req := searchRequest{Criteria: q.criteria(), Pagination: pagination{PageSize: 1, CurrentPage: -1}}
	var resp searchResponse
	if err := c.Do(ctx, http.MethodPost, searchPath, req, &resp); err != nil {
		return 0, err
	}
	if resp.PaginationSummary == nil || resp.PaginationSummary.TotalCerts == nil {
		return 0, ErrMalformedResponse
	}
	return *resp.PaginationSummary.TotalCerts, nil
}
