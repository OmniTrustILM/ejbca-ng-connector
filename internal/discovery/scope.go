package discovery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	amdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	mdl "github.com/OmniTrustILM/go-sdk/connector/model/discovery/v2"
	sdk "github.com/OmniTrustILM/go-sdk/connector/provider/discovery/v2"
	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
)

// scope is what every lifecycle call replays: the authority the run reaches
// EJBCA through and the filter that selects its certificates.
type scope struct {
	authority attr.DiscoveryAuthority
	filter    attr.DiscoveryFilter
	// fingerprint binds a checkpoint to the authority and filter it was
	// minted for.
	fingerprint string
}

// readScope validates resources, converts the attributes to the authority
// model and reads the authority and the filter. It does not check
// credentials: Status, Stop and Resume do not reach EJBCA.
func readScope(resources []mdl.Resource, attributes []mdl.RequestAttribute, resourceAttributes map[string][]mdl.RequestAttribute) (scope, error) {
	if err := checkResources(resources, resourceAttributes); err != nil {
		return scope{}, err
	}
	in, err := convert[[]amdl.RequestAttribute](attributes)
	if err != nil {
		return scope{}, invalid("the discovery attributes cannot be read")
	}
	authority, err := attr.ParseDiscoveryAuthority(in)
	if err != nil {
		return scope{}, validation(err)
	}
	filter, err := attr.ParseDiscoveryFilter(in)
	if err != nil {
		return scope{}, validation(err)
	}
	return scope{authority: authority, filter: filter,
		fingerprint: fingerprint(authority.UUID, authority.EjbcaURL, filter)}, nil
}

// checkResources accepts certificates, the one resource this connector
// discovers, with no resource attributes.
func checkResources(resources []mdl.Resource, resourceAttributes map[string][]mdl.RequestAttribute) error {
	if len(resources) != 1 || resources[0] != mdl.RESOURCE_CERTIFICATES {
		return invalid("this connector discovers %q only", mdl.RESOURCE_CERTIFICATES)
	}
	for resource, values := range resourceAttributes {
		if resource != string(mdl.RESOURCE_CERTIFICATES) || len(values) > 0 {
			return invalid("this connector defines no attributes for resource %q", resource)
		}
	}
	return nil
}

// fingerprint is the first 16 hex characters of the SHA-256 of the JSON
// [authority UUID, EJBCA URL, CAs, EEPs, CPs, statuses, issuedAfter].
func fingerprint(authorityUUID, ejbcaURL string, f attr.DiscoveryFilter) string {
	issuedAfter := ""
	if !f.IssuedAfter.IsZero() {
		issuedAfter = f.IssuedAfter.Format(time.RFC3339)
	}
	data, _ := json.Marshal([]any{authorityUUID, ejbcaURL, orEmpty(f.CAs), orEmpty(f.EEPs), orEmpty(f.CPs),
		orEmpty(f.Statuses), issuedAfter}) // strings and string slices cannot fail
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8])
}

// orEmpty returns s, or an empty slice for nil so that it marshals as [].
func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// convert re-reads a value of one generated model in another through JSON.
// Both are generated from the same platform schema.
func convert[T any](in any) (T, error) {
	var out T
	raw, err := json.Marshal(in)
	if err == nil {
		err = json.Unmarshal(raw, &out)
	}
	return out, err
}

// invalid copies sdk.ErrInvalidRequest (422 VALIDATION_FAILED) with the detail.
func invalid(format string, args ...any) *shared.Error {
	e := *sdk.ErrInvalidRequest
	e.Detail = fmt.Sprintf(format, args...)
	e.Cause = sdk.ErrInvalidRequest // so errors.Is matches the sentinel
	return &e
}

// validation turns an attr INVALID_REQUEST (400) into invalid with the same
// detail; other errors pass unchanged.
func validation(err error) error {
	var se *shared.Error
	if errors.As(err, &se) && se.ErrorCode == "INVALID_REQUEST" {
		return invalid("%s", se.Detail)
	}
	return err
}
