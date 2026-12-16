package eep

import (
	"slices"
	"strings"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
)

// ValidationError lists the request attribute names of the fields a request
// does not satisfy. It never carries the request's values.
type ValidationError struct {
	Fields []string
}

func (e *ValidationError) Error() string {
	return "the request does not satisfy the end entity profile: " + strings.Join(e.Fields, ", ")
}

// Validate checks id against p as EJBCA does: per code, the request's values
// are matched to the profile's fields, copy fields to the first CN first,
// then required and fixed fields; a fixed field takes only one of its allowed
// values (the domain, for E and UPN). It reports every missing required
// field, value no field accepts and component the profile does not define.
//
// What depends on the end entity's email address is left to EJBCA: a field
// EJBCA may fill or match with it accepts any value and is never missing
// when the profile merges. A copy field is not missing when the request has
// a CN; with merge, neither is a required field EJBCA fills from its default.
func Validate(p Profile, id request.Identity) error {
	c := check{merge: p.MergeDN, cn: id.CN()}
	var failed []string
	failed = append(failed, c.kind(false, p.DN, id.DN)...)
	failed = append(failed, c.kind(true, p.SAN, id.SAN)...)
	if len(failed) > 0 {
		return &ValidationError{Fields: failed}
	}
	return nil
}

// check holds what a field check needs besides the field and its values.
type check struct {
	merge bool
	cn    string
}

// kind validates the DN or the SAN, code by code in the profile's order,
// then the codes only the request has.
func (c check) kind(san bool, fields []Field, entries []request.Entry) []string {
	var codes []string
	for _, f := range fields {
		codes = appendNew(codes, f.Code)
	}
	for _, e := range entries {
		// A code the parser does not publish may be a field of the
		// profile it skipped: EJBCA decides.
		if _, known := labels[e.Type]; known {
			codes = appendNew(codes, e.Type)
		}
	}
	var failed []string
	for _, code := range codes {
		failed = append(failed, c.code(san, code, byCode(fields, code), valuesOf(entries, code))...)
	}
	return failed
}

// code matches values to fields and reports what is left over. A value left
// over names the next field that refused it or, past the profile's fields, the
// instance it would need. A required field left over is missing unless EJBCA
// fills it.
func (c check) code(san bool, code string, fields []Field, values []string) []string {
	matched, unused := c.match(fields, values)
	var refused []string
	for i, f := range fields {
		if !matched[i] {
			refused = append(refused, name(san, code, f.Instance))
		}
	}
	failed := refused[:min(unused, len(refused)):min(unused, len(refused))]
	for extra := len(fields) + 1; len(failed) < unused; extra++ {
		failed = append(failed, name(san, code, extra))
	}
	for i, f := range fields {
		if !matched[i] && f.Required && !c.fills(f) {
			failed = appendNew(failed, name(san, code, f.Instance))
		}
	}
	return failed
}

// match matches values to fields like EndEntityProfile checkIfFieldsMatch:
// copy fields to the CN first, then fields that are required and fixed,
// required, fixed, and the rest. It returns which fields took a value and how
// many values no field took.
func (c check) match(fields []Field, values []string) (matched []bool, unused int) {
	matched = make([]bool, len(fields))
	left := slices.Clone(values)
	take := func(i int, accept func(v string) bool) {
		if j := slices.IndexFunc(left, accept); j >= 0 {
			matched[i], left = true, slices.Delete(left, j, j+1)
		}
	}
	for i, f := range fields {
		if f.Copy && c.cn != "" {
			take(i, func(v string) bool { return strings.TrimSpace(v) == copiedValue(f, c.cn) })
		}
	}
	for _, rank := range []int{3, 2, 1, 0} {
		for i, f := range fields {
			if !matched[i] && fieldRank(f) == rank {
				take(i, func(v string) bool { return accepts(f, v) })
			}
		}
	}
	return matched, len(left)
}

// fills reports whether EJBCA fills field f itself: a copy field from the CN
// always; with a merging profile also from its default or first choice, or
// possibly from the end entity's email address.
func (c check) fills(f Field) bool {
	if f.Copy && c.cn != "" {
		return true
	}
	if !c.merge {
		return false
	}
	return f.Default != "" || len(f.Allowed) > 1 || f.EntityEmail
}

// copiedValue is the value EJBCA copies from cn into copy field f: the CN,
// or CN@domain for a UPN with a domain.
func copiedValue(f Field, cn string) string {
	if f.Code == codeUPN && f.Default != "" {
		return cn + "@" + f.Default
	}
	return cn
}

func fieldRank(f Field) int {
	rank := 0
	if f.Required {
		rank += 2
	}
	if !f.Modifiable {
		rank++
	}
	return rank
}

// accepts reports whether field f takes value v.
func accepts(f Field, v string) bool {
	if f.Modifiable || f.EntityEmail {
		return true
	}
	v = strings.TrimSpace(v)
	if f.Code == codeDNE || f.Code == codeUPN {
		_, domain, ok := strings.Cut(v, "@")
		if !ok {
			return false
		}
		v = domain
	}
	return slices.Contains(f.Allowed, v)
}

func byCode(fields []Field, code string) []Field {
	var out []Field
	for _, f := range fields {
		if f.Code == code {
			out = append(out, f)
		}
	}
	return out
}

func valuesOf(entries []request.Entry, code string) []string {
	var out []string
	for _, e := range entries {
		if e.Type == code {
			out = append(out, e.Value)
		}
	}
	return out
}

func appendNew(list []string, s string) []string {
	if slices.Contains(list, s) {
		return list
	}
	return append(list, s)
}
