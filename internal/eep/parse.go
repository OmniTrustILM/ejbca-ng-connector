// Package eep reads EJBCA end entity profiles: it parses the profile export,
// publishes the subject and SAN fields as request attributes and checks a
// request's identity against them.
package eep

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"strconv"
	"strings"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
)

// ErrMalformed is returned for a profile export that cannot be read.
var ErrMalformed = errors.New("the EJBCA end entity profile cannot be read")

// Profile is the part of an end entity profile a request is built from.
type Profile struct {
	DN, SAN []Field
	// MergeDN is set when EJBCA fills a web service request with the
	// profile's values before checking it (ALLOW_MERGEDN): defaults fill
	// missing fields, the CN fills copy fields and the end entity's email
	// fills E and "use entity email" rfc822Name fields.
	MergeDN bool
	// Email is the end entity's email address field; nil when the profile
	// does not use it.
	Email *Field
}

// Field is one instance of a profile field.
type Field struct {
	// Code is the EJBCA code, as request.Entry types name it.
	Code string
	// OID is the attribute type of a DN field.
	OID string
	// SANType is the general name type of a SAN field.
	SANType mdl.GeneralNameType
	// Instance counts fields of the same code from 1.
	Instance             int
	Required, Modifiable bool
	// Default is the preset value; empty for a choice of several values.
	Default string
	// Allowed lists the only values a non-modifiable field accepts.
	Allowed []string
	// Copy marks a dNSName or UPN field EJBCA fills from the first CN.
	Copy bool
	// EntityEmail marks an E or rfc822Name field EJBCA may fill from the end
	// entity's email address.
	EntityEmail bool
}

// Key layout of the profile data map (EndEntityProfile.java): the entry of
// kind k (value, use, required, modifiable) for instance n of profile field
// p is at boundary*k + 100*n + p. Field order lists hold base*p + n. Profiles
// saved before the boundary grew carry key 10000 and use the old values.
const (
	kindValue = iota
	kindUse
	kindRequired
	kindModifiable
	kindValidation
	kindCopy

	instanceStep = 100

	boundary       = 1000000
	base           = boundary / instanceStep
	legacyBoundary = 10000
	legacyBase     = instanceStep

	keyDNOrder  = "SUBJECTDNFIELDORDER"
	keySANOrder = "SUBJECTALTNAMEFIELDORDER"
	keyMergeDN  = "ALLOW_MERGEDN"
	splitChar   = ";"
)

// node is any XML element of the export.
type node struct {
	XMLName  xml.Name
	Attrs    []xml.Attr `xml:",any,attr"`
	Text     string     `xml:",chardata"`
	Children []node     `xml:",any"`
}

func (n node) attr(name string) string {
	for _, a := range n.Attrs {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

// data is the decoded profile map; values the parser does not use are
// skipped.
type data struct {
	byID   map[int]node
	byName map[string]node
	bound  int
	base   int
}

// Parse reads an end entity profile export: the java.beans.XMLEncoder
// document of the profile's data map that EJBCA's getProfile returns.
// Unknown keys and value types are ignored; fields the connector cannot
// publish are skipped and logged at DEBUG. A document that is not such an
// export, or has no subject DN field order, is ErrMalformed.
func Parse(ctx context.Context, doc []byte) (Profile, error) {
	var root node
	if err := xml.NewDecoder(bytes.NewReader(doc)).Decode(&root); err != nil {
		return Profile{}, ErrMalformed
	}
	d, ok := decodeMap(root)
	if !ok {
		return Profile{}, ErrMalformed
	}
	dnOrder, ok := d.intList(keyDNOrder)
	if !ok {
		return Profile{}, ErrMalformed
	}
	sanOrder, _ := d.intList(keySANOrder)
	log := shared.LoggerFromContext(ctx)
	skip := func(key string, v int) {
		log.DebugContext(ctx, "end entity profile field not published", key, v)
	}
	p := Profile{
		DN:      d.fields(dnOrder, dnFields, skip),
		SAN:     d.fields(sanOrder, sanFields, skip),
		MergeDN: isTrue(d.byName[keyMergeDN]),
	}
	if d.flag(kindUse, emailFieldID, 0) {
		f := d.field(fieldDef{code: codeEmail}, emailFieldID, 0)
		p.Email = &f
	}
	return p, nil
}

// decodeMap finds the map object of the export and indexes its entries.
func decodeMap(root node) (data, bool) {
	obj := root
	if root.XMLName.Local == "java" {
		if len(root.Children) == 0 {
			return data{}, false
		}
		obj = root.Children[0]
	}
	if obj.XMLName.Local != "object" {
		return data{}, false
	}
	d := data{byID: map[int]node{}, byName: map[string]node{}, bound: boundary, base: base}
	for _, put := range obj.Children {
		if put.XMLName.Local != "void" || put.attr("method") != "put" || len(put.Children) != 2 {
			continue
		}
		key, value := put.Children[0], put.Children[1]
		switch key.XMLName.Local {
		case "string":
			d.byName[key.Text] = value
		case "int":
			if id, err := strconv.Atoi(strings.TrimSpace(key.Text)); err == nil {
				d.byID[id] = value
			}
		}
	}
	if _, ok := d.byID[legacyBoundary]; ok {
		d.bound, d.base = legacyBoundary, legacyBase
	}
	return d, true
}

// intList reads the ArrayList of int stored under name. Elements that are
// not ints are skipped.
func (d data) intList(name string) ([]int, bool) {
	list, ok := d.byName[name]
	if !ok || list.XMLName.Local != "object" || list.attr("class") != "java.util.ArrayList" {
		return nil, false
	}
	var out []int
	for _, add := range list.Children {
		if add.XMLName.Local != "void" || add.attr("method") != "add" || len(add.Children) != 1 {
			continue
		}
		v := add.Children[0]
		if v.XMLName.Local != "int" {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(v.Text))
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

// fields resolves a field order list with table; entries the table does not
// know are passed to skip with their id, entries out of range with their
// raw order value.
func (d data) fields(order []int, table map[int]fieldDef, skip func(key string, v int)) []Field {
	var out []Field
	for _, v := range order {
		if v < 0 {
			continue
		}
		id, n := v/d.base, v%d.base
		if n >= instanceStep {
			skip("orderEntry", v)
			continue
		}
		def, ok := table[id]
		if !ok {
			skip("fieldId", id)
			continue
		}
		out = append(out, d.field(def, id, n))
	}
	return out
}

func (d data) field(def fieldDef, id, n int) Field {
	f := Field{
		Code:       def.code,
		SANType:    def.san,
		Instance:   n + 1,
		Required:   d.flag(kindRequired, id, n),
		Modifiable: d.flag(kindModifiable, id, n),
		Copy:       (def.code == codeDNS || def.code == codeUPN) && d.flag(kindCopy, id, n),
		EntityEmail: def.code == codeDNE ||
			def.code == codeRFC822 && d.flag(kindUse, id, n),
	}
	f.OID, _ = request.DNOID(def.code)
	value := strings.TrimSpace(d.value(kindValue, id, n).Text)
	if f.Modifiable {
		f.Default = value
		return f
	}
	for _, v := range strings.Split(value, splitChar) {
		f.Allowed = append(f.Allowed, strings.TrimSpace(v))
	}
	if len(f.Allowed) == 1 {
		f.Default = f.Allowed[0]
	}
	return f
}

func (d data) value(kind, id, n int) node {
	return d.byID[d.bound*kind+instanceStep*n+id]
}

// flag reads a boolean entry; anything else is false, as in EJBCA.
func (d data) flag(kind, id, n int) bool {
	return isTrue(d.value(kind, id, n))
}

func isTrue(v node) bool {
	return v.XMLName.Local == "boolean" && strings.TrimSpace(v.Text) == "true"
}
