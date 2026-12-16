//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Fixed profile ids and names of the suite.
var (
	cpTest      = nameID{ID: 70001, Name: "ILMTest"}
	cpApproval  = nameID{ID: 70002, Name: "ILMApproval"}
	cpDiscovery = nameID{ID: 70003, Name: "ILMDiscovery"}
	eepTest     = nameID{ID: 70011, Name: "ILMTest"}
)

const (
	fixedProfileID    = 1 // ENDUSER certificate profile, EMPTY end entity profile
	profileImportDir  = "/opt/keyfactor/tmp/profiles"
	approvalEnumClass = "org.cesecore.certificates.ca.ApprovalRequestType"
)

// xmlMap is a java.beans.XMLEncoder document of a LinkedHashMap, as EJBCA
// exports profiles, edited entry by entry. Entry values are kept as raw XML.
type xmlMap struct {
	head, tail string
	keys       []string // "s:<name>" or "i:<id>"
	values     map[string]string
}

var mapKeyPattern = regexp.MustCompile(`(?s)^<void method="put">\s*<(string|int)>([^<]*)</(?:string|int)>\s*(.*?)\s*</void>$`)

// parseXMLMap splits doc into its map entries.
func parseXMLMap(doc []byte) (*xmlMap, error) {
	dec := xml.NewDecoder(bytes.NewReader(doc))
	m := &xmlMap{values: map[string]string{}}
	depth, start := 0, int64(-1)
	mapOpen, mapClose := int64(-1), int64(-1)
	for {
		before := dec.InputOffset()
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch tok := tok.(type) {
		case xml.StartElement:
			depth++
			switch {
			case depth == 2 && tok.Name.Local == "object":
				mapOpen = dec.InputOffset()
			case depth == 3 && tok.Name.Local == "void":
				start = before
			}
		case xml.EndElement:
			switch {
			case depth == 3 && tok.Name.Local == "void":
				entry := mapKeyPattern.FindStringSubmatch(string(doc[start:dec.InputOffset()]))
				if entry == nil {
					return nil, fmt.Errorf("unexpected map entry at offset %d", start)
				}
				key := entry[1][:1] + ":" + strings.TrimSpace(entry[2])
				m.keys = append(m.keys, key)
				m.values[key] = entry[3]
			case depth == 2 && tok.Name.Local == "object":
				mapClose = before
			}
			depth--
		}
	}
	if mapOpen < 0 || mapClose < 0 {
		return nil, errors.New("no map object in the profile export")
	}
	m.head, m.tail = string(doc[:mapOpen]), string(doc[mapClose:])
	return m, nil
}

func (m *xmlMap) has(key string) bool {
	_, ok := m.values[key]
	return ok
}

// set replaces the value of key, or appends the entry.
func (m *xmlMap) set(key, valueXML string) {
	if !m.has(key) {
		m.keys = append(m.keys, key)
	}
	m.values[key] = valueXML
}

func (m *xmlMap) bytes() []byte {
	var b strings.Builder
	b.WriteString(m.head)
	b.WriteString("\n")
	for _, k := range m.keys {
		tag := "string"
		if k[0] == 'i' {
			tag = "int"
		}
		fmt.Fprintf(&b, "  <void method=\"put\">\n   <%s>%s</%s>\n   %s\n  </void>\n", tag, k[2:], tag, m.values[k])
	}
	b.WriteString(" ")
	b.WriteString(m.tail)
	return []byte(b.String())
}

func sKey(name string) string { return "s:" + name }
func iKey(id int) string      { return "i:" + strconv.Itoa(id) }

func xmlString(v string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(v))
	return "<string>" + b.String() + "</string>"
}

func xmlBool(v bool) string { return "<boolean>" + strconv.FormatBool(v) + "</boolean>" }

func xmlIntList(values ...int) string {
	var b strings.Builder
	b.WriteString(`<object class="java.util.ArrayList">`)
	for _, v := range values {
		fmt.Fprintf(&b, `<void method="add"><int>%d</int></void>`, v)
	}
	b.WriteString(`</object>`)
	return b.String()
}

var intPattern = regexp.MustCompile(`<int>(-?\d+)</int>`)

// intList reads an ArrayList of int value.
func (m *xmlMap) intList(key string) []int {
	var out []int
	for _, s := range intPattern.FindAllStringSubmatch(m.values[key], -1) {
		n, _ := strconv.Atoi(s[1])
		out = append(out, n)
	}
	return out
}

// Certificate profile edits.

func approvalsXML(profileID int) string {
	var b strings.Builder
	b.WriteString(`<object class="java.util.LinkedHashMap">`)
	for _, kind := range []string{"ADDEDITENDENTITY", "REVOCATION"} {
		fmt.Fprintf(&b, `<void method="put"><object class="java.lang.Enum" method="valueOf">`+
			`<class>%s</class><string>%s</string></object><int>%d</int></void>`, approvalEnumClass, kind, profileID)
	}
	b.WriteString(`</object>`)
	return b.String()
}

// certificateProfile derives a profile from the ENDUSER export: available
// CAs are cas, and with approvalProfileID > 0 adding, editing and revoking
// end entities needs that approval profile.
func certificateProfile(enduser []byte, approvalProfileID int, cas ...int) ([]byte, error) {
	m, err := parseXMLMap(enduser)
	if err != nil {
		return nil, err
	}
	for _, k := range []string{"availablecas", "approvals"} {
		if !m.has(sKey(k)) {
			return nil, fmt.Errorf("certificate profile has no %s entry", k)
		}
	}
	m.set(sKey("availablecas"), xmlIntList(cas...))
	if approvalProfileID > 0 {
		m.set(sKey("approvals"), approvalsXML(approvalProfileID))
	}
	return m.bytes(), nil
}

// End entity profile key layout (EndEntityProfile.java, as internal/eep
// reads it): entry kind k of instance n of field p is at 1000000*k + 100*n +
// p; field order lists hold 10000*p + n; NUMBERARRAY holds the instance
// count per field id.
const (
	eepKindValue = iota
	eepKindUse
	eepKindRequired
	eepKindModifiable

	eepBoundary  = 1000000
	eepInstance  = 100
	eepOrderBase = 10000

	eepDefaultCP   = 29
	eepAvailCPs    = 30
	eepDefaultCA   = 37
	eepAvailCAs    = 38
	eepEmailField  = 26
	eepNumberArray = "NUMBERARRAY"
	eepDNOrder     = "SUBJECTDNFIELDORDER"
	eepSANOrder    = "SUBJECTALTNAMEFIELDORDER"
)

// eepField is one instance of a profile field.
type eepField struct {
	id                   int
	value                string
	required, modifiable bool
}

// Profile field ids (profilemappings.properties, ProfileId column; 106 is
// DNFieldExtractor.ORGANIZATIONIDENTIFIER).
const (
	fieldCN      = 5
	fieldOU      = 11
	fieldO       = 12
	fieldC       = 16
	fieldOrgID   = 106
	fieldRFC822  = 17
	fieldDNS     = 18
	fieldDirName = 23
)

var (
	eepDNFields = []eepField{
		{id: fieldCN, required: true, modifiable: true},
		{id: fieldO, modifiable: true},
		{id: fieldOU, modifiable: true},
		{id: fieldOU, modifiable: true},
		{id: fieldC, value: "CZ;SK", required: true},
		{id: fieldOrgID, modifiable: true},
	}
	eepSANFields = []eepField{
		{id: fieldDNS, modifiable: true},
		{id: fieldDNS, modifiable: true},
		{id: fieldRFC822, modifiable: true},
		{id: fieldDirName, modifiable: true},
	}
)

// eepSpec is what an end entity profile of the suite allows: its
// certificate profiles and CAs, the first of each the default, and exactly
// its subject DN and SAN fields.
type eepSpec struct {
	cps, cas []int
	dn, san  []eepField
}

// endEntityProfile derives the suite's profile from the EMPTY export.
func (e *ejbcaEnv) endEntityProfile(empty []byte) ([]byte, error) {
	return endEntityProfile(empty, eepSpec{
		cps: []int{cpTest.ID, cpApproval.ID, cpDiscovery.ID},
		cas: []int{e.IssuingCA.ID, e.DCCA.ID},
		dn:  eepDNFields, san: eepSANFields,
	})
}

// endEntityProfile derives a profile from the EMPTY export as spec says. A
// field whose id is outside NUMBERARRAY is skipped and logged.
func endEntityProfile(empty []byte, spec eepSpec) ([]byte, error) {
	m, err := parseXMLMap(empty)
	if err != nil {
		return nil, err
	}
	for _, k := range []string{eepNumberArray, eepDNOrder, eepSANOrder} {
		if !m.has(sKey(k)) {
			return nil, fmt.Errorf("end entity profile has no %s entry", k)
		}
	}
	m.set(iKey(eepDefaultCP), xmlString(strconv.Itoa(spec.cps[0])))
	m.set(iKey(eepAvailCPs), xmlString(joinInts(spec.cps)))
	m.set(iKey(eepDefaultCA), xmlString(strconv.Itoa(spec.cas[0])))
	// EMPTY allows any CA, and reading such a profile needs access to every
	// CA: list the profile's CAs.
	m.set(iKey(eepAvailCAs), xmlString(joinInts(spec.cas)))

	counts := m.intList(sKey(eepNumberArray))
	// Drop every field EMPTY carries, then add the suite's.
	for _, order := range []string{eepDNOrder, eepSANOrder} {
		for _, v := range m.intList(sKey(order)) {
			if id := v / eepOrderBase; id < len(counts) {
				counts[id] = 0
			}
		}
	}
	dnOrder := addFields(m, counts, spec.dn)
	sanOrder := addFields(m, counts, spec.san)
	m.set(sKey(eepNumberArray), xmlIntList(counts...))
	m.set(sKey(eepDNOrder), xmlIntList(dnOrder...))
	m.set(sKey(eepSANOrder), xmlIntList(sanOrder...))

	// The end entity's e-mail address: optional, modifiable.
	setEEPEntry(m, eepEmailField, 0, eepField{modifiable: true})
	return m.bytes(), nil
}

// joinInts joins values with ";", as profiles list ids.
func joinInts(values []int) string {
	s := make([]string, len(values))
	for i, v := range values {
		s[i] = strconv.Itoa(v)
	}
	return strings.Join(s, ";")
}

// addFields writes the entries of fields into m, counting instances in
// counts, and returns their field order entries.
func addFields(m *xmlMap, counts []int, fields []eepField) []int {
	var order []int
	for _, f := range fields {
		if f.id >= len(counts) {
			log.Printf("end entity profile field %d outside NUMBERARRAY: skipped", f.id)
			continue
		}
		n := counts[f.id]
		counts[f.id]++
		setEEPEntry(m, f.id, n, f)
		order = append(order, f.id*eepOrderBase+n)
	}
	return order
}

// setEEPEntry writes the value, use, required and modifiable entries of
// instance n of field id. Every field is used; EJBCA reads the use entry of
// an rfc822Name field as "use the end entity's e-mail address".
func setEEPEntry(m *xmlMap, id, n int, f eepField) {
	key := func(kind int) string { return iKey(eepBoundary*kind + eepInstance*n + id) }
	m.set(key(eepKindValue), xmlString(f.value))
	m.set(key(eepKindUse), xmlBool(true))
	m.set(key(eepKindRequired), xmlBool(f.required))
	m.set(key(eepKindModifiable), xmlBool(f.modifiable))
}

// importProfiles derives the suite's certificate and end entity profiles
// from EJBCA's fixed ones and imports them.
func (e *ejbcaEnv) importProfiles(ctx context.Context) error {
	enduser, empty, err := e.fixedProfiles(ctx)
	if err != nil {
		return err
	}
	files := map[string][]byte{}
	for _, p := range []struct {
		cp       nameID
		approval int
	}{{cpTest, 0}, {cpApproval, e.ApprovalProfileID}, {cpDiscovery, 0}} {
		doc, err := certificateProfile(enduser, p.approval, e.IssuingCA.ID, e.DCCA.ID)
		if err != nil {
			return err
		}
		files[fmt.Sprintf("certprofile_%s-%d.xml", p.cp.Name, p.cp.ID)] = doc
	}
	doc, err := e.endEntityProfile(empty)
	if err != nil {
		return err
	}
	files[fmt.Sprintf("entityprofile_%s-%d.xml", eepTest.Name, eepTest.ID)] = doc

	if err := e.importProfileFiles(ctx, profileImportDir, files); err != nil {
		return err
	}
	e.CPTest, e.CPApproval, e.CPDiscovery, e.EEPTest = cpTest, cpApproval, cpDiscovery, eepTest
	return nil
}

// importProfileFiles copies the profile exports files into dir in the
// container and imports them.
func (e *ejbcaEnv) importProfileFiles(ctx context.Context, dir string, files map[string][]byte) error {
	for name, doc := range files {
		if err := e.ctr.CopyToContainer(ctx, doc, dir+"/"+name, 0o644); err != nil {
			return err
		}
	}
	out, err := e.cli(ctx, "ca", "importprofiles", "-d", dir)
	if err != nil {
		return err
	}
	if n := strings.Count(out, "Added"); n < len(files) {
		return fmt.Errorf("importprofiles added %d of %d profiles: %s", n, len(files), out)
	}
	return nil
}

// fixedProfiles returns the exports of EJBCA's ENDUSER certificate profile
// and EMPTY end entity profile.
func (e *ejbcaEnv) fixedProfiles(ctx context.Context) (enduser, empty []byte, err error) {
	c, err := e.approverClient()
	if err != nil {
		return nil, nil, err
	}
	if enduser, err = c.profile(ctx, fixedProfileID, "cp"); err != nil {
		return nil, nil, fmt.Errorf("get ENDUSER: %w", err)
	}
	if empty, err = c.profile(ctx, fixedProfileID, "eep"); err != nil {
		return nil, nil, fmt.Errorf("get EMPTY: %w", err)
	}
	return enduser, empty, nil
}

// checkProfiles verifies the connector admin sees the imported profiles.
func (e *ejbcaEnv) checkProfiles(ctx context.Context) error {
	c, err := e.adminClient()
	if err != nil {
		return err
	}
	eeps, err := c.authorizedEEPs(ctx)
	if err != nil {
		return fmt.Errorf("getAuthorizedEndEntityProfiles: %w", err)
	}
	if !slices.Contains(eeps, e.EEPTest) {
		return fmt.Errorf("getAuthorizedEndEntityProfiles lists %v, not %v", eeps, e.EEPTest)
	}
	cps, err := c.availableCPs(ctx, e.EEPTest.ID)
	if err != nil {
		return fmt.Errorf("getAvailableCertificateProfiles: %w", err)
	}
	for _, want := range []nameID{e.CPTest, e.CPApproval, e.CPDiscovery} {
		if !slices.Contains(cps, want) {
			return fmt.Errorf("getAvailableCertificateProfiles(%d) lists %v, not %v", e.EEPTest.ID, cps, want)
		}
	}
	return nil
}
