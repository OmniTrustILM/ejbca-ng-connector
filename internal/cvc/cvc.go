// Package cvc reads what the connector needs of a card verifiable certificate
// request (BSI TR-03110 Part 3, Appendix C): its holder reference, and the
// request itself when an outer signature is wrapped around it. Signatures are
// not verified; EJBCA does that.
package cvc

import (
	"errors"
	"fmt"
	"unicode"
	"unicode/utf8"
)

const (
	tagCertificateRequest uint32 = 0x7F21 // the request or certificate: body and signature
	tagAuthenticatedData  uint32 = 0x67   // an authenticated request: request, authority reference, outer signature
	tagBody               uint32 = 0x7F4E
	tagHolderReference    uint32 = 0x5F20
	tagEffectiveDate      uint32 = 0x5F25
	tagExpirationDate     uint32 = 0x5F24
)

// Holder reference bounds: country (2) + mnemonic (1..9) + sequence (5).
const (
	countryLength  = 2
	sequenceLength = 5
	minReference   = countryLength + 1 + sequenceLength
	maxReference   = countryLength + 9 + sequenceLength
)

// Request is a card verifiable certificate request as the connector reads it.
type Request struct {
	// HolderReference is the holder reference the request asks for.
	HolderReference string
	// Authenticated reports that an outer signature made with the previous key is
	// wrapped around the request.
	Authenticated bool
}

// ParseRequest reads a certificate request or an authenticated request.
func ParseRequest(der []byte) (Request, error) {
	top, rest, err := readTLV(der)
	if err != nil {
		return Request{}, err
	}
	if len(rest) != 0 {
		return Request{}, errors.New("the CVC request has bytes after its data")
	}
	inner := top
	authenticated := top.tag == tagAuthenticatedData
	if authenticated {
		children, err := readAll(top.value)
		if err != nil {
			return Request{}, err
		}
		if inner, err = find(children, tagCertificateRequest); err != nil {
			return Request{}, errors.New("the authenticated CVC request holds no certificate request")
		}
	}
	holder, err := holderReference(inner)
	if err != nil {
		return Request{}, err
	}
	return Request{HolderReference: holder, Authenticated: authenticated}, nil
}

// IsCVC reports whether der is a card verifiable certificate or a plain
// certificate request: the outer object is a certificate body with a holder
// reference. A request has the shape of a certificate without its validity,
// so both qualify.
func IsCVC(der []byte) bool {
	top, rest, err := readTLV(der)
	if err != nil || len(rest) != 0 {
		return false
	}
	_, err = holderReference(top)
	return err == nil
}

// IsCertificate reports whether der is an issued card verifiable
// certificate: a CVC whose body holds an effective and an expiration date.
func IsCertificate(der []byte) bool {
	top, rest, err := readTLV(der)
	if err != nil || len(rest) != 0 {
		return false
	}
	fields, err := bodyFields(top)
	if err != nil {
		return false
	}
	for _, tag := range []uint32{tagHolderReference, tagEffectiveDate, tagExpirationDate} {
		if _, err := find(fields, tag); err != nil {
			return false
		}
	}
	return true
}

// HolderReference returns the holder reference of an issued card verifiable
// certificate.
func HolderReference(der []byte) (string, error) {
	if !IsCertificate(der) {
		return "", errors.New("the data is not an issued CVC")
	}
	top, _, _ := readTLV(der) // read by IsCertificate
	return holderReference(top)
}

// holderReference returns the holder reference in the body of a certificate or
// request object.
func holderReference(object tlv) (string, error) {
	fields, err := bodyFields(object)
	if err != nil {
		return "", err
	}
	holder, err := find(fields, tagHolderReference)
	if err != nil {
		return "", errors.New("the CVC request has no holder reference")
	}
	return string(holder.value), nil
}

// bodyFields returns the data objects of the body of a certificate or request
// object.
func bodyFields(object tlv) ([]tlv, error) {
	if object.tag != tagCertificateRequest {
		return nil, fmt.Errorf("the data is not a CVC request: tag %X", object.tag)
	}
	sections, err := readAll(object.value)
	if err != nil {
		return nil, err
	}
	body, err := find(sections, tagBody)
	if err != nil {
		return nil, errors.New("the CVC request has no body")
	}
	return readAll(body.value)
}

// SplitHolderReference splits a holder reference into its country (two
// letters A-Z), mnemonic (1 to 9 characters) and sequence (5 characters). The
// whole reference must be printable ASCII.
func SplitHolderReference(chr string) (country, mnemonic, sequence string, err error) {
	if len(chr) < minReference || len(chr) > maxReference {
		return "", "", "", errors.New("the holder reference has an unsupported length")
	}
	for i := range len(chr) {
		if chr[i] < 0x20 || chr[i] > 0x7E {
			return "", "", "", errors.New("the holder reference is not printable ASCII")
		}
	}
	for i := range countryLength {
		if chr[i] < 'A' || chr[i] > 'Z' {
			return "", "", "", errors.New("the holder reference country is not two letters")
		}
	}
	return chr[:countryLength], chr[countryLength : len(chr)-sequenceLength], chr[len(chr)-sequenceLength:], nil
}

// SplitIssuedHolderReference splits the holder reference of an issued
// certificate as EJBCA reads it: UTF-8, in characters, not bytes. The country
// is two letters A-Z, the mnemonic 1 to 9 printable characters of any script
// and the sequence 5 printable characters.
func SplitIssuedHolderReference(chr string) (country, mnemonic, sequence string, err error) {
	if !utf8.ValidString(chr) {
		return "", "", "", errors.New("the holder reference is not valid UTF-8")
	}
	runes := []rune(chr)
	if len(runes) < minReference || len(runes) > maxReference {
		return "", "", "", errors.New("the holder reference has an unsupported length")
	}
	for _, r := range runes {
		if !unicode.IsPrint(r) {
			return "", "", "", errors.New("the holder reference is not printable")
		}
	}
	for _, r := range runes[:countryLength] {
		if r < 'A' || r > 'Z' {
			return "", "", "", errors.New("the holder reference country is not two letters")
		}
	}
	end := len(runes) - sequenceLength
	return string(runes[:countryLength]), string(runes[countryLength:end]), string(runes[end:]), nil
}

type tlv struct {
	tag   uint32
	value []byte
}

func find(items []tlv, tag uint32) (tlv, error) {
	for _, item := range items {
		if item.tag == tag {
			return item, nil
		}
	}
	return tlv{}, errors.New("not found")
}

func readAll(data []byte) ([]tlv, error) {
	var items []tlv
	for len(data) > 0 {
		item, rest, err := readTLV(data)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
		data = rest
	}
	return items, nil
}

// readTLV reads one BER-encoded data object from the start of data.
func readTLV(data []byte) (tlv, []byte, error) {
	if len(data) == 0 {
		return tlv{}, nil, errors.New("the CVC request is empty")
	}
	tag, pos, err := readTag(data)
	if err != nil {
		return tlv{}, nil, err
	}
	length, pos, err := readLength(data, pos)
	if err != nil {
		return tlv{}, nil, err
	}
	if pos+length > len(data) {
		return tlv{}, nil, errors.New("the CVC request is truncated")
	}
	return tlv{tag: tag, value: data[pos : pos+length]}, data[pos+length:], nil
}

// readTag reads the tag at the start of data, which is not empty, and returns it
// with the position after it.
func readTag(data []byte) (uint32, int, error) {
	tag := uint32(data[0])
	pos := 1
	if tag&0x1F != 0x1F {
		return tag, pos, nil
	}
	for {
		if pos >= len(data) || pos > 3 {
			return 0, 0, errors.New("the CVC request has a truncated tag")
		}
		b := data[pos]
		pos++
		tag = tag<<8 | uint32(b)
		if b&0x80 == 0 {
			return tag, pos, nil
		}
	}
}

// readLength reads the length at pos and returns it with the position after it.
func readLength(data []byte, pos int) (int, int, error) {
	if pos >= len(data) {
		return 0, 0, errors.New("the CVC request has a truncated length")
	}
	length := int(data[pos])
	pos++
	if length&0x80 == 0 {
		return length, pos, nil
	}
	count := length & 0x7F
	if count == 0 || count > 2 || pos+count > len(data) {
		return 0, 0, errors.New("the CVC request has an unsupported length")
	}
	length = 0
	for range count {
		length = length<<8 | int(data[pos])
		pos++
	}
	return length, pos, nil
}
