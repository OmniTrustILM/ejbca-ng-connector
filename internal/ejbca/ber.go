package ejbca

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"hash"
)

// BER-encoded PKCS#12 support. EJBCA before 9.4 writes its keystores in BER
// (indefinite lengths, constructed octet strings), which go-pkcs12 does not
// read. Its MAC covers the BER bytes of the authenticated safe, so the
// re-encoded keystore needs a new MAC: the original is checked with the
// password first, then the DER keystore is sealed again with the same
// algorithm and salt.

var (
	errBER          = errors.New("malformed BER")
	errBERMAC       = errors.New("PKCS#12 MAC does not match")
	errBERAlgorithm = errors.New("PKCS#12 MAC algorithm not supported")
)

var (
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEncryptedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
	oidMACSHA1       = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidMACSHA256     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
)

const (
	tagOctetString            = 0x04
	tagConstructedOctetString = 0x24
	tagImplicitOctetString    = 0x80 // [0] IMPLICIT OCTET STRING, primitive
	constructedBit            = 0x20
)

// maxDepth bounds the nesting of a BER element; a PKCS#12 keystore nests
// about ten levels deep.
const maxDepth = 32

// element is one BER element with a single-octet tag.
type element struct {
	tag      byte
	content  []byte    // primitive content
	children []element // constructed content
}

func (e element) constructed() bool { return e.tag&constructedBit != 0 }

// parseElement reads one BER element from b, nested depth levels deep, and
// returns it with the bytes after it.
func parseElement(b []byte, depth int) (element, []byte, error) {
	if depth > maxDepth || len(b) < 2 || b[0]&0x1f == 0x1f {
		return element{}, nil, errBER
	}
	e := element{tag: b[0]}
	length, b, err := readLength(b[1:])
	if err != nil {
		return element{}, nil, err
	}
	if length < 0 {
		if !e.constructed() {
			return element{}, nil, errBER
		}
		return parseIndefinite(e, b, depth)
	}
	content, rest := b[:length], b[length:]
	if !e.constructed() {
		e.content = content
		return e, rest, nil
	}
	if e.children, err = parseChildren(content, depth); err != nil {
		return element{}, nil, err
	}
	return e, rest, e.checkSegments()
}

// readLength reads a length octet sequence from b and returns the length,
// -1 for the indefinite form, and the bytes after it.
func readLength(b []byte) (int, []byte, error) {
	first, b := int(b[0]), b[1:]
	if first == 0x80 {
		return -1, b, nil
	}
	if first < 0x80 {
		if first > len(b) {
			return 0, nil, errBER
		}
		return first, b, nil
	}
	n := first & 0x7f
	if n > 4 || len(b) < n {
		return 0, nil, errBER
	}
	// Accumulate unsigned: four octets overflow a 32-bit int.
	var length uint64
	for _, c := range b[:n] {
		length = length<<8 | uint64(c)
	}
	b = b[n:]
	if length > uint64(len(b)) {
		return 0, nil, errBER
	}
	return int(length), b, nil
}

// parseIndefinite reads the children of e up to the end-of-contents octets.
func parseIndefinite(e element, b []byte, depth int) (element, []byte, error) {
	for {
		if len(b) >= 2 && b[0] == 0 && b[1] == 0 {
			return e, b[2:], e.checkSegments()
		}
		child, rest, err := parseElement(b, depth+1)
		if err != nil {
			return element{}, nil, err
		}
		e.children, b = append(e.children, child), rest
	}
}

// parseChildren reads the elements of a definite-length content.
func parseChildren(content []byte, depth int) ([]element, error) {
	var children []element
	for len(content) > 0 {
		child, rest, err := parseElement(content, depth+1)
		if err != nil {
			return nil, err
		}
		children, content = append(children, child), rest
	}
	return children, nil
}

// checkSegments refuses a constructed OCTET STRING with other segments.
func (e element) checkSegments() error {
	if e.tag != tagConstructedOctetString {
		return nil
	}
	_, err := e.octets()
	return err
}

// parseOne reads b, which must hold exactly one BER element.
func parseOne(b []byte) (element, error) {
	e, rest, err := parseElement(b, 0)
	if err == nil && len(rest) != 0 {
		err = errBER
	}
	return e, err
}

// octets returns the content of a string element, joining the segments of a
// constructed one, which must be OCTET STRINGs.
func (e element) octets() ([]byte, error) {
	if !e.constructed() {
		return e.content, nil
	}
	var out []byte
	for _, c := range e.children {
		if c.tag != tagOctetString && c.tag != tagConstructedOctetString {
			return nil, errBER
		}
		o, err := c.octets()
		if err != nil {
			return nil, err
		}
		out = append(out, o...)
	}
	return out, nil
}

// der encodes e with definite lengths; a constructed octet string becomes a
// primitive one.
func (e element) der() []byte {
	if e.tag == tagConstructedOctetString {
		// parseElement checked the segments.
		o, _ := e.octets()
		return encodeTLV(tagOctetString, o)
	}
	if !e.constructed() {
		return encodeTLV(e.tag, e.content)
	}
	var content []byte
	for _, c := range e.children {
		content = append(content, c.der()...)
	}
	return encodeTLV(e.tag, content)
}

func encodeTLV(tag byte, content []byte) []byte {
	out := []byte{tag}
	n := len(content)
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	default:
		var l []byte
		for ; n > 0; n >>= 8 {
			l = append([]byte{byte(n)}, l...)
		}
		out = append(append(out, 0x80|byte(len(l))), l...)
	}
	return append(out, content...)
}

// child returns the i-th child of a constructed element.
func (e element) child(i int) (element, error) {
	if !e.constructed() || i >= len(e.children) {
		return element{}, errBER
	}
	return e.children[i], nil
}

// pkcs12ToDER re-encodes a BER PKCS#12 keystore as DER: it checks the MAC
// with password, normalises the authenticated safe and the safe contents of
// its data entries, and seals the result with a new MAC.
func pkcs12ToDER(p12 []byte, password string) ([]byte, error) {
	pfx, err := parseOne(p12)
	if err != nil {
		return nil, err
	}
	authSafeInfo, err := pfx.child(1)
	if err != nil {
		return nil, err
	}
	authSafeBER, err := explicitOctets(authSafeInfo)
	if err != nil {
		return nil, err
	}
	macElement, err := pfx.child(2)
	if err != nil {
		return nil, err
	}
	var mac macData
	if _, err := asn1.Unmarshal(macElement.der(), &mac); err != nil {
		return nil, errBER
	}
	pw, err := mac.verify(authSafeBER, password)
	if err != nil {
		return nil, err
	}

	authSafe, err := normaliseAuthSafe(authSafeBER)
	if err != nil {
		return nil, err
	}
	// The resealed keystore never leaves the process: one iteration will do.
	mac.Iterations = 1
	if mac.Mac.Digest, err = mac.sum(authSafe, pw); err != nil {
		return nil, err
	}
	macDER, err := asn1.Marshal(mac)
	if err != nil {
		return nil, err
	}
	version, _ := pfx.child(0)
	info := encodeTLV(asn1.TagSequence|constructedBit, append(
		encodeTLV(asn1.TagOID, mustChild(authSafeInfo, 0).content),
		encodeTLV(0xa0, encodeTLV(tagOctetString, authSafe))...))
	return encodeTLV(asn1.TagSequence|constructedBit,
		bytes.Join([][]byte{version.der(), info, macDER}, nil)), nil
}

// mustChild returns a child whose presence the caller has checked.
func mustChild(e element, i int) element { c, _ := e.child(i); return c }

// explicitOctets returns the octets of a ContentInfo of type data: its
// [0] EXPLICIT OCTET STRING, primitive or constructed.
func explicitOctets(info element) ([]byte, error) {
	oid, err := info.child(0)
	if err != nil {
		return nil, err
	}
	var got asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(oid.der(), &got); err != nil || !got.Equal(oidData) {
		return nil, errBER
	}
	wrapper, err := info.child(1)
	if err != nil {
		return nil, err
	}
	s, err := wrapper.child(0)
	if err != nil {
		return nil, err
	}
	if s.tag != tagOctetString && s.tag != tagConstructedOctetString {
		return nil, errBER
	}
	return s.octets()
}

// normaliseAuthSafe returns the DER of a BER authenticated safe. The safe
// contents of a data entry are normalised too; an encrypted entry's
// [0] IMPLICIT content is joined into one primitive string. Encrypted safe
// contents are left as written.
func normaliseAuthSafe(ber []byte) ([]byte, error) {
	safe, err := parseOne(ber)
	if err != nil {
		return nil, err
	}
	var content []byte
	for _, info := range safe.children {
		der, err := normaliseContentInfo(info)
		if err != nil {
			return nil, err
		}
		content = append(content, der...)
	}
	return encodeTLV(asn1.TagSequence|constructedBit, content), nil
}

func normaliseContentInfo(info element) ([]byte, error) {
	oidElement, err := info.child(0)
	if err != nil {
		return nil, err
	}
	var oid asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(oidElement.der(), &oid); err != nil {
		return nil, errBER
	}
	wrapper, err := info.child(1)
	if err != nil {
		return nil, err
	}
	var inner []byte
	switch {
	case oid.Equal(oidData):
		raw, err := explicitOctets(info)
		if err != nil {
			return nil, err
		}
		contents, err := parseOne(raw)
		if err != nil {
			return nil, err
		}
		inner = encodeTLV(tagOctetString, contents.der())
	case oid.Equal(oidEncryptedData):
		data, err := wrapper.child(0)
		if err != nil {
			return nil, err
		}
		if inner, err = normaliseEncryptedData(data); err != nil {
			return nil, err
		}
	default:
		return nil, errBER
	}
	return encodeTLV(asn1.TagSequence|constructedBit,
		append(oidElement.der(), encodeTLV(0xa0, inner)...)), nil
}

// normaliseEncryptedData returns the DER of EncryptedData { version,
// EncryptedContentInfo { type, algorithm, [0] IMPLICIT OCTET STRING } }.
func normaliseEncryptedData(data element) ([]byte, error) {
	version, err := data.child(0)
	if err != nil {
		return nil, err
	}
	eci, err := data.child(1)
	if err != nil {
		return nil, err
	}
	parts := make([][]byte, 0, len(eci.children))
	for i, c := range eci.children {
		if i == 2 {
			o, err := c.octets()
			if err != nil {
				return nil, err
			}
			parts = append(parts, encodeTLV(tagImplicitOctetString, o))
			continue
		}
		parts = append(parts, c.der())
	}
	return encodeTLV(asn1.TagSequence|constructedBit, append(version.der(),
		encodeTLV(asn1.TagSequence|constructedBit, bytes.Join(parts, nil))...)), nil
}

// macData is the PKCS#12 MacData.
type macData struct {
	Mac struct {
		Algorithm pkix.AlgorithmIdentifier
		Digest    []byte
	}
	Salt       []byte
	Iterations int `asn1:"optional,default:1"`
}

// verify checks the MAC of message under password and returns the password
// bytes that match. Like go-pkcs12, an empty password is tried as an empty
// BMPString and then as no bytes at all.
func (m macData) verify(message []byte, password string) ([]byte, error) {
	pw, err := bmpPassword(password)
	if err != nil {
		return nil, errBERMAC
	}
	candidates := [][]byte{pw}
	if password == "" {
		candidates = append(candidates, nil)
	}
	for _, c := range candidates {
		sum, err := m.sum(message, c)
		if err != nil {
			return nil, err
		}
		if hmac.Equal(sum, m.Mac.Digest) {
			return c, nil
		}
	}
	return nil, errBERMAC
}

// sum returns the PKCS#12 HMAC of message under the password bytes pw (RFC
// 7292, appendix B).
func (m macData) sum(message, pw []byte) ([]byte, error) {
	var h func() hash.Hash
	switch alg := m.Mac.Algorithm.Algorithm; {
	case alg.Equal(oidMACSHA1):
		h = sha1.New
	case alg.Equal(oidMACSHA256):
		h = sha256.New
	default:
		return nil, errBERAlgorithm
	}
	key := pkcs12KDF(h, 3, m.Salt, pw, m.Iterations, h().Size())
	mac := hmac.New(h, key)
	mac.Write(message)
	return mac.Sum(nil), nil
}

// bmpPassword is password as a zero-terminated UCS-2 string. Characters
// outside the Basic Multilingual Plane are refused, as go-pkcs12 does.
func bmpPassword(password string) ([]byte, error) {
	var out []byte
	for _, r := range password {
		if r > 0xffff {
			return nil, errBERMAC
		}
		out = append(out, byte(r>>8), byte(r))
	}
	return append(out, 0, 0), nil
}

// pkcs12KDF derives size bytes for purpose id (RFC 7292, appendix B.2).
func pkcs12KDF(h func() hash.Hash, id byte, salt, password []byte, iterations, size int) []byte {
	v := h().BlockSize()
	d := bytes.Repeat([]byte{id}, v)
	i := append(fill(salt, v), fill(password, v)...)
	var out []byte
	for len(out) < size {
		a := h()
		a.Write(d)
		a.Write(i)
		sum := a.Sum(nil)
		for range iterations - 1 {
			a.Reset()
			a.Write(sum)
			sum = a.Sum(sum[:0])
		}
		out = append(out, sum...)
		b := fill(sum, v)[:v]
		for j := 0; j < len(i); j += v {
			carry := 1
			for k := v - 1; k >= 0; k-- {
				x := int(i[j+k]) + int(b[k]) + carry
				i[j+k], carry = byte(x), x>>8
			}
		}
	}
	return out[:size]
}

// fill repeats b to the next multiple of v bytes; an empty b stays empty.
func fill(b []byte, v int) []byte {
	if len(b) == 0 {
		return nil
	}
	out := make([]byte, v*((len(b)+v-1)/v))
	for k := range out {
		out[k] = b[k%len(b)]
	}
	return out
}
