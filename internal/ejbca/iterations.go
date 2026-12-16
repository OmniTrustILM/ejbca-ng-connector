package ejbca

import "encoding/asn1"

// maxIterations bounds the key derivation iterations of one PKCS#12 keystore,
// summed over its MAC and its encrypted parts. Common tools write from 2 000
// to 1 000 000 for each.
const maxIterations = 5_000_000

// checkIterations refuses a PKCS#12 keystore whose declared iteration counts
// would keep a CPU busy: neither go-pkcs12 nor pkcs12ToDER bounds them. A
// count inside an encrypted part cannot be seen here.
func checkIterations(p12 []byte) error {
	pfx, err := parseOne(p12)
	if err != nil {
		return errKeystoreUnreadable
	}
	authSafeInfo, err := pfx.child(1)
	if err != nil {
		return errKeystoreUnreadable
	}
	authSafe, err := parseOctets(authSafeInfo)
	if err != nil {
		return errKeystoreUnreadable
	}
	parts := []element{pfx, authSafe}
	for _, info := range authSafe.children {
		// An encrypted entry holds no readable contents.
		if contents, err := parseOctets(info); err == nil {
			parts = append(parts, contents)
		} else if isData(info) {
			return errKeystoreUnreadable
		}
	}
	left := int64(maxIterations)
	for _, p := range parts {
		if !p.spendIterations(&left) {
			return errIterations
		}
	}
	return nil
}

// parseOctets parses the octets of a ContentInfo of type data.
func parseOctets(info element) (element, error) {
	raw, err := explicitOctets(info)
	if err != nil {
		return element{}, err
	}
	return parseOne(raw)
}

func isData(info element) bool {
	oid, err := info.child(0)
	if err != nil {
		return false
	}
	var got asn1.ObjectIdentifier
	_, err = asn1.Unmarshal(oid.der(), &got)
	return err == nil && got.Equal(oidData)
}

// spendIterations takes every iteration count in e off left and reports
// whether all were positive and fitted. In PKCS#12 an INTEGER right after an
// OCTET STRING, the salt, is an iteration count.
func (e element) spendIterations(left *int64) bool {
	for i, c := range e.children {
		if i > 0 && c.tag == asn1.TagInteger && e.children[i-1].tag&^constructedBit == tagOctetString {
			var n int64
			if _, err := asn1.Unmarshal(c.der(), &n); err != nil || n < 1 || n > *left {
				return false
			}
			*left -= n
		}
		if !c.spendIterations(left) {
			return false
		}
	}
	return true
}
