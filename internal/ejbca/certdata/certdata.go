// Package certdata decodes the certificate elements EJBCA returns.
package certdata

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/cvc"
)

// DER decodes one certificate element: Base64 of Base64 of an X.509 or CVC
// DER (inner text may carry PEM armour and whitespace), or a single Base64.
func DER(element string) ([]byte, error) {
	outer, err := base64.StdEncoding.DecodeString(StripSpace(element))
	if err != nil {
		return nil, errors.New("certificate element is not base64")
	}
	der := outer
	if !isCertificate(outer) {
		inner := strings.NewReplacer("-----BEGIN CERTIFICATE-----", "", "-----END CERTIFICATE-----", "").
			Replace(string(bytes.TrimSpace(outer)))
		if der, err = base64.StdEncoding.DecodeString(StripSpace(inner)); err != nil {
			return nil, errors.New("certificate element holds no base64 certificate")
		}
	}
	if !isCertificate(der) {
		return nil, errors.New("certificate element is not an X.509 or CVC certificate")
	}
	return der, nil
}

func isCertificate(der []byte) bool {
	if _, err := x509.ParseCertificate(der); err == nil {
		return true
	}
	return cvc.IsCertificate(der)
}

// StripSpace drops spaces, tabs and line breaks.
func StripSpace(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, s)
}
