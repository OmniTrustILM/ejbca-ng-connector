// Package ejbca builds the connection to an EJBCA server.
package ejbca

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/pavlo-v-chernykh/keystore-go/v4"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/tlstrust"
)

// KeystoreError reports a client keystore that cannot be used. Its message
// names the attribute and never carries keystore content or password.
type KeystoreError struct {
	msg string
}

// NewKeystoreError returns a KeystoreError with message msg.
func NewKeystoreError(msg string) *KeystoreError { return &KeystoreError{msg: msg} }

func (e *KeystoreError) Error() string { return e.msg }

var (
	errKeystoreUnreadable = NewKeystoreError(attr.NameClientKeystore + " cannot be read: the keystore password is wrong or the keystore is damaged")
	errWrongPassword      = NewKeystoreError(attr.NameClientKeystore + " cannot be opened: the keystore password is wrong")
	errNotOneKeyEntry     = NewKeystoreError(attr.NameClientKeystore + " must contain exactly one private key entry")
	errIterations         = NewKeystoreError(fmt.Sprintf("%s cannot be used: its key derivation iteration counts must be positive and at most %d in total",
		attr.NameClientKeystore, maxIterations))
)

// ClientTLS returns the TLS configuration for talking to the authority: the
// authority's trust anchors plus the client certificate from its keystore.
func ClientTLS(a attr.Authority, trust *tlstrust.Trust) (*tls.Config, error) {
	cert, err := loadClientCertificate(a.Keystore)
	if err != nil {
		return nil, err
	}
	// ForAuthority returns a shared instance when there is no trust overlay.
	cfg := trust.ForAuthority(a.TrustDER).Clone()
	cfg.Certificates = []tls.Certificate{cert}
	return cfg, nil
}

func loadClientCertificate(ks attr.Keystore) (tls.Certificate, error) {
	switch ks.Type {
	case mdl.KEYSTORETYPE_PKCS12:
		return loadPKCS12(ks)
	case mdl.KEYSTORETYPE_JKS:
		return loadJKS(ks)
	default:
		return tls.Certificate{}, NewKeystoreError(attr.NameClientKeystore + " must be a PKCS12 or JKS key store")
	}
}

// loadPKCS12 reads a DER PKCS#12 keystore, or a BER one re-encoded as DER.
func loadPKCS12(ks attr.Keystore) (tls.Certificate, error) {
	if err := checkIterations(ks.Content); err != nil {
		return tls.Certificate{}, err
	}
	key, leaf, chain, err := pkcs12.DecodeChain(ks.Content, ks.Password)
	if err != nil && !errors.Is(err, pkcs12.ErrIncorrectPassword) {
		der, berErr := pkcs12ToDER(ks.Content, ks.Password)
		if berErr != nil {
			return tls.Certificate{}, keystoreError(berErr)
		}
		key, leaf, chain, err = pkcs12.DecodeChain(der, ks.Password)
	}
	if err != nil {
		return tls.Certificate{}, keystoreError(err)
	}
	return assemble(key, leaf, chain)
}

func keystoreError(err error) error {
	if errors.Is(err, pkcs12.ErrIncorrectPassword) || errors.Is(err, errBERMAC) {
		return errWrongPassword
	}
	return errKeystoreUnreadable
}

func loadJKS(ks attr.Keystore) (tls.Certificate, error) {
	store := keystore.New(keystore.WithMinPasswordLen(0))
	if err := store.Load(bytes.NewReader(ks.Content), []byte(ks.Password)); err != nil {
		return tls.Certificate{}, errKeystoreUnreadable
	}
	var alias string
	for _, a := range store.Aliases() {
		if !store.IsPrivateKeyEntry(a) {
			continue
		}
		if alias != "" {
			return tls.Certificate{}, errNotOneKeyEntry
		}
		alias = a
	}
	if alias == "" {
		return tls.Certificate{}, errNotOneKeyEntry
	}
	entry, err := store.GetPrivateKeyEntry(alias, []byte(ks.Password))
	if err != nil {
		return tls.Certificate{}, errKeystoreUnreadable
	}
	key, err := x509.ParsePKCS8PrivateKey(entry.PrivateKey)
	if err != nil {
		return tls.Certificate{}, errKeystoreUnreadable
	}
	certs := make([]*x509.Certificate, 0, len(entry.CertificateChain))
	for _, c := range entry.CertificateChain {
		parsed, err := x509.ParseCertificate(c.Content)
		if err != nil {
			return tls.Certificate{}, errKeystoreUnreadable
		}
		certs = append(certs, parsed)
	}
	if len(certs) == 0 {
		return tls.Certificate{}, NewKeystoreError(attr.NameClientKeystore + " private key entry has no certificate")
	}
	return assemble(key, certs[0], certs[1:])
}

func assemble(key any, leaf *x509.Certificate, chain []*x509.Certificate) (tls.Certificate, error) {
	if key == nil || leaf == nil {
		return tls.Certificate{}, errKeystoreUnreadable
	}
	der := [][]byte{leaf.Raw}
	for _, c := range chain {
		der = append(der, c.Raw)
	}
	return tls.Certificate{Certificate: der, PrivateKey: key, Leaf: leaf}, nil
}
