// Package tlstrust implements a two-tier TLS trust model.
//
// The global base is the host's system trust roots (x509.SystemCertPool) plus
// every parseable PEM CERTIFICATE block found in the TRUSTED_CERTIFICATES
// environment variable. On top of that, ForAuthority layers a per-authority
// list of base64-DER certificates, producing a *tls.Config whose RootCAs is the
// base pool plus the authority's extra anchors:
//
//   - Unparseable global PEM blocks are skipped with a WARN
//     ("Skipping unparseable trusted certificate block"); a bundle that contains
//     no BEGIN CERTIFICATE marker yields zero extra certs and no error.
//   - Blank/unparseable per-authority entries are skipped with a WARN
//     ("Skipping unparseable per-authority tlsTrust entry").
//   - An empty/nil per-authority overlay short-circuits to the cached global
//     trust (the same *tls.Config instance is returned every time).
package tlstrust

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
)

// EnvTrustedCertificates is the environment variable holding the global PEM
// trust bundle.
const EnvTrustedCertificates = "TRUSTED_CERTIFICATES"

// pemCertificateType is the PEM block type for X.509 certificates; only blocks
// of this type are considered when parsing the global bundle.
const pemCertificateType = "CERTIFICATE"

// Trust holds the global trust base and produces per-authority *tls.Config
// overlays on top of it. It is safe for concurrent reads after construction.
type Trust struct {
	base   *x509.CertPool // system pool + global PEM bundle
	log    *slog.Logger
	global *tls.Config // cached config for empty overlay (same instance returned)
}

// New builds the global trust from the system roots and pemBundle, as the
// package doc describes. The error of x509.SystemCertPool is returned: it can
// fail on systems without a trust store.
func New(pemBundle string, log *slog.Logger) (*Trust, error) {
	if log == nil {
		log = slog.Default()
	}

	base, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("load system trust roots: %w", err)
	}

	if strings.TrimSpace(pemBundle) != "" {
		added := addPEMBundle(base, pemBundle, log)
		log.Info("loaded global trusted certificates", "count", added)
	} else {
		log.Info("no TRUSTED_CERTIFICATES configured; using system trust roots only")
	}

	return &Trust{
		base:   base,
		log:    log,
		global: &tls.Config{RootCAs: base, MinVersion: tls.VersionTLS12},
	}, nil
}

// NewFromEnv builds the global trust from the EnvTrustedCertificates
// environment variable. An unset or blank value yields a Trust backed by the
// system roots only.
func NewFromEnv(log *slog.Logger) (*Trust, error) {
	return New(os.Getenv(EnvTrustedCertificates), log)
}

// ForAuthority returns a *tls.Config whose RootCAs is the global base pool plus
// the per-authority base64-DER certificates, with \r, \n and spaces stripped
// from each entry before decoding.
func (t *Trust) ForAuthority(base64DER []string) *tls.Config {
	if len(base64DER) == 0 {
		return t.global
	}

	pool := t.base.Clone()
	added := 0
	for _, entry := range base64DER {
		cleaned := stripWhitespace(entry)
		if cleaned == "" {
			continue
		}
		der, err := base64.StdEncoding.DecodeString(cleaned)
		if err != nil {
			t.log.Warn("Skipping unparseable per-authority tlsTrust entry", "error", err)
			continue
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.log.Warn("Skipping unparseable per-authority tlsTrust entry", "error", err)
			continue
		}
		pool.AddCert(cert)
		added++
		t.log.Info("per-authority trust added",
			"subject", cert.Subject.String(),
			"serial", cert.SerialNumber.Text(16))
	}

	if added == 0 {
		// Nothing usable in the overlay — behaves like the global trust, but we
		// still return a distinct config so callers can rely on the contract
		// that a non-empty overlay never aliases the cached global instance.
		return &tls.Config{RootCAs: t.base.Clone(), MinVersion: tls.VersionTLS12}
	}
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
}

// Fingerprint returns "none" for an empty overlay; otherwise the first 16 hex
// characters of the SHA-256 over the sorted entries joined by "|". It is
// order-independent and never mutates the input slice, making it suitable as a
// per-authority trust cache-key component.
func Fingerprint(base64DER []string) string {
	if len(base64DER) == 0 {
		return "none"
	}
	sorted := make([]string, len(base64DER))
	copy(sorted, base64DER)
	sort.Strings(sorted)
	sum := sha256.Sum256([]byte(strings.Join(sorted, "|")))
	return hex.EncodeToString(sum[:])[:16]
}

// addPEMBundle decodes every CERTIFICATE block in bundle and adds the parseable
// ones to pool, returning the count added. Non-CERTIFICATE blocks and
// unparseable certificates are skipped (the latter with a WARN). A bundle with
// no PEM blocks contributes nothing.
func addPEMBundle(pool *x509.CertPool, bundle string, log *slog.Logger) int {
	rest := []byte(bundle)
	added := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != pemCertificateType {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			log.Warn("Skipping unparseable trusted certificate block", "error", err)
			continue
		}
		pool.AddCert(cert)
		added++
		log.Info("added global trusted certificate",
			"subject", cert.Subject.String(),
			"serial", cert.SerialNumber.Text(16))
	}
	return added
}

// stripWhitespace removes carriage returns, newlines and spaces.
func stripWhitespace(s string) string {
	return strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "", " ", "").Replace(s))
}
