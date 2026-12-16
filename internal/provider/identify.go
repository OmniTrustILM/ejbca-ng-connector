package provider

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"log/slog"
	"math/big"
	"strings"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/cvc"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/rest"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/problem"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
)

const (
	detailNotIdentified = "EJBCA has no such certificate under the CA, end entity profile and certificate " +
		"profile of the RA profile"
	detailNotCertificate = "the certificate is not a valid X.509 certificate"
	detailNotCVC         = "the certificate is not a valid card verifiable certificate"
)

// identified is a certificate to identify: an X.509 certificate, found by its
// serial number, or a CVC, found by its holder's subject DN. EJBCA derives a
// CVC's serial number from its sequence in a way that varies between
// versions and gives many certificates the same one.
type identified struct {
	der    []byte
	serial *big.Int // X.509
	holder string   // CVC: the subject DN EJBCA stores, see holderDN
}

// logAttr names the certificate in logs.
func (c identified) logAttr() slog.Attr {
	if c.serial == nil {
		return slog.String("holder", c.holder)
	}
	return slog.String("serialNumber", searchSerial(c.serial))
}

// Identify finds the certificate in EJBCA under the RA profile's CA, end
// entity profile and certificate profile and answers the metadata naming its
// end entity.
func (p *Provider) Identify(ctx context.Context, req *mdl.CertificateIdentificationRequestDtoV3) (*mdl.CertificateIdentificationResponseDtoV3, error) {
	ra, err := attr.ParseRAProfile(req.RaProfileAttributes)
	if err != nil {
		return nil, err
	}
	cert, err := parseIdentified(req.Certificate)
	if err != nil {
		return nil, err
	}
	a, clients, err := p.connect(req.AuthorityAttributes)
	if err != nil {
		return nil, err
	}
	defer clients.Close()
	username, err := identify(ctx, clients, cert, ra)
	if err != nil {
		return nil, err
	}
	shared.LoggerFromContext(ctx).LogAttrs(ctx, slog.LevelInfo, "certificate identified",
		slog.String("host", a.BaseURL.Host), cert.logAttr(), slog.String("username", username))
	return mdl.NewCertificateIdentificationResponseDtoV3(attr.CertificateMeta(username, ra)), nil
}

// identify returns the username of the end entity EJBCA issued cert to under
// the RA profile's CA, end entity profile and certificate profile.
func identify(ctx context.Context, clients *ejbca.Clients, cert identified, ra attr.RAProfile) (string, error) {
	var (
		username string
		matched  bool
		err      error
	)
	if cert.serial != nil {
		var found []rest.Certificate
		found, err = clients.REST.SearchBySerial(ctx, searchSerial(cert.serial), ra.CA.Name)
		if err == nil {
			username, matched = match(ctx, found, cert, ra)
		}
	} else {
		username, matched, err = searchHolder(ctx, clients.REST, cert, ra)
	}
	if p := holderProblem(err); p != nil {
		return "", p
	}
	if err != nil {
		return "", problem.FromEJBCA(err)
	}
	if !matched || username == "" {
		return "", notIdentified()
	}
	return username, nil
}

// match looks for cert among found. It reports whether one is cert and, when
// that one is under the RA profile's end entity profile and certificate
// profile, its username.
func match(ctx context.Context, found []rest.Certificate, cert identified, ra attr.RAProfile) (string, bool) {
	for _, c := range found {
		if !sameCertificate(c.Base64Cert, cert.der) {
			continue
		}
		if c.EndEntityProfileID != ra.EEP.ID || c.CertificateProfileID != ra.CP.ID {
			shared.LoggerFromContext(ctx).LogAttrs(ctx, slog.LevelDebug, "certificate found under other profiles",
				cert.logAttr(), slog.Int("endEntityProfileId", c.EndEntityProfileID),
				slog.Int("certificateProfileId", c.CertificateProfileID))
			return "", true
		}
		return c.Username, true
	}
	return "", false
}

// searchSerial is the serial number in upper-case hex, padded to the 8
// characters from which EJBCA reads a search query as a hex serial number.
func searchSerial(serial *big.Int) string {
	return fmt.Sprintf("%08X", serial)
}

// sameCertificate reports whether b64, a search answer's certificate,
// holds der. EJBCA encodes it twice; once is accepted too.
func sameCertificate(b64 string, der []byte) bool {
	outer, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return false
	}
	if bytes.Equal(outer, der) {
		return true
	}
	inner, err := base64.StdEncoding.DecodeString(string(outer))
	return err == nil && bytes.Equal(inner, der)
}

// parseIdentified decodes the Base64 DER of an X.509 certificate or an
// issued card verifiable certificate.
func parseIdentified(b64 string) (identified, error) {
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(b64), ""))
	if err != nil {
		return identified{}, request.Invalid(detailNotCertificate)
	}
	cert, err := x509.ParseCertificate(der)
	if err == nil {
		return identified{der: cert.Raw, serial: cert.SerialNumber}, nil
	}
	if !cvc.IsCVC(der) {
		return identified{}, request.Invalid(detailNotCertificate)
	}
	chr, err := cvc.HolderReference(der)
	if err != nil {
		return identified{}, request.Invalid(detailNotCVC)
	}
	dn, ok := holderDN(chr)
	if !ok {
		return identified{}, request.Invalid(detailNotCVC)
	}
	return identified{der: der, holder: dn}, nil
}

// parseCertificate decodes the Base64 DER of an X.509 certificate. A card
// verifiable certificate is refused with cvcDetail.
func parseCertificate(b64, cvcDetail string) (*x509.Certificate, error) {
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(b64), ""))
	if err != nil {
		return nil, request.Invalid(detailNotCertificate)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		if cvc.IsCVC(der) {
			return nil, request.Invalid(cvcDetail)
		}
		return nil, request.Invalid(detailNotCertificate)
	}
	return cert, nil
}

func notIdentified() *shared.Error {
	e := *authority.ErrCertificateNotFound
	e.Detail = detailNotIdentified
	return &e
}
