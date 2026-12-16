//go:build integration

package integration

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
)

// oidOrganizationIdentifier is the X.520 organizationIdentifier attribute.
var oidOrganizationIdentifier = asn1.ObjectIdentifier{2, 5, 4, 97}

// oidECDSAWithSHA256 signs the CRMF proof of possession.
var oidECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// csr is the content of a certificate request the suite builds.
type csr struct {
	subject pkix.Name
	dns     []string
	emails  []string
	key     *ecdsa.PrivateKey // a new key when nil
}

// pkcs10 returns the Base64 DER PKCS#10 request of c, signed with a new key.
func pkcs10(t *testing.T, c csr) string {
	t.Helper()
	key := c.key
	if key == nil {
		key = newKey(t)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:        c.subject,
		DNSNames:       c.dns,
		EmailAddresses: c.emails,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// crmfMessage returns the Base64 DER CertReqMessages (RFC 4211) of one
// request for subject with a signature proof of possession over its
// CertRequest. With brokenPOP the last signature byte is flipped.
func crmfMessage(t *testing.T, subject pkix.Name, brokenPOP bool) string {
	t.Helper()
	key := newKey(t)
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	name, err := asn1.Marshal(subject.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	// CertTemplate: subject [5] EXPLICIT Name, publicKey [6] IMPLICIT
	// SubjectPublicKeyInfo.
	subjectField := mustMarshal(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 5, IsCompound: true, Bytes: name})
	var spkiSeq asn1.RawValue
	if _, err := asn1.Unmarshal(spki, &spkiSeq); err != nil {
		t.Fatal(err)
	}
	keyField := mustMarshal(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, IsCompound: true, Bytes: spkiSeq.Bytes})
	template := mustMarshal(t, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
		Bytes: append(subjectField, keyField...)})
	certReq := mustMarshal(t, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
		Bytes: append(mustMarshal(t, 1), template...)})

	digest := sha256.Sum256(certReq)
	sig, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if brokenPOP {
		sig[len(sig)-1] ^= 0xff
	}
	// ProofOfPossession signature [1] IMPLICIT POPOSigningKey.
	popo := append(mustMarshal(t, pkix.AlgorithmIdentifier{Algorithm: oidECDSAWithSHA256}),
		mustMarshal(t, asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)})...)
	popField := mustMarshal(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: popo})
	msg := mustMarshal(t, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
		Bytes: append(certReq, popField...)})
	messages := mustMarshal(t, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: msg})
	return base64.StdEncoding.EncodeToString(messages)
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	der, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// TestBuilders_CRMF checks that the connector reads the suite's CRMF
// request: subject entries in the order of the encoded RDNs, read back as
// a DN string from the last.
func TestBuilders_CRMF(t *testing.T) {
	subject := pkix.Name{CommonName: "crmf-builder", Country: []string{"CZ"}}
	r, err := request.Parse(crmfMessage(t, subject, false), mdl.CERTIFICATEREQUESTFORMAT_CRMF)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Identity.DNString(); got != "CN=crmf-builder,C=CZ" {
		t.Fatalf("CRMF subject read as %q", got)
	}
}
