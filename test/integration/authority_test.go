//go:build integration

package integration

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net/http"
	"slices"
	"testing"
	"time"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr/attrtest"
)

// selfSigned returns a new self-signed certificate for cn and its key.
func selfSigned(t *testing.T, cn string, isCA bool) (*x509.Certificate, any) {
	t.Helper()
	key := newKey(t)
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestAuthority_ConnectionWrongTrust(t *testing.T) {
	other, _ := selfSigned(t, "Unrelated Test CA", true)
	attrs := []mdl.RequestAttribute{
		attrtest.String(attr.NameEjbcaURL, st.ejbca.URL),
		adminKeystore(st.ejbca),
		attrtest.Certificates(base64.StdEncoding.EncodeToString(other.Raw)),
	}
	status, body := post(t, st.a, authoritiesPath, attrs)
	requireProblem(t, status, body, http.StatusServiceUnavailable, "CONNECTION_FAILED", attr.NameTrustedCertificates)
}

func TestAuthority_ConnectionRefusedClient(t *testing.T) {
	cert, key := selfSigned(t, "unknown-client", false)
	password := randomSecret()
	p12, err := pkcs12.Modern.Encode(key, cert, nil, password)
	if err != nil {
		t.Fatal(err)
	}
	status, body := post(t, st.b, authoritiesPath, authorityAttrs(st.ejbca, attrtest.Keystore(p12, password)))
	requireProblem(t, status, body, http.StatusBadRequest, "INVALID_REQUEST",
		attr.NameClientKeystore, "EJBCA does not authorize the client certificate")
}

// TestAuthority_EJBCAWrittenKeystore sends the administrator PKCS12 exactly
// as EJBCA's batch tool wrote it; EJBCA before 9.4 writes it BER-encoded.
func TestAuthority_EJBCAWrittenKeystore(t *testing.T) {
	if bytes.Equal(st.ejbca.AdminP12EJBCA, st.ejbca.AdminP12) {
		t.Logf("EJBCA %s wrote a DER-encoded PKCS12", st.ejbca.Version)
	}
	checkConnection(t, st.a, attrtest.Keystore(st.ejbca.AdminP12EJBCA, st.ejbca.AdminPass))
}

// caCertificate returns the certificate of the CA named name through the
// raw client.
func caCertificate(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	f := newFlow(t, st.ejbca.CPTest, nameID{Name: name, ID: caID(name)}, "it-ca-")
	status, body := f.post(authoritiesPath+"/caCertificates", mdl.NewCaCertificatesRequestDtoV3(f.auth, f.ra))
	if status != http.StatusOK {
		t.Fatalf("CA certificates of %s: HTTP %d %s", name, status, body)
	}
	resp := decode[mdl.CaCertificatesResponseDtoV3](t, body)
	if len(resp.Certificates) == 0 {
		t.Fatalf("no CA certificates for %s", name)
	}
	return certificate(t, resp.Certificates[0].CertificateData)
}

func caID(name string) int {
	if name == st.ejbca.DCCA.Name {
		return st.ejbca.DCCA.ID
	}
	return st.ejbca.IssuingCA.ID
}

func TestAuthority_CACertificates(t *testing.T) {
	f := newFlow(t, st.ejbca.CPTest, st.ejbca.IssuingCA, "it-ca-")
	status, body := f.post(authoritiesPath+"/caCertificates", mdl.NewCaCertificatesRequestDtoV3(f.auth, f.ra))
	if status != http.StatusOK {
		t.Fatalf("CA certificates: HTTP %d %s", status, body)
	}
	resp := decode[mdl.CaCertificatesResponseDtoV3](t, body)
	if len(resp.Certificates) != 1 {
		t.Fatalf("chain of %s has %d certificates, want 1", issuingCAName, len(resp.Certificates))
	}
	c := resp.Certificates[0]
	if c.GetCertificateType() != mdl.CERTIFICATETYPE_X_509 {
		t.Errorf("certificate type %s", c.GetCertificateType())
	}
	if got := certificate(t, c.CertificateData).Subject.String(); got != issuingCADN {
		t.Errorf("CA certificate subject %q, want %q", got, issuingCADN)
	}
}

// latestCRL has EJBCA issue a CRL of the CA and returns it through the
// connector.
func latestCRL(t *testing.T, f *flow) *x509.RevocationList {
	t.Helper()
	if _, err := st.ejbca.cli(t.Context(), "ca", "createcrl", "--caname", f.caName()); err != nil {
		t.Fatal(err)
	}
	status, body := f.post(authoritiesPath+"/crl", mdl.NewCrlRequestDtoV3(f.auth, f.ra))
	if status != http.StatusOK {
		t.Fatalf("CRL: HTTP %d %s", status, body)
	}
	der, err := base64.StdEncoding.DecodeString(decode[mdl.CrlResponseDtoV3](t, body).Crl)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	return crl
}

// caName returns the CA of the flow's RA profile.
func (f *flow) caName() string {
	ca, err := attr.CAName(f.ra)
	if err != nil {
		f.t.Fatal(err)
	}
	return ca
}

func TestAuthority_CRL(t *testing.T) {
	f := newFlow(t, st.ejbca.CPTest, st.ejbca.IssuingCA, "it-crl-")
	crl := latestCRL(t, f)
	ca := caCertificate(t, issuingCAName)
	if !bytes.Equal(crl.RawIssuer, ca.RawSubject) {
		t.Errorf("CRL issuer %q, want %q", crl.Issuer, ca.Subject)
	}
	if err := crl.CheckSignatureFrom(ca); err != nil {
		t.Errorf("CRL signature: %v", err)
	}
}

func TestAuthority_CertificateTypes(t *testing.T) {
	f := newFlow(t, st.ejbca.CPTest, st.ejbca.IssuingCA, "it-types-")
	for name, ra := range map[string][]mdl.RequestAttribute{"every CA": nil, "RA profile CA": f.ra} {
		t.Run(name, func(t *testing.T) {
			req := mdl.NewCertificateTypesRequestDtoV3(f.auth)
			req.RaProfileAttributes = ra
			status, body := f.post(authoritiesPath+"/certificateTypes", req)
			if status != http.StatusOK {
				t.Fatalf("certificate types: HTTP %d %s", status, body)
			}
			types := decode[[]mdl.SupportedCertificateTypeDtoV3](t, body)
			want := 1
			if ra == nil && st.ejbca.CVC != nil {
				want = 2 // the CVC CA adds CVC after X.509
			}
			if len(types) != want || types[0].CertificateType != mdl.CERTIFICATETYPE_X_509 {
				t.Fatalf("certificate types %s, want X.509 first and %d types", body, want)
			}
		})
	}
}

// callback asks for the options of the RA profile attribute uuid.
func callback(t *testing.T, f *flow, uuid, name string, current ...mdl.RequestAttribute) []string {
	t.Helper()
	req := &mdl.AttributeCallbackRequestDto{
		ConnectorInterface: mdl.CONNECTORINTERFACE_AUTHORITY,
		InterfaceVersion:   shared.VersionV3,
		AttributeUuid:      uuid,
		AttributeName:      name,
		ContextAttributes:  []mdl.ScopedAttributes{{Scope: mdl.RESOURCE_AUTHORITIES, Attributes: f.auth}},
		CurrentAttributes:  current,
	}
	status, body := f.post("/v2/attributes/callback", req)
	if status != http.StatusOK {
		t.Fatalf("callback %s: HTTP %d %s", name, status, body)
	}
	var names []string
	for _, c := range decode[mdl.AttributeCallbackResponseDto](t, body).Content {
		obj := c.ObjectAttributeContentV3
		if obj == nil {
			t.Fatalf("callback %s answered a content that is not an object: %s", name, body)
		}
		data, _ := obj.Data.(map[string]any)
		n, _ := data["name"].(string)
		names = append(names, n)
	}
	return names
}

func TestRAProfile_Callbacks(t *testing.T) {
	e := st.ejbca
	f := newFlow(t, e.CPTest, e.IssuingCA, "it-cb-")
	eep := attrtest.Object(attr.NameEndEntityProfile, e.EEPTest.ID, e.EEPTest.Name)
	eeps := []string{e.EEPTest.Name}
	if e.CVC != nil {
		eeps = []string{e.CVC.EEP.Name, e.EEPTest.Name}
	}
	for _, tc := range []struct {
		uuid, name string
		current    []mdl.RequestAttribute
		want       []string
	}{
		{attr.UUIDEndEntityProfile, attr.NameEndEntityProfile, nil, eeps},
		{attr.UUIDCertificateProfile, attr.NameCertificateProfile, []mdl.RequestAttribute{eep},
			[]string{e.CPApproval.Name, e.CPDiscovery.Name, e.CPTest.Name}},
		{attr.UUIDCertificationAuthority, attr.NameCertificationAuthority, []mdl.RequestAttribute{eep},
			[]string{e.DCCA.Name, e.IssuingCA.Name}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := callback(t, f, tc.uuid, tc.name, tc.current...)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("callback lists %v, want %v", got, tc.want)
			}
		})
	}
}

// publishedField is a request attribute as the suite checks it.
type publishedField struct {
	name     string
	required bool
	choices  []string
	oid      string // RDN attribute type of a DN field
	order    int32  // RDN order of a DN field
}

func TestRequestAttributes_FromProfile(t *testing.T) {
	f := newFlow(t, st.ejbca.CPTest, st.ejbca.IssuingCA, "it-ra-")
	status, body := f.post(certificatesPath+"/request/attributes", mdl.NewCertificateAttributeListRequestDtoV3(f.auth, f.ra))
	if status != http.StatusOK {
		t.Fatalf("request attributes: HTTP %d %s", status, body)
	}
	var got []publishedField
	for _, a := range decode[[]mdl.BaseAttributeDto](t, body) {
		got = append(got, published(t, a))
	}
	// The end entity profile's fields in its order; the SAN directoryName
	// field is not published, the connector has no attribute type for it.
	want := []publishedField{
		{name: "data_dn_CN", required: true, oid: "2.5.4.3", order: 0},
		{name: "data_dn_O", oid: "2.5.4.10", order: 1},
		{name: "data_dn_OU", oid: "2.5.4.11", order: 2},
		{name: "data_dn_OU_2", oid: "2.5.4.11", order: 3},
		{name: "data_dn_C", required: true, choices: []string{"CZ", "SK"}, oid: "2.5.4.6", order: 4},
		{name: "data_dn_ORGANIZATIONIDENTIFIER", oid: "2.5.4.97", order: 5},
		{name: "data_san_dNSName"},
		{name: "data_san_dNSName_2"},
		{name: "data_san_rfc822Name"},
	}
	if len(got) != len(want) {
		t.Fatalf("request attributes %+v, want %+v", got, want)
	}
	for i := range want {
		if !publishedEqual(got[i], want[i]) {
			t.Errorf("request attribute %d is %+v, want %+v", i, got[i], want[i])
		}
	}
}

func publishedEqual(a, b publishedField) bool {
	return a.name == b.name && a.required == b.required && slices.Equal(a.choices, b.choices) &&
		a.oid == b.oid && a.order == b.order
}

func published(t *testing.T, a mdl.BaseAttributeDto) publishedField {
	t.Helper()
	if a.BaseAttributeDtoV3 == nil || a.BaseAttributeDtoV3.DataAttributeV3 == nil {
		t.Fatalf("request attribute is not a v3 data attribute: %+v", a)
	}
	d := a.BaseAttributeDtoV3.DataAttributeV3
	p := publishedField{name: d.Name, required: d.Properties.Required}
	if d.Properties.List {
		for _, c := range d.Content {
			if c.StringAttributeContentV3 != nil {
				p.choices = append(p.choices, c.StringAttributeContentV3.Data)
			}
		}
	}
	if fm, ok := d.GetFieldMappingOk(); ok {
		for _, m := range fm.Fields {
			if m.RdnMappedField != nil {
				p.oid, p.order = m.RdnMappedField.Rdn, m.RdnMappedField.GetOrder()
			}
		}
	}
	return p
}
