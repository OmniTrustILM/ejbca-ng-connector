//go:build integration

package integration

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr/attrtest"
)

// oidSAN is the subject alternative name extension.
var oidSAN = asn1.ObjectIdentifier{2, 5, 29, 17}

// unique returns name with a random suffix.
func unique(name string) string {
	return name + "-" + randomSecret()[:8]
}

// adminFindUser reads the end entity username as the approver (Super
// Administrator), who sees every end entity.
func adminFindUser(t *testing.T, username string) *userData {
	t.Helper()
	c, err := st.ejbca.approverClient()
	if err != nil {
		t.Fatal(err)
	}
	u, err := c.findUser(t.Context(), username)
	if err != nil {
		t.Fatalf("findUser %s: %v", username, err)
	}
	return u
}

func requireIssuedBy(t *testing.T, cert *x509.Certificate, caDN string) {
	t.Helper()
	if got := cert.Issuer.String(); got != caDN {
		t.Errorf("issuer %q, want %q", got, caDN)
	}
}

func TestIssueRenewRevoke_PKCS10(t *testing.T) {
	e := st.ejbca
	f := newFlow(t, e.CPTest, e.IssuingCA, "it-irr-")
	cn := unique("irr")
	dns, email := cn+".example.com", cn+"@example.com"
	req := f.signRequest(pkcs10(t, csr{
		subject: pkix.Name{CommonName: cn, Organization: []string{"Integration"}, Country: []string{"CZ"}},
		dns:     []string{dns}, emails: []string{email},
	}), mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	req.Attributes = []mdl.RequestAttribute{attrtest.String(attr.NameEmail, email)}
	issued := f.issue(req, http.StatusOK)
	cert := certificate(t, issued.CertificateData)
	requireIssuedBy(t, cert, issuingCADN)
	if cert.Subject.CommonName != cn || !slices.Equal(cert.DNSNames, []string{dns}) ||
		!slices.Equal(cert.EmailAddresses, []string{email}) {
		t.Fatalf("issued subject %q, DNS %v, e-mail %v", cert.Subject, cert.DNSNames, cert.EmailAddresses)
	}
	username := metaValue(t, issued.Meta, attr.NameMetaEjbcaUsername)
	if !strings.HasPrefix(username, "it-irr-") {
		t.Errorf("username %q does not start with the RA profile prefix", username)
	}

	// Set end entity fields the connector does not model, then renew.
	c, err := e.approverClient()
	if err != nil {
		t.Fatal(err)
	}
	before := adminFindUser(t, username)
	before.StartTime, before.EndTime, before.CardNumber = "2026-01-01 00:00:00+00:00", "2036-01-01 00:00:00+00:00", "4711"
	if err := c.editUser(t.Context(), *before); err != nil {
		t.Fatalf("set start time, end time and card number: %v", err)
	}

	renewReq := mdl.NewCertificateRenewRequestDtoV3(f.auth, f.ra, encodeDER(cert.Raw))
	renewReq.SetRequest(pkcs10(t, csr{subject: pkix.Name{CommonName: cn, Country: []string{"CZ"}}}))
	renewReq.SetFormat(mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	renewReq.Meta = issued.Meta
	status, body := f.post(certificatesPath+"/renew", renewReq)
	if status != http.StatusOK {
		t.Fatalf("renew: HTTP %d %s", status, body)
	}
	renewed := decode[mdl.CertificateDataResponseDtoV3](t, body)
	renewedCert := certificate(t, renewed.CertificateData)
	if renewedCert.SerialNumber.Cmp(cert.SerialNumber) == 0 {
		t.Fatal("renew answered the same certificate")
	}
	if !slices.Equal(renewedCert.DNSNames, []string{dns}) || !slices.Equal(renewedCert.EmailAddresses, []string{email}) {
		t.Errorf("renewed certificate SANs: DNS %v, e-mail %v", renewedCert.DNSNames, renewedCert.EmailAddresses)
	}
	after := adminFindUser(t, username)
	if !strings.Contains(after.SubjectAltName, dns) || after.Email != email {
		t.Errorf("after renew the end entity has SAN %q and e-mail %q", after.SubjectAltName, after.Email)
	}
	t.Logf("end entity fields after renew: startTime %q, endTime %q, cardNumber %q, extendedInformation %v",
		after.StartTime, after.EndTime, after.CardNumber, after.ExtendedInfo)
	if !strings.HasPrefix(after.StartTime, "2026-01-01 00:00:00") || !strings.HasPrefix(after.EndTime, "2036-01-01 00:00:00") ||
		after.CardNumber != before.CardNumber {
		t.Errorf("renew dropped end entity fields: startTime %q, endTime %q, cardNumber %q, want card number %q",
			after.StartTime, after.EndTime, after.CardNumber, before.CardNumber)
	}

	// Identify the renewed certificate.
	idReq := mdl.NewCertificateIdentificationRequestDtoV3(f.auth, f.ra, encodeDER(renewedCert.Raw))
	status, body = f.post(certificatesPath+"/identify", idReq)
	if status != http.StatusOK {
		t.Fatalf("identify: HTTP %d %s", status, body)
	}
	if got := metaValue(t, decode[mdl.CertificateIdentificationResponseDtoV3](t, body).Meta, attr.NameMetaEjbcaUsername); got != username {
		t.Errorf("identify answered username %q, want %q", got, username)
	}

	// Revoke twice: an already revoked certificate counts as revoked.
	for i := range 2 {
		if status, body := f.revoke(renewedCert.Raw, nil); status != http.StatusNoContent {
			t.Fatalf("revoke %d: HTTP %d %s", i+1, status, body)
		}
	}
	requireRevoked(t, issuingCADN, renewedCert)
	crl := latestCRL(t, f)
	if !slices.ContainsFunc(crl.RevokedCertificateEntries, func(r x509.RevocationListEntry) bool {
		return r.SerialNumber.Cmp(renewedCert.SerialNumber) == 0
	}) {
		t.Error("the CRL does not list the revoked certificate")
	}
	requireNoHardTokenSN(t)
}

// requireNoHardTokenSN checks the enrollment bodies the connectors logged:
// none carries the hard token serial number argument.
func requireNoHardTokenSN(t *testing.T) {
	t.Helper()
	seen := 0
	for _, c := range []*connector{st.a, st.b} {
		raw, err := os.ReadFile(c.logPath)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if !strings.Contains(line, "EJBCA SOAP request") || !strings.Contains(line, "pkcs10Request") {
				continue
			}
			seen++
			if strings.Contains(line, "arg3") {
				t.Error("a logged pkcs10Request carries a hardTokenSN (arg3)")
			}
		}
	}
	if seen == 0 {
		t.Error("no pkcs10Request body logged")
	}
}

func encodeDER(der []byte) string {
	return base64.StdEncoding.EncodeToString(der)
}

func TestIssue_StructuredContent(t *testing.T) {
	e := st.ejbca
	f := newFlow(t, e.CPTest, e.IssuingCA, "it-struct-")
	cn := unique("struct")
	dirName := "CN=Dir Test,O=Acme,C=CZ"
	req := f.signRequest(pkcs10(t, csr{subject: pkix.Name{CommonName: "ignored"}}), mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	content := mdl.NewX509RequestContent(mdl.CERTIFICATETYPE_X_509)
	content.Subject = []mdl.RdnEntry{
		{Type: "C", Value: "SK"}, {Type: "O", Value: "Struct Org"}, {Type: "OU", Value: "Unit A"}, {Type: "CN", Value: cn},
	}
	content.SubjectAltNames = []mdl.GeneralNameEntry{
		{Type: mdl.GENERALNAMETYPE_DNS, Value: cn + ".example.com"},
		{Type: mdl.GENERALNAMETYPE_DIRECTORY_NAME, Value: dirName},
	}
	req.RequestContent = content
	cert := certificate(t, f.issue(req, http.StatusOK).CertificateData)
	t.Logf("issued subject DN %q (request content order C, O, OU, CN)", cert.Subject.String())
	if cert.Subject.CommonName != cn || !slices.Equal(cert.Subject.Country, []string{"SK"}) ||
		!slices.Equal(cert.Subject.Organization, []string{"Struct Org"}) ||
		!slices.Equal(cert.Subject.OrganizationalUnit, []string{"Unit A"}) {
		t.Errorf("issued subject %q", cert.Subject)
	}
	if !slices.Equal(cert.DNSNames, []string{cn + ".example.com"}) {
		t.Errorf("issued DNS names %v", cert.DNSNames)
	}
	dirs := directoryNames(t, cert)
	if len(dirs) != 1 || dirs[0] != dirName {
		t.Errorf("issued directoryName %v, want %q", dirs, dirName)
	}
}

// directoryNames returns the directoryName SANs of cert.
func directoryNames(t *testing.T, cert *x509.Certificate) []string {
	t.Helper()
	var out []string
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidSAN) {
			continue
		}
		var names []asn1.RawValue
		if _, err := asn1.Unmarshal(ext.Value, &names); err != nil {
			t.Fatal(err)
		}
		for _, n := range names {
			if n.Class != asn1.ClassContextSpecific || n.Tag != 4 {
				continue
			}
			var rdn pkix.RDNSequence
			if _, err := asn1.Unmarshal(n.Bytes, &rdn); err != nil {
				t.Fatal(err)
			}
			var name pkix.Name
			name.FillFromRDNSequence(&rdn)
			out = append(out, name.String())
		}
	}
	return out
}

func TestIssue_ExtensionData(t *testing.T) {
	e := st.ejbca
	f := newFlow(t, e.CPTest, e.IssuingCA, "it-ext-")
	cn := unique("ext")
	req := f.signRequest(pkcs10(t, csr{subject: pkix.Name{CommonName: cn, Country: []string{"CZ"}}}),
		mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	req.Attributes = []mdl.RequestAttribute{attrtest.Text(attr.NameExtensionData, "1.2.3.4=integration")}
	// The certificate profile has no custom extension for the OID: EJBCA
	// refuses the enrollment, which is the requester's to correct.
	status, body := f.post(certificatesPath+"/issue", req)
	requireProblem(t, status, body, http.StatusBadRequest, "INVALID_REQUEST", "extension")
}

func TestIssue_CRMF(t *testing.T) {
	e := st.ejbca
	f := newFlow(t, e.CPTest, e.IssuingCA, "it-crmf-")
	t.Run("signature POP", func(t *testing.T) {
		cn := unique("crmf")
		req := f.signRequest(crmfMessage(t, pkix.Name{CommonName: cn, Country: []string{"CZ"}}, false),
			mdl.CERTIFICATEREQUESTFORMAT_CRMF)
		cert := certificate(t, f.issue(req, http.StatusOK).CertificateData)
		if cert.Subject.CommonName != cn {
			t.Errorf("issued subject %q", cert.Subject)
		}
	})
	t.Run("broken POP", func(t *testing.T) {
		req := f.signRequest(crmfMessage(t, pkix.Name{CommonName: unique("crmfbad"), Country: []string{"CZ"}}, true),
			mdl.CERTIFICATEREQUESTFORMAT_CRMF)
		status, body := f.post(certificatesPath+"/issue", req)
		if status == http.StatusOK {
			t.Fatal("EJBCA issued a CRMF request with a broken proof of possession")
		}
		p := decode[problemBody](t, body)
		t.Logf("broken POP: HTTP %d %s: %s", status, p.ErrorCode, p.Detail)
		requireProblem(t, status, body, http.StatusBadRequest, "INVALID_REQUEST", "proof of possession")
	})
}

func TestRegister_ThenIssue(t *testing.T) {
	e := st.ejbca
	f := newFlow(t, e.CPTest, e.IssuingCA, "it-reg-")
	cn := unique("reg")
	content := mdl.NewX509RequestContent(mdl.CERTIFICATETYPE_X_509)
	content.Subject = []mdl.RdnEntry{{Type: "CN", Value: cn}, {Type: "C", Value: "CZ"}}
	reg := mdl.NewCertificateRegistrationRequestDtoV3(f.auth, f.ra)
	reg.RequestContent = content
	status, body := f.post(certificatesPath+"/register", reg)
	if status != http.StatusOK {
		t.Fatalf("register: HTTP %d %s", status, body)
	}
	meta := decode[mdl.CertificateDataResponseDtoV3](t, body).Meta
	username := metaValue(t, meta, attr.NameMetaEjbcaUsername)
	u := adminFindUser(t, username)
	if u == nil || u.Status != endEntityStatusNew || !strings.Contains(u.SubjectDN, "CN="+cn) {
		t.Fatalf("registered end entity %+v", u)
	}
	req := f.signRequest(pkcs10(t, csr{subject: pkix.Name{CommonName: "other"}}), mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	req.Meta = meta
	issued := f.issue(req, http.StatusOK)
	if got := certificate(t, issued.CertificateData).Subject.CommonName; got != cn {
		t.Errorf("bound issue answered CN %q, want the registered %q", got, cn)
	}
	if got := metaValue(t, issued.Meta, attr.NameMetaEjbcaUsername); got != username {
		t.Errorf("bound issue answered username %q, want %q", got, username)
	}
}

// TestIssue_ConcurrentSameEndEntity keeps issuing different subjects for one
// end entity through both connectors at once. Every certificate carries the
// subject of its own request; an overtaken request gets none. EJBCA itself
// fails writes that it commits at the same moment.
func TestIssue_ConcurrentSameEndEntity(t *testing.T) {
	const workers, rounds = 4, 10
	f := newCNFlow(t, st.ejbca.CPTest)
	cn := unique("it-race")
	request := func(org string) *mdl.CertificateSignRequestDtoV3 {
		return f.signRequest(pkcs10(t, csr{
			subject: pkix.Name{CommonName: cn, Organization: []string{org}, Country: []string{"CZ"}},
		}), mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	}
	f.issue(request("First"), http.StatusOK)

	type answer struct {
		status int
		body   []byte
	}
	var answers [workers][rounds]answer
	var wg sync.WaitGroup
	for w := range workers {
		req, c := request("Org "+strconv.Itoa(w)), f.next()
		wg.Go(func() {
			for r := range rounds {
				status, body := post(t, c, certificatesPath+"/issue", req)
				answers[w][r] = answer{status, body}
			}
		})
	}
	wg.Wait()

	counts := map[int]int{}
	for w := range answers {
		want := "Org " + strconv.Itoa(w)
		for _, a := range answers[w] {
			counts[a.status]++
			switch a.status {
			case http.StatusOK:
				resp := decode[mdl.CertificateDataResponseDtoV3](t, a.body)
				if got := certificate(t, resp.CertificateData).Subject.Organization; !slices.Equal(got, []string{want}) {
					t.Errorf("a request for organization %q got a certificate for %v", want, got)
				}
			case http.StatusConflict:
				requireProblem(t, a.status, a.body, http.StatusConflict, "POLICY_VIOLATION", "retry the request")
			default:
				requireProblem(t, a.status, a.body, http.StatusBadGateway, "UPSTREAM_ERROR")
			}
		}
	}
	t.Logf("answers by HTTP status: %v", counts)
	if counts[http.StatusOK] == 0 {
		t.Error("no concurrent request got a certificate")
	}
}

func TestIssue_UsernameCollision(t *testing.T) {
	e := st.ejbca
	c, err := e.approverClient()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		eep, cp    string
		ca         string
		status     int
		code, says string
	}{
		// The connector admin cannot see an end entity of a profile outside
		// its role; EJBCA refuses to change it.
		{"profile outside the role", "EMPTY", "ENDUSER", e.IssuingCA.Name, http.StatusBadRequest, "INVALID_REQUEST", "username"},
		{"other CA", e.EEPTest.Name, e.CPTest.Name, e.DCCA.Name, http.StatusConflict, "RESOURCE_ALREADY_EXISTS", "username"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			username := unique("it-coll")
			dn := "CN=" + username + ",C=CZ"
			if err := c.editUser(t.Context(), userData{Username: username, Password: randomSecret(), SubjectDN: dn,
				CAName: tc.ca, Status: endEntityStatusNew, TokenType: "USERGENERATED", EEPName: tc.eep, CPName: tc.cp}); err != nil {
				t.Fatalf("create end entity %s: %v", username, err)
			}
			f := newCNFlow(t, e.CPTest)
			req := f.signRequest(pkcs10(t, csr{subject: pkix.Name{CommonName: username, Country: []string{"CZ"}}}),
				mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
			status, body := f.post(certificatesPath+"/issue", req)
			requireProblem(t, status, body, tc.status, tc.code, tc.says)
			u := adminFindUser(t, username)
			if u == nil || u.EEPName != tc.eep || u.CAName != tc.ca || u.SubjectDN != dn || u.Status != endEntityStatusNew {
				t.Errorf("the other end entity changed: %+v", u)
			}
		})
	}
}

func TestRevoke_IssuerWithDCAndEmail(t *testing.T) {
	e := st.ejbca
	f := newFlow(t, e.CPTest, e.DCCA, "it-dc-")
	cert := certificate(t, f.issue(f.signRequest(pkcs10(t, csr{
		subject: pkix.Name{CommonName: unique("dc"), Country: []string{"CZ"}}}), mdl.CERTIFICATEREQUESTFORMAT_PKCS10),
		http.StatusOK).CertificateData)
	if status, body := f.revoke(cert.Raw, nil); status != http.StatusNoContent {
		t.Fatalf("revoke: HTTP %d %s", status, body)
	}
	requireRevoked(t, dcCADN, cert)
	if !bytes.Equal(cert.RawIssuer, caCertificate(t, dcCAName).RawSubject) {
		t.Error("certificate issuer is not the DC CA")
	}
}

// TestIssue_OrganizationIdentifier issues with the organizationIdentifier
// field of the profile. EJBCA Community Edition does not support the field,
// though it imports a profile that has it: the refusal is a profile violation.
// EJBCA Enterprise issues it.
func TestIssue_OrganizationIdentifier(t *testing.T) {
	e := st.ejbca
	f := newFlow(t, e.CPTest, e.IssuingCA, "it-orgid-")
	const orgID = "VATCZ-12345678"
	subject := pkix.Name{CommonName: unique("orgid"), Country: []string{"CZ"},
		ExtraNames: []pkix.AttributeTypeAndValue{{Type: oidOrganizationIdentifier, Value: orgID}}}
	req := f.signRequest(pkcs10(t, csr{subject: subject}), mdl.CERTIFICATEREQUESTFORMAT_PKCS10)
	if !e.Enterprise {
		status, body := f.post(certificatesPath+"/issue", req)
		requireProblem(t, status, body, http.StatusBadRequest, "INVALID_REQUEST", "end entity profile")
		return
	}
	cert := certificate(t, f.issue(req, http.StatusOK).CertificateData)
	for _, n := range cert.Subject.Names {
		if n.Type.Equal(oidOrganizationIdentifier) && n.Value == orgID {
			return
		}
	}
	t.Fatalf("subject %s has no organizationIdentifier %s", cert.Subject, orgID)
}

// TestIssue_UniqueSubjectAndKey: the CA enforces unique subject DNs and
// public keys by default, so a second end entity cannot reuse either.
func TestIssue_UniqueSubjectAndKey(t *testing.T) {
	e := st.ejbca
	for _, tc := range []struct {
		name, says string
		sameKey    bool
	}{
		{"subject DN", "unique subject DN", false},
		{"public key", "new key pair", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFlow(t, e.CPTest, e.IssuingCA, "it-uniq-")
			cn := unique("uniq")
			key := newKey(t)
			f.issue(f.signRequest(pkcs10(t, csr{subject: pkix.Name{CommonName: cn, Country: []string{"CZ"}}, key: key}),
				mdl.CERTIFICATEREQUESTFORMAT_PKCS10), http.StatusOK)

			second := csr{subject: pkix.Name{CommonName: cn, Country: []string{"CZ"}}}
			if tc.sameKey {
				second = csr{subject: pkix.Name{CommonName: unique("uniq"), Country: []string{"CZ"}}, key: key}
			}
			status, body := f.post(certificatesPath+"/issue", f.signRequest(pkcs10(t, second), mdl.CERTIFICATEREQUESTFORMAT_PKCS10))
			requireProblem(t, status, body, http.StatusConflict, "RESOURCE_ALREADY_EXISTS", tc.says)
		})
	}
}
