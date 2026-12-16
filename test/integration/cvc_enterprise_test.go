//go:build integration

package integration

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	amdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	dmdl "github.com/OmniTrustILM/go-sdk/connector/model/discovery/v2"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/cvc"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
)

// cvcHolder is one CVC holder: its country and mnemonic, and a key and
// holder reference per sequence it was issued.
type cvcHolder struct {
	mnemonic string
	keys     map[string]*ecdsa.PrivateKey
}

func newHolder() *cvcHolder {
	return &cvcHolder{mnemonic: cvcMnemonic(), keys: map[string]*ecdsa.PrivateKey{}}
}

func (h *cvcHolder) chr(seq string) string { return cvcCountry + h.mnemonic + seq }

// request returns a Base64 plain request for sequence seq with a new key;
// with outerSeq set, wrapped in an outer signature by the key of outerSeq.
func (h *cvcHolder) request(t *testing.T, ca *cvcEnv, seq, outerSeq string) string {
	t.Helper()
	key := newKey(t)
	h.keys[seq] = key
	der := cvcRequest(t, key, ca.CAHolder, h.chr(seq))
	if outerSeq != "" {
		outer, ok := h.keys[outerSeq]
		if !ok {
			outer = newKey(t)
		}
		der = authenticated(t, der, outer, h.chr(outerSeq))
	}
	return base64.StdEncoding.EncodeToString(der)
}

// cvcFlow returns a flow on the CVC end entity profile, CA and cp.
func cvcFlow(t *testing.T, ca *cvcEnv, cp nameID, prefix string) *flow {
	return newFlowOn(t, ca.EEP, cp, ca.CA, prefix)
}

// requireCVCCertificate checks that data is a CVC certificate, not a
// request, with holder reference chr, issued by car, and returns its DER.
// Only a certificate carries an effective and an expiration date.
func requireCVCCertificate(t *testing.T, data *string, car, chr string) []byte {
	t.Helper()
	if data == nil {
		t.Fatal("no certificate data")
	}
	der, err := base64.StdEncoding.DecodeString(*data)
	if err != nil {
		t.Fatal(err)
	}
	if !cvc.IsCVC(der) {
		t.Fatalf("certificate is not a CVC: % X", der[:min(4, len(der))])
	}
	fields, err := bodyFields(der)
	if err != nil {
		t.Fatal(err)
	}
	if fields[tagEffectiveDate] == nil || fields[tagExpirationDate] == nil {
		t.Fatal("the answer is a CVC request, not a certificate: it has no effective and expiration date")
	}
	if got := string(fields[tagAuthorityRef]); got != car {
		t.Errorf("CVC authority reference %q, want %q", got, car)
	}
	if got := string(fields[tagHolderRef]); got != chr {
		t.Fatalf("CVC holder reference %q, want %q", got, chr)
	}
	return der
}

// requireIssuedCVC checks that resp carries a CVC typed CVC with holder
// reference chr and returns its DER.
func requireIssuedCVC(t *testing.T, resp amdl.CertificateDataResponseDtoV3, car, chr string) []byte {
	t.Helper()
	if resp.CertificateType == nil || *resp.CertificateType != amdl.CERTIFICATETYPE_CVC {
		t.Errorf("certificate type %v, want CVC", resp.CertificateType)
	}
	return requireCVCCertificate(t, resp.CertificateData, car, chr)
}

func TestCVC_Issue(t *testing.T) {
	ca := requireCVC(t)
	f := cvcFlow(t, ca, ca.CP, "it-cvc-")
	t.Run("plain", func(t *testing.T) {
		h := newHolder()
		resp := f.issue(f.signRequest(h.request(t, ca, "00001", ""), amdl.CERTIFICATEREQUESTFORMAT_CVC), http.StatusOK)
		requireIssuedCVC(t, resp, ca.CAHolder, h.chr("00001"))
		u := adminFindUser(t, metaValue(t, resp.Meta, attr.NameMetaEjbcaUsername))
		if u == nil || u.SubjectDN != "CN="+h.mnemonic+",C="+cvcCountry {
			t.Errorf("CVC end entity %+v", u)
		}
	})
	t.Run("authenticated by an unknown key", func(t *testing.T) {
		// A first request has no earlier certificate to verify the outer
		// signature with: EJBCA refuses it as an authorization failure.
		h := newHolder()
		status, body := f.post(certificatesPath+"/issue",
			f.signRequest(h.request(t, ca, "00002", "00001"), amdl.CERTIFICATEREQUESTFORMAT_CVC))
		requireProblem(t, status, body, http.StatusBadRequest, "INVALID_REQUEST", "outer signature")
	})
}

func TestCVC_Renew(t *testing.T) {
	ca := requireCVC(t)
	f := cvcFlow(t, ca, ca.CP, "it-cvcrenew-")
	h := newHolder()
	issued := f.issue(f.signRequest(h.request(t, ca, "00001", ""), amdl.CERTIFICATEREQUESTFORMAT_CVC), http.StatusOK)
	der := requireIssuedCVC(t, issued, ca.CAHolder, h.chr("00001"))

	renew := func(t *testing.T, csr string) (int, []byte) {
		req := amdl.NewCertificateRenewRequestDtoV3(f.auth, f.ra, encodeDER(der))
		req.SetRequest(csr)
		req.SetFormat(amdl.CERTIFICATEREQUESTFORMAT_CVC)
		req.Meta = issued.Meta
		return f.post(certificatesPath+"/renew", req)
	}
	for _, tc := range []struct{ name, seq, outer string }{
		{"new sequence", "00002", ""},
		{"new sequence with outer signature", "00003", "00002"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body := renew(t, h.request(t, ca, tc.seq, tc.outer))
			if status != http.StatusOK {
				t.Fatalf("renew: HTTP %d %s", status, body)
			}
			resp := decode[amdl.CertificateDataResponseDtoV3](t, body)
			requireIssuedCVC(t, resp, ca.CAHolder, h.chr(tc.seq))
		})
	}
	t.Run("outer signature by a key EJBCA never certified", func(t *testing.T) {
		status, body := renew(t, h.request(t, ca, "00005", "00004"))
		requireProblem(t, status, body, http.StatusBadRequest, "INVALID_REQUEST", "outer signature")
	})
	t.Run("without meta", func(t *testing.T) {
		// The connector identifies the end entity from the existing CVC.
		req := amdl.NewCertificateRenewRequestDtoV3(f.auth, f.ra, encodeDER(der))
		req.SetRequest(h.request(t, ca, "00006", ""))
		req.SetFormat(amdl.CERTIFICATEREQUESTFORMAT_CVC)
		status, body := f.post(certificatesPath+"/renew", req)
		if status != http.StatusOK {
			t.Fatalf("renew: HTTP %d %s", status, body)
		}
		resp := decode[amdl.CertificateDataResponseDtoV3](t, body)
		requireIssuedCVC(t, resp, ca.CAHolder, h.chr("00006"))
		if got, want := metaValue(t, resp.Meta, attr.NameMetaEjbcaUsername),
			metaValue(t, issued.Meta, attr.NameMetaEjbcaUsername); got != want {
			t.Errorf("renewed end entity %q, want %q", got, want)
		}
	})
}

func TestCVC_Approval(t *testing.T) {
	ca := requireCVC(t)
	for _, tc := range []struct{ name, outer string }{
		{"plain", ""},
		// Finalize does not check the outer signature: the approval does.
		{"authenticated", "00001"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := cvcFlow(t, ca, ca.CPApproval, "it-cvcappr-")
			h := newHolder()
			resp := f.issue(f.signRequest(h.request(t, ca, "00002", tc.outer), amdl.CERTIFICATEREQUESTFORMAT_CVC), http.StatusAccepted)
			requireStatus(t, f.status("issue", resp.Meta), amdl.CERTIFICATEOPERATIONSTATUSV3_IN_PROGRESS, "")
			st.ejbca.approve(t, approvalID(t, resp.Meta))
			done := f.status("issue", resp.Meta)
			requireStatus(t, done, amdl.CERTIFICATEOPERATIONSTATUSV3_COMPLETED, "")
			requireCVCCertificate(t, done.CertificateData, ca.CAHolder, h.chr("00002"))
		})
	}
}

// TestCVC_SubjectDN checks how EJBCA builds the holder reference from the
// end entity DN, through the web service, and that the connector refuses a
// mnemonic over nine characters.
func TestCVC_SubjectDN(t *testing.T) {
	ca := requireCVC(t)
	t.Run("connector refuses a long mnemonic", func(t *testing.T) {
		f := cvcFlow(t, ca, ca.CP, "it-cvcdn-")
		key := newKey(t)
		req := cvcRequest(t, key, ca.CAHolder, cvcCountry+"TENLETTERS"+"00001")
		status, body := f.post(certificatesPath+"/issue",
			f.signRequest(base64.StdEncoding.EncodeToString(req), amdl.CERTIFICATEREQUESTFORMAT_CVC))
		requireProblem(t, status, body, http.StatusBadRequest, "INVALID_REQUEST", "holder reference")
	})
	c, err := st.ejbca.adminClient()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, dn string
		want     string // the issued holder reference without sequence; empty when EJBCA refuses
		refusal  string // what EJBCA's refusal says
	}{
		{"extra component", "CN=%s,O=Integration,C=CZ", "CZ%s", ""},
		{"no country", "CN=%s", "", "Country field must be filled in"},
		{"mnemonic over nine characters", "CN=%sLONG,C=CZ", "", "mnemonic too long"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mnemonic := cvcMnemonic()
			username, password := unique("it-cvcdn"), randomSecret()
			if err := c.editUser(t.Context(), userData{Username: username, Password: password,
				SubjectDN: fmt.Sprintf(tc.dn, mnemonic), CAName: ca.CA.Name, Status: endEntityStatusNew,
				TokenType: "USERGENERATED", EEPName: ca.EEP.Name, CPName: ca.CP.Name}); err != nil {
				t.Fatalf("editUser: %v", err)
			}
			req := cvcRequest(t, newKey(t), ca.CAHolder, "SEREQUEST00007")
			issued, err := c.cvcRequest(t.Context(), username, password, req)
			if tc.want == "" {
				if err == nil || !strings.Contains(err.Error(), tc.refusal) {
					t.Errorf("DN %q: EJBCA answered %v, holder reference %q; want a refusal saying %q",
						fmt.Sprintf(tc.dn, mnemonic), err, chrOf(issued), tc.refusal)
				}
				return
			}
			if err != nil {
				t.Fatalf("cvcRequest: %v", err)
			}
			if got, want := chrOf(issued), fmt.Sprintf(tc.want, mnemonic)+"00007"; got != want {
				t.Errorf("holder reference %q, want %q", got, want)
			}
		})
	}
}

func chrOf(der []byte) string {
	if der == nil {
		return ""
	}
	chr, _ := holderReference(der)
	return chr
}

// cvcRequest enrolls username with the CVC request req through the web
// service and returns the issued certificate.
func (c *rawClient) cvcRequest(ctx context.Context, username, password string, req []byte) ([]byte, error) {
	var out struct {
		Return []struct {
			Data string `xml:"certificateData"`
		} `xml:"return"`
	}
	args := "<arg0>" + xmlEscape(username) + "</arg0><arg1>" + xmlEscape(password) + "</arg1><arg2>" +
		base64.StdEncoding.EncodeToString(req) + "</arg2>"
	if err := soapCall(ctx, c, "cvcRequest", args, &out); err != nil {
		return nil, err
	}
	if len(out.Return) == 0 {
		return nil, fmt.Errorf("cvcRequest answered no certificate")
	}
	return decodeTwice(out.Return[0].Data)
}

func TestCVC_CAChainAndTypes(t *testing.T) {
	ca := requireCVC(t)
	f := cvcFlow(t, ca, ca.CP, "it-cvcca-")
	status, body := f.post(authoritiesPath+"/caCertificates", amdl.NewCaCertificatesRequestDtoV3(f.auth, f.ra))
	if status != http.StatusOK {
		t.Fatalf("CA certificates: HTTP %d %s", status, body)
	}
	certs := decode[amdl.CaCertificatesResponseDtoV3](t, body).Certificates
	if len(certs) != 1 {
		t.Fatalf("chain of %s has %d certificates, want 1", cvcCAName, len(certs))
	}
	requireIssuedCVC(t, certs[0], ca.CAHolder, ca.CAHolder)

	for name, tc := range map[string]struct {
		ra   []amdl.RequestAttribute
		want []amdl.CertificateType
	}{
		"RA profile CA": {f.ra, []amdl.CertificateType{amdl.CERTIFICATETYPE_CVC}},
		"every CA":      {nil, []amdl.CertificateType{amdl.CERTIFICATETYPE_X_509, amdl.CERTIFICATETYPE_CVC}},
	} {
		t.Run(name, func(t *testing.T) {
			req := amdl.NewCertificateTypesRequestDtoV3(f.auth)
			req.RaProfileAttributes = tc.ra
			status, body := f.post(authoritiesPath+"/certificateTypes", req)
			if status != http.StatusOK {
				t.Fatalf("certificate types: HTTP %d %s", status, body)
			}
			types := decode[[]amdl.SupportedCertificateTypeDtoV3](t, body)
			got := make([]amdl.CertificateType, len(types))
			for i, ty := range types {
				got[i] = ty.CertificateType
			}
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Fatalf("certificate types %v, want %v", got, tc.want)
			}
		})
	}
}

// TestCVC_RevokeAndCRL: the connector refuses to revoke a CVC, and a CVC CA
// publishes no CRL: EJBCA reports one generated, but getLatestCRL has none.
func TestCVC_RevokeAndCRL(t *testing.T) {
	ca := requireCVC(t)
	f := cvcFlow(t, ca, ca.CP, "it-cvcrev-")
	h := newHolder()
	resp := f.issue(f.signRequest(h.request(t, ca, "00001", ""), amdl.CERTIFICATEREQUESTFORMAT_CVC), http.StatusOK)
	der := requireIssuedCVC(t, resp, ca.CAHolder, h.chr("00001"))
	status, body := f.revoke(der, resp.Meta)
	requireProblem(t, status, body, http.StatusBadRequest, "INVALID_REQUEST", "cannot be revoked")

	out, err := st.ejbca.cli(t.Context(), "ca", "createcrl", "--caname", cvcCAName)
	t.Logf("createcrl for the CVC CA: %v: %s", err, tail(out, 5))
	status, body = f.post(authoritiesPath+"/crl", amdl.NewCrlRequestDtoV3(f.auth, f.ra))
	requireProblem(t, status, body, http.StatusNotFound, "RESOURCE_NOT_FOUND", "no CRL")
}

func TestCVC_Discovery(t *testing.T) {
	ca := requireCVC(t)
	f := cvcFlow(t, ca, ca.CPDiscovery, "it-cvcdisc-")
	usernames := map[string]int{}
	for range 2 {
		h := newHolder()
		resp := f.issue(f.signRequest(h.request(t, ca, "00001", ""), amdl.CERTIFICATEREQUESTFORMAT_CVC), http.StatusOK)
		usernames[metaValue(t, resp.Meta, attr.NameMetaEjbcaUsername)] = 0
	}
	time.Sleep(pinWait)
	r := newRunOn(t, ca.CPDiscovery)
	for _, it := range r.drain(r.start(time.Time{}), 0) {
		p := it.Payload.DiscoveredCertificateDto
		if p == nil {
			t.Fatalf("item %d is not a certificate", it.Sequence)
		}
		raw, err := json.Marshal(it.Meta)
		if err != nil {
			t.Fatal(err)
		}
		username, _ := attr.MetaValue(decode[[]amdl.MetadataAttribute](t, raw), attr.NameMetaEjbcaUsername)
		if _, ours := usernames[username]; !ours {
			t.Errorf("item %d names end entity %q, which this test did not create", it.Sequence, username)
			continue
		}
		usernames[username]++
		if p.CertificateType == nil || *p.CertificateType != dmdl.CERTIFICATETYPE_CVC {
			t.Errorf("item %d has type %v, want CVC", it.Sequence, p.CertificateType)
		}
		der, err := base64.StdEncoding.DecodeString(p.CertificateData)
		if err != nil || !cvc.IsCVC(der) {
			t.Errorf("item %d is not a CVC (%v)", it.Sequence, err)
		}
	}
	for username, n := range usernames {
		if n != 1 {
			t.Errorf("the certificate of %s was delivered %d times, want once", username, n)
		}
	}
}

// identifyCVC identifies der through the connector and returns the username
// its meta names.
func identifyCVC(t *testing.T, f *flow, der []byte) string {
	t.Helper()
	status, body := f.post(certificatesPath+"/identify", amdl.NewCertificateIdentificationRequestDtoV3(f.auth, f.ra, encodeDER(der)))
	if status != http.StatusOK {
		t.Fatalf("identify: HTTP %d %s", status, body)
	}
	return metaValue(t, decode[amdl.CertificateIdentificationResponseDtoV3](t, body).Meta, attr.NameMetaEjbcaUsername)
}

// TestCVC_Identify identifies CVCs by their holder and bytes: EJBCA derives a
// CVC's serial number from its sequence, and on 9.4.2 and later both 00019 and
// 00008 become serial number 0. EJBCA refuses a mnemonic holding a comma, a
// quote or a trailing space at issuance.
func TestCVC_Identify(t *testing.T) {
	ca := requireCVC(t)
	f := cvcFlow(t, ca, ca.CP, "it-cvcid-")
	issue := func(t *testing.T, h *cvcHolder, seq string) ([]byte, amdl.CertificateDataResponseDtoV3) {
		t.Helper()
		resp := f.issue(f.signRequest(h.request(t, ca, seq, ""), amdl.CERTIFICATEREQUESTFORMAT_CVC), http.StatusOK)
		return requireIssuedCVC(t, resp, ca.CAHolder, h.chr(seq)), resp
	}
	t.Run("issued and renewed", func(t *testing.T) {
		h := newHolder()
		first, issued := issue(t, h, "00001")
		username := metaValue(t, issued.Meta, attr.NameMetaEjbcaUsername)
		req := amdl.NewCertificateRenewRequestDtoV3(f.auth, f.ra, encodeDER(first))
		req.SetRequest(h.request(t, ca, "00002", ""))
		req.SetFormat(amdl.CERTIFICATEREQUESTFORMAT_CVC)
		req.Meta = issued.Meta
		status, body := f.post(certificatesPath+"/renew", req)
		if status != http.StatusOK {
			t.Fatalf("renew: HTTP %d %s", status, body)
		}
		renewed := requireIssuedCVC(t, decode[amdl.CertificateDataResponseDtoV3](t, body), ca.CAHolder, h.chr("00002"))
		for name, der := range map[string][]byte{"issued": first, "renewed": renewed} {
			if got := identifyCVC(t, f, der); got != username {
				t.Errorf("%s CVC identified as %q, want %q", name, got, username)
			}
		}
	})
	t.Run("mnemonic EJBCA escapes or trims in the subject DN", func(t *testing.T) {
		c, err := st.ejbca.adminClient()
		if err != nil {
			t.Fatal(err)
		}
		for _, mnemonic := range []string{"PA+B", "PA=B", "A+B=C", "#PAB", "PA<B", "PA>B", " PAB", "PA B", "MÜLLER", "ÆØÅ"} {
			username, password := unique("it-cvcid"), randomSecret()
			dn := request.Identity{DN: []request.Entry{{Type: "CN", Value: mnemonic}, {Type: "C", Value: cvcCountry}}}.DNString()
			if err := c.editUser(t.Context(), userData{Username: username, Password: password, SubjectDN: dn,
				CAName: ca.CA.Name, Status: endEntityStatusNew, TokenType: "USERGENERATED",
				EEPName: ca.EEP.Name, CPName: ca.CP.Name}); err != nil {
				t.Fatalf("editUser %q: %v", dn, err)
			}
			der, err := c.cvcRequest(t.Context(), username, password, cvcRequest(t, newKey(t), ca.CAHolder, "SEREQUEST00007"))
			if err != nil {
				t.Fatalf("cvcRequest %q: %v", dn, err)
			}
			if got := identifyCVC(t, f, der); got != username {
				t.Errorf("CVC of %q identified as %q, want %q", mnemonic, got, username)
			}
		}
	})
	t.Run("shared serial number", func(t *testing.T) {
		for _, seq := range []string{"00019", "00008"} {
			der, resp := issue(t, newHolder(), seq)
			want := metaValue(t, resp.Meta, attr.NameMetaEjbcaUsername)
			if got := identifyCVC(t, f, der); got != want {
				t.Errorf("CVC %s identified as %q, want %q", seq, got, want)
			}
		}
	})
}
