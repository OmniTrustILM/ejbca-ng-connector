//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"math/big"
	"os"
	"strings"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/cvc"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/request"
)

// Card verifiable certificates (BSI TR-03110 Part 3, Appendix C) need a CVC
// CA, which only EJBCA Enterprise has. The suite creates one at run time
// when getEjbcaVersion names Enterprise; the CVC tests skip otherwise.

const (
	cvcCAName  = "ILMCVCA"
	cvcCADN    = "CN=ILMCVCA,C=CZ"
	cvcCountry = "CZ"
)

var (
	cpCVC         = nameID{ID: 70004, Name: "ILMCVC"}
	cpCVCApproval = nameID{ID: 70005, Name: "ILMCVCApproval"}
	// Discovery reads every certificate of its profile: no other test issues
	// on it.
	cpCVCDiscovery = nameID{ID: 70006, Name: "ILMCVCDiscovery"}
	eepCVC         = nameID{ID: 70012, Name: "ILMCVC"}

	// The CVC end entity profile lets the DN probes set an O and leave out C.
	eepCVCFields = []eepField{
		{id: fieldCN, required: true, modifiable: true},
		{id: fieldO, modifiable: true},
		{id: fieldC, modifiable: true},
	}
)

// cvcEnv is the CVC CA of the suite and its profiles.
type cvcEnv struct {
	CA             nameID
	CAHolder       string // holder reference of the CA certificate
	CP, CPApproval nameID
	CPDiscovery    nameID
	EEP            nameID
}

// setupCVCRecorded runs setupCVC and keeps its error for the CVC tests, so
// that a failed CVC bootstrap on Enterprise fails them and does not stop
// the tests that need no CVC CA.
func (e *ejbcaEnv) setupCVCRecorded(ctx context.Context) error {
	e.CVCErr = e.setupCVC(ctx)
	if e.CVCErr != nil {
		log.Printf("CVC bootstrap failed: %v", e.CVCErr)
	}
	return nil
}

// setupCVC creates a self-signed CVC CA, its certificate profiles (one
// needing an approval) and end entity profile, and grants them to the
// connector's role. It does nothing unless EJBCA is Enterprise.
func (e *ejbcaEnv) setupCVC(ctx context.Context) error {
	if !e.Enterprise {
		log.Printf("EJBCA %s is not Enterprise: no CVC CA, the CVC tests skip", e.Version)
		return nil
	}
	ca, err := e.createCA(ctx, cvcCAName, cvcCADN, "cvc")
	if err != nil {
		return fmt.Errorf("create CVC CA: %w", err)
	}
	enduser, empty, err := e.fixedProfiles(ctx)
	if err != nil {
		return err
	}
	files := map[string][]byte{}
	for _, p := range []struct {
		cp       nameID
		approval int
	}{{cpCVC, 0}, {cpCVCApproval, e.ApprovalProfileID}, {cpCVCDiscovery, 0}} {
		doc, err := certificateProfile(enduser, p.approval, ca.ID)
		if err != nil {
			return err
		}
		files[fmt.Sprintf("certprofile_%s-%d.xml", p.cp.Name, p.cp.ID)] = doc
	}
	doc, err := endEntityProfile(empty, eepSpec{cps: []int{cpCVC.ID, cpCVCApproval.ID, cpCVCDiscovery.ID}, cas: []int{ca.ID}, dn: eepCVCFields})
	if err != nil {
		return err
	}
	files[fmt.Sprintf("entityprofile_%s-%d.xml", eepCVC.Name, eepCVC.ID)] = doc
	if err := e.importProfileFiles(ctx, profileImportDir+"-cvc", files); err != nil {
		return err
	}
	rules := []string{"/ca/" + cvcCAName + "/"}
	for _, r := range []string{"create", "edit", "view", "revoke"} {
		rules = append(rules, "/endentityprofilesrules/"+eepCVC.Name+"/"+r+"_end_entity/")
	}
	if err := e.acceptRules(ctx, rules); err != nil {
		return err
	}
	c, err := e.adminClient()
	if err != nil {
		return err
	}
	chain, err := c.caChain(ctx, cvcCAName)
	if err != nil {
		return fmt.Errorf("CVC CA chain: %w", err)
	}
	if len(chain) == 0 {
		return fmt.Errorf("CVC CA %s has no certificate", cvcCAName)
	}
	holder, err := holderReference(chain[0])
	if err != nil {
		return fmt.Errorf("CVC CA certificate: %w", err)
	}
	e.CVC = &cvcEnv{CA: ca, CAHolder: holder, CP: cpCVC, CPApproval: cpCVCApproval,
		CPDiscovery: cpCVCDiscovery, EEP: eepCVC}
	log.Printf("CVC CA %s (id %d) has holder reference %s", ca.Name, ca.ID, holder)
	return nil
}

// caChain returns the certificates of getLastCAChain for caName, the CA's
// own first.
func (c *rawClient) caChain(ctx context.Context, caName string) ([][]byte, error) {
	var out struct {
		Return []struct {
			Data string `xml:"certificateData"`
		} `xml:"return"`
	}
	if err := soapCall(ctx, c, "getLastCAChain", "<arg0>"+xmlEscape(caName)+"</arg0>", &out); err != nil {
		return nil, err
	}
	chain := make([][]byte, 0, len(out.Return))
	for _, r := range out.Return {
		der, err := decodeTwice(r.Data)
		if err != nil {
			return nil, err
		}
		chain = append(chain, der)
	}
	return chain, nil
}

// requireCVC returns the CVC CA. The test fails when the CVC bootstrap
// failed and skips when EJBCA is not Enterprise.
func requireCVC(t *testing.T) *cvcEnv {
	t.Helper()
	if st.ejbca.CVCErr != nil {
		t.Fatalf("CVC bootstrap failed: %v", st.ejbca.CVCErr)
	}
	if st.ejbca.CVC == nil {
		t.Skipf("EJBCA %s is not Enterprise: no CVC CA", st.ejbca.Version)
	}
	return st.ejbca.CVC
}

// holderReference returns the holder reference of a CVC certificate or
// request.
func holderReference(der []byte) (string, error) {
	r, err := cvc.ParseRequest(der)
	return r.HolderReference, err
}

// bodyFields returns the data objects of the body of the CVC certificate
// or request der, by tag.
func bodyFields(der []byte) (map[int][]byte, error) {
	outer, err := readObjects(der)
	if err != nil || len(outer) != 1 || outer[0].tag != tagCVCertificate {
		return nil, fmt.Errorf("not a CVC: %v", err)
	}
	sections, err := readObjects(outer[0].value)
	if err != nil {
		return nil, err
	}
	for _, sec := range sections {
		if sec.tag != tagBody {
			continue
		}
		fields, err := readObjects(sec.value)
		if err != nil {
			return nil, err
		}
		out := map[int][]byte{}
		for _, f := range fields {
			out[f.tag] = f.value
		}
		return out, nil
	}
	return nil, errors.New("the CVC has no body")
}

type object struct {
	tag   int
	value []byte
}

// readObjects reads the consecutive data objects of data: one- or two-byte
// tags, lengths of up to two bytes.
func readObjects(data []byte) ([]object, error) {
	var out []object
	for len(data) > 0 {
		pos, tag := 1, int(data[0])
		if tag&0x1F == 0x1F {
			if len(data) < 2 {
				return nil, errors.New("truncated tag")
			}
			tag, pos = tag<<8|int(data[1]), 2
		}
		if pos >= len(data) {
			return nil, errors.New("truncated length")
		}
		n := int(data[pos])
		pos++
		if n&0x80 != 0 {
			count := n & 0x7F
			if count == 0 || count > 2 || pos+count > len(data) {
				return nil, errors.New("unsupported length")
			}
			n = 0
			for _, b := range data[pos : pos+count] {
				n = n<<8 | int(b)
			}
			pos += count
		}
		if pos+n > len(data) {
			return nil, errors.New("truncated value")
		}
		out = append(out, object{tag: tag, value: data[pos : pos+n]})
		data = data[pos+n:]
	}
	return out, nil
}

// Data object tags of TR-03110 Part 3, Appendix D.
const (
	tagCVCertificate   = 0x7F21
	tagAuthentication  = 0x67
	tagBody            = 0x7F4E
	tagProfileID       = 0x5F29
	tagAuthorityRef    = 0x42
	tagPublicKey       = 0x7F49
	tagHolderRef       = 0x5F20
	tagEffectiveDate   = 0x5F25
	tagExpirationDate  = 0x5F24
	tagSignature       = 0x5F37
	tagOID             = 0x06
	tagPrime           = 0x81
	tagCoefficientA    = 0x82
	tagCoefficientB    = 0x83
	tagBasePoint       = 0x84
	tagOrder           = 0x85
	tagPublicPoint     = 0x86
	tagCofactor        = 0x87
	p256CoordinateSize = 32
)

// oidTAECDSASHA256 is id-TA-ECDSA-SHA-256 (0.4.0.127.0.7.2.2.2.2.3), DER
// content only.
var oidTAECDSASHA256 = []byte{0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02, 0x02, 0x03}

// tlv encodes one data object.
func tlv(tag int, value ...[]byte) []byte {
	v := bytes.Join(value, nil)
	var b []byte
	if tag > 0xFF {
		b = append(b, byte(tag>>8))
	}
	b = append(b, byte(tag))
	switch n := len(v); {
	case n < 0x80:
		b = append(b, byte(n))
	case n <= 0xFF:
		b = append(b, 0x81, byte(n))
	default:
		b = append(b, 0x82, byte(n>>8), byte(n))
	}
	return append(b, v...)
}

func fixed(n *big.Int) []byte {
	return n.FillBytes(make([]byte, p256CoordinateSize))
}

func point(x, y *big.Int) []byte {
	return append(append([]byte{0x04}, fixed(x)...), fixed(y)...)
}

// cvcSign signs data with key as a CVC signature: SHA-256, r and s
// concatenated.
func cvcSign(t *testing.T, key *ecdsa.PrivateKey, data []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(data)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return append(fixed(r), fixed(s)...)
}

// cvcRequest returns the DER of a P-256 CVC request with holder reference
// chr for key, addressed to the authority reference car.
func cvcRequest(t *testing.T, key *ecdsa.PrivateKey, car, chr string) []byte {
	t.Helper()
	p := elliptic.P256().Params()
	a := new(big.Int).Sub(p.P, big.NewInt(3))
	pub := tlv(tagPublicKey,
		tlv(tagOID, oidTAECDSASHA256),
		tlv(tagPrime, fixed(p.P)),
		tlv(tagCoefficientA, fixed(a)),
		tlv(tagCoefficientB, fixed(p.B)),
		tlv(tagBasePoint, point(p.Gx, p.Gy)),
		tlv(tagOrder, fixed(p.N)),
		tlv(tagPublicPoint, point(key.X, key.Y)),
		tlv(tagCofactor, []byte{0x01}),
	)
	body := tlv(tagBody,
		tlv(tagProfileID, []byte{0x00}),
		tlv(tagAuthorityRef, []byte(car)),
		pub,
		tlv(tagHolderRef, []byte(chr)),
	)
	return tlv(tagCVCertificate, body, tlv(tagSignature, cvcSign(t, key, body)))
}

// authenticated wraps the request req in an outer signature by outerKey,
// whose holder reference is outerCAR.
func authenticated(t *testing.T, req []byte, outerKey *ecdsa.PrivateKey, outerCAR string) []byte {
	t.Helper()
	car := tlv(tagAuthorityRef, []byte(outerCAR))
	return tlv(tagAuthentication, req, car, tlv(tagSignature, cvcSign(t, outerKey, append(append([]byte{}, req...), car...))))
}

// TestBuilders_CVC checks that the connector reads the suite's CVC
// requests: the holder reference maps to CN and C, plain and authenticated.
func TestBuilders_CVC(t *testing.T) {
	key, old := newKey(t), newKey(t)
	plain := cvcRequest(t, key, "CZILMCVCA00001", "CZBUILDER00002")
	for name, der := range map[string][]byte{
		"plain":         plain,
		"authenticated": authenticated(t, plain, old, "CZBUILDER00001"),
	} {
		t.Run(name, func(t *testing.T) {
			r, err := request.Parse(base64.StdEncoding.EncodeToString(der), mdl.CERTIFICATEREQUESTFORMAT_CVC)
			if err != nil {
				t.Fatal(err)
			}
			if got := r.Identity.DNString(); got != "CN=BUILDER,C=CZ" {
				t.Fatalf("CVC request identity %q", got)
			}
			if name == "plain" {
				fields, err := bodyFields(der)
				if err != nil || string(fields[tagHolderRef]) != "CZBUILDER00002" || fields[tagEffectiveDate] != nil {
					t.Fatalf("request body read as %v, %v", fields, err)
				}
			}
			parsed, err := cvc.ParseRequest(der)
			if err != nil || parsed.Authenticated != (name == "authenticated") || parsed.HolderReference != "CZBUILDER00002" {
				t.Fatalf("CVC request read as %+v, %v", parsed, err)
			}
		})
	}
	// The P-256 domain parameters are encoded as in the unit test fixture.
	fixture, err := os.ReadFile("../../internal/cvc/testdata/request-00001.cvreq")
	if err != nil {
		t.Fatal(err)
	}
	if want, got := domainParameters(t, fixture), domainParameters(t, plain); !bytes.Equal(got, want) {
		t.Fatalf("public key domain parameters %X, want %X", got, want)
	}
	// A certificate, unlike a request, carries its dates.
	issued, err := os.ReadFile("../../internal/cvc/testdata/terminal-00001.cvc-der")
	if err != nil {
		t.Fatal(err)
	}
	fields, err := bodyFields(issued)
	if err != nil || fields[tagEffectiveDate] == nil || fields[tagExpirationDate] == nil ||
		string(fields[tagAuthorityRef]) != "SEILMDV00001" {
		t.Fatalf("certificate body read as %v, %v", fields, err)
	}
}

// domainParameters returns the public key data object of req up to its
// public point.
func domainParameters(t *testing.T, req []byte) []byte {
	t.Helper()
	start := bytes.Index(req, []byte{0x7F, 0x49})
	end := bytes.Index(req, []byte{tagPublicPoint, 0x41, 0x04})
	if start < 0 || end < start {
		t.Fatal("no public key in the CVC request")
	}
	return req[start:end]
}

// cvcMnemonic returns a unique mnemonic of the maximum nine characters.
func cvcMnemonic() string {
	return "IT" + strings.ToUpper(randomSecret()[:7])
}
