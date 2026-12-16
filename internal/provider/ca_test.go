package provider

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"math/big"
	"net/http"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/attr/attrtest"
)

const caFault = `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault>` +
	`<faultcode>soap:Server</faultcode><faultstring>CA with id 1 does not exist.</faultstring><detail>` +
	`<ns2:CADoesntExistsException xmlns:ns2="http://ws.protocol.core.ejbca.org/"><message>x</message>` +
	`</ns2:CADoesntExistsException></detail></soap:Fault></soap:Body></soap:Envelope>`

func soapBody(op, inner string) string {
	return `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>` +
		`<ns2:` + op + `Response xmlns:ns2="http://ws.protocol.core.ejbca.org/">` + inner +
		`</ns2:` + op + `Response></soap:Body></soap:Envelope>`
}

// call is one SOAP request as the fake EJBCA saw it.
type call struct {
	Op   string
	Args []string
}

func parseCall(t *testing.T, raw []byte) call {
	t.Helper()
	var env struct {
		Body struct {
			Op struct {
				XMLName xml.Name
				Args    []string `xml:",any"`
			} `xml:",any"`
		} `xml:"Body"`
	}
	require.NoError(t, xml.Unmarshal(raw, &env))
	return call{Op: env.Body.Op.XMLName.Local, Args: env.Body.Op.Args}
}

// caEnv answers each SOAP operation from answers and records the calls. An
// answer keyed by the operation and its first argument, space separated,
// comes before one keyed by the operation alone.
func caEnv(t *testing.T, answers map[string]string) (*ejbcaEnv, *[]call) {
	t.Helper()
	var calls []call
	e := startFakeEJBCA(t, answers, func(op string, args []string, _ []byte) {
		calls = append(calls, call{Op: op, Args: args})
	})
	return e, &calls
}

func raProfile(ca string) []mdl.RequestAttribute {
	return []mdl.RequestAttribute{attrtest.Object(attr.NameCertificationAuthority, 1, ca)}
}

func double(der []byte) string {
	return base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString(der)))
}

func entry(der []byte) string {
	return `<return><certificateData>` + double(der) + `</certificateData></return>`
}

func TestGetCaCertificates_X509Chain(t *testing.T) {
	root := issue(t, "root", nil, true)
	sub := issue(t, "sub", root, true)
	e, calls := caEnv(t, map[string]string{
		"getLastCAChain": soapBody("getLastCAChain", entry(sub.cert.Raw)+entry(root.cert.Raw)),
	})
	req := mdl.NewCaCertificatesRequestDtoV3(e.attrs(t, e.serverCA), raProfile("Management CA"))

	resp, err := newProvider(t).GetCaCertificates(context.Background(), req)
	require.NoError(t, err)

	require.Len(t, resp.Certificates, 2)
	for i, want := range []*x509.Certificate{sub.cert, root.cert} {
		c := resp.Certificates[i]
		assert.Equal(t, mdl.CERTIFICATETYPE_X_509, c.GetCertificateType())
		assert.Equal(t, base64.StdEncoding.EncodeToString(want.Raw), c.GetCertificateData(), "leaf-to-root order")
	}
	assert.Equal(t, []call{{Op: "getLastCAChain", Args: []string{"Management CA"}}}, *calls)
}

func TestGetCaCertificates_CVCChain(t *testing.T) {
	dv, cvca := cvcFixture(t, "dv.cvc-der"), cvcFixture(t, "cvca.cvc-der")
	e, _ := caEnv(t, map[string]string{"getLastCAChain": soapBody("getLastCAChain", entry(dv)+entry(cvca))})

	resp, err := newProvider(t).GetCaCertificates(context.Background(),
		mdl.NewCaCertificatesRequestDtoV3(e.attrs(t, e.serverCA), raProfile("DV")))
	require.NoError(t, err)

	require.Len(t, resp.Certificates, 2)
	for i, want := range [][]byte{dv, cvca} {
		c := resp.Certificates[i]
		assert.Equal(t, mdl.CERTIFICATETYPE_CVC, c.GetCertificateType())
		assert.Equal(t, base64.StdEncoding.EncodeToString(want), c.GetCertificateData())
	}
}

func TestGetCaCertificates_Problems(t *testing.T) {
	e, _ := caEnv(t, map[string]string{"getLastCAChain": caFault})

	_, err := newProvider(t).GetCaCertificates(context.Background(),
		mdl.NewCaCertificatesRequestDtoV3(e.attrs(t, e.serverCA), raProfile("nope")))
	se := requireProblem(t, err, http.StatusNotFound, "RESOURCE_NOT_FOUND")
	assert.NotContains(t, se.Detail, "nope")

	_, err = newProvider(t).GetCaCertificates(context.Background(),
		mdl.NewCaCertificatesRequestDtoV3(e.attrs(t, e.serverCA), nil))
	se = requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Contains(t, se.Detail, attr.NameCertificationAuthority)

	_, err = newProvider(t).GetCaCertificates(context.Background(),
		mdl.NewCaCertificatesRequestDtoV3(nil, raProfile("ca")))
	se = requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Contains(t, se.Detail, attr.NameEjbcaURL)
}

func crlDER(t *testing.T) []byte {
	t.Helper()
	root := issue(t, "root", nil, true)
	der, err := x509.CreateRevocationList(nil, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: root.cert.NotBefore, NextUpdate: root.cert.NotAfter}, root.cert, root.key)
	require.NoError(t, err)
	return der
}

func crlEnv(t *testing.T, der []byte) (*ejbcaEnv, *[]call) {
	t.Helper()
	return caEnv(t, map[string]string{
		"getLatestCRL": soapBody("getLatestCRL", `<return>`+base64.StdEncoding.EncodeToString(der)+`</return>`),
	})
}

func TestGetCrl_Full(t *testing.T) {
	der := crlDER(t)
	e, calls := crlEnv(t, der)
	req := mdl.NewCrlRequestDtoV3(e.attrs(t, e.serverCA), raProfile("Management CA"))

	resp, err := newProvider(t).GetCrl(context.Background(), req)
	require.NoError(t, err)
	assert.Equal(t, base64.StdEncoding.EncodeToString(der), resp.Crl)
	assert.Equal(t, []call{{Op: "getLatestCRL", Args: []string{"Management CA", "false"}}}, *calls)

	// An absent delta flag is a full CRL as well.
	req.Delta = nil
	_, err = newProvider(t).GetCrl(context.Background(), req)
	require.NoError(t, err)
	assert.Equal(t, "false", (*calls)[1].Args[1])
}

func TestGetCrl_Delta(t *testing.T) {
	der := crlDER(t)
	e, calls := crlEnv(t, der)
	req := mdl.NewCrlRequestDtoV3(e.attrs(t, e.serverCA), raProfile("Management CA"))
	delta := true
	req.Delta = &delta

	resp, err := newProvider(t).GetCrl(context.Background(), req)
	require.NoError(t, err)
	assert.Equal(t, base64.StdEncoding.EncodeToString(der), resp.Crl)
	assert.Equal(t, []call{{Op: "getLatestCRL", Args: []string{"Management CA", "true"}}}, *calls)
}

func TestGetCrl_NoneIssued(t *testing.T) {
	e, _ := caEnv(t, map[string]string{"getLatestCRL": soapBody("getLatestCRL", "")})
	delta := true
	req := mdl.NewCrlRequestDtoV3(e.attrs(t, e.serverCA), raProfile("Management CA"))
	req.Delta = &delta

	_, err := newProvider(t).GetCrl(context.Background(), req)
	se := requireProblem(t, err, http.StatusNotFound, "RESOURCE_NOT_FOUND")
	assert.Contains(t, se.Detail, "no delta CRL")

	req.Delta = nil
	_, err = newProvider(t).GetCrl(context.Background(), req)
	se = requireProblem(t, err, http.StatusNotFound, "RESOURCE_NOT_FOUND")
	assert.Contains(t, se.Detail, "no CRL")
	assert.NotContains(t, se.Detail, "delta")
}

func TestGetCrl_CANotFound(t *testing.T) {
	e, _ := caEnv(t, map[string]string{"getLatestCRL": caFault})
	_, err := newProvider(t).GetCrl(context.Background(), mdl.NewCrlRequestDtoV3(e.attrs(t, e.serverCA), raProfile("nope")))
	se := requireProblem(t, err, http.StatusNotFound, "RESOURCE_NOT_FOUND")
	assert.NotContains(t, se.Detail, "nope")
}

func TestGetCrl_InvalidRequest(t *testing.T) {
	e, _ := crlEnv(t, nil)
	_, err := newProvider(t).GetCrl(context.Background(), mdl.NewCrlRequestDtoV3(e.attrs(t, e.serverCA), nil))
	se := requireProblem(t, err, http.StatusBadRequest, "INVALID_REQUEST")
	assert.Contains(t, se.Detail, attr.NameCertificationAuthority)
}

func TestGetCaCertificates_EmptyChain(t *testing.T) {
	e, _ := caEnv(t, map[string]string{"getLastCAChain": soapBody("getLastCAChain", "")})
	_, err := newProvider(t).GetCaCertificates(context.Background(),
		mdl.NewCaCertificatesRequestDtoV3(e.attrs(t, e.serverCA), raProfile("ca")))
	_ = requireProblem(t, err, http.StatusNotFound, "RESOURCE_NOT_FOUND")
}

func TestGetCaCertificates_MalformedChain(t *testing.T) {
	e, _ := caEnv(t, map[string]string{
		"getLastCAChain": soapBody("getLastCAChain", `<return><certificateData>!!!</certificateData></return>`),
	})
	_, err := newProvider(t).GetCaCertificates(context.Background(),
		mdl.NewCaCertificatesRequestDtoV3(e.attrs(t, e.serverCA), raProfile("ca")))
	se := requireProblem(t, err, http.StatusBadGateway, "UPSTREAM_ERROR")
	assert.NotContains(t, se.Detail, "!!!")
}

func TestGetCrl_MalformedAnswers(t *testing.T) {
	for name, ret := range map[string]string{
		"not base64": "!!!",
		"not a CRL":  base64.StdEncoding.EncodeToString([]byte("hello")),
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := caEnv(t, map[string]string{"getLatestCRL": soapBody("getLatestCRL", `<return>`+ret+`</return>`)})
			_, err := newProvider(t).GetCrl(context.Background(),
				mdl.NewCrlRequestDtoV3(e.attrs(t, e.serverCA), raProfile("ca")))
			_ = requireProblem(t, err, http.StatusBadGateway, "UPSTREAM_ERROR")
		})
	}
}
