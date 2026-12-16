package soap_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/cvc"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
)

func cvcFixture(t *testing.T, name string) []byte {
	t.Helper()
	der, err := os.ReadFile("../../cvc/testdata/" + name)
	require.NoError(t, err)
	return der
}

// doubleBase64 is a certificateData element as EJBCA sends it: Base64 of the
// Base64 of the DER.
func doubleBase64(der []byte) string {
	return base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString(der)))
}

func cvcRequestBody(entries ...string) []byte {
	body := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>` +
		`<ns2:cvcRequestResponse xmlns:ns2="http://ws.protocol.core.ejbca.org/">`
	for _, e := range entries {
		body += `<return><certificateData>` + e + `</certificateData></return>`
	}
	return []byte(body + `</ns2:cvcRequestResponse></soap:Body></soap:Envelope>`)
}

func TestCVCRequest(t *testing.T) {
	c, got := server(t, http.StatusOK, fixture(t, "cvcRequest-response.xml"))
	request := cvcFixture(t, "request-00001.cvreq")

	der, err := c.CVCRequest(context.Background(), "ee-term", "s3cret", request)
	require.NoError(t, err)
	assert.Equal(t, cvcFixture(t, "terminal-00001.cvc-der"), der, "the issued certificate, not the chain")
	assert.True(t, cvc.IsCVC(der))

	assert.Equal(t, "cvcRequest", parseRequest(t, *got).XMLName.Local)
	assert.Equal(t, [][2]string{
		{"arg0", "ee-term"}, {"arg1", "s3cret"}, {"arg2", base64.StdEncoding.EncodeToString(request)},
	}, bodyElements(t, *got))
}

func TestCVCRequest_BadAnswers(t *testing.T) {
	x509Entry := doubleBase64(mustDER(t, "getLastCAChain-response.xml"))
	for name, body := range map[string][]byte{
		"x509 certificate": cvcRequestBody(x509Entry),
		"not base64":       cvcRequestBody("!!!"),
		"not a CVC":        cvcRequestBody(doubleBase64([]byte("hello"))),
		"CVC request":      cvcRequestBody(doubleBase64(cvcFixture(t, "request-00001.cvreq"))),
		"no element":       cvcRequestBody(),
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := server(t, http.StatusOK, body)
			_, err := c.CVCRequest(context.Background(), "u", "p", []byte("x"))
			require.ErrorIs(t, err, soap.ErrUnknown)
		})
	}
}

func TestCVCRequest_Fault(t *testing.T) {
	c, _ := server(t, http.StatusInternalServerError, fixture(t, "fault-WaitingForApprovalException.xml"))
	var wait *soap.ErrWaitingForApproval
	_, err := c.CVCRequest(context.Background(), "u", "p", []byte("x"))
	require.ErrorAs(t, err, &wait)

	c, _ = server(t, http.StatusInternalServerError, fixture(t, "fault-NotFoundException.xml"))
	_, err = c.CVCRequest(context.Background(), "u", "p", []byte("x"))
	require.ErrorIs(t, err, soap.ErrNotFound)
}

func TestCVCRequest_PasswordScrubbedFromDebugLog(t *testing.T) {
	const password = "Enr0ll-p4ss!"
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	c, _ := server(t, http.StatusOK, fixture(t, "cvcRequest-response.xml"))
	_, err := c.CVCRequest(context.Background(), "ee-term", password, cvcFixture(t, "request-00001.cvreq"))
	require.NoError(t, err)

	out := logs.String()
	assert.Contains(t, out, "cvcRequest")
	assert.Contains(t, out, "ee-term")
	assert.False(t, strings.Contains(out, password), "password leaked into the DEBUG log")
}

func TestCAs(t *testing.T) {
	c, got := server(t, http.StatusOK, fixture(t, "getAvailableCAs-response.xml"))
	list, err := c.CAs(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []soap.NameAndID{{ID: -1688117755, Name: "Management CA"}, {ID: 1204356719, Name: "SE CVCA"}}, list)
	assert.Equal(t, "getAvailableCAs", parseRequest(t, *got).XMLName.Local)
	assert.Empty(t, parseRequest(t, *got).Args)

	body := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>` +
		`<ns2:getAvailableCAsResponse xmlns:ns2="http://ws.protocol.core.ejbca.org/"/></soap:Body></soap:Envelope>`
	c, _ = server(t, http.StatusOK, []byte(body))
	list, err = c.CAs(context.Background())
	require.NoError(t, err)
	assert.NotNil(t, list, "an empty answer is an empty list, not nil")
	assert.Empty(t, list)
}

func TestCAChain_CVC(t *testing.T) {
	dv, cvca := cvcFixture(t, "dv.cvc-der"), cvcFixture(t, "cvca.cvc-der")
	c, _ := server(t, http.StatusOK, caChainBody(doubleBase64(dv), base64.StdEncoding.EncodeToString(cvca)))

	chain, err := c.CAChain(context.Background(), "SE CVCA")
	require.NoError(t, err)
	assert.Equal(t, [][]byte{dv, cvca}, chain, "double and single encoding both decode")
}
