package soap_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
)

const soapEnvNS = "http://schemas.xmlsoap.org/soap/envelope/"

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return b
}

// server answers every call with status and body, and records the last request body.
func server(t *testing.T, status int, body []byte) (*soap.Client, *[]byte) {
	t.Helper()
	var got []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Contains(t, r.Header.Get("Content-Type"), "text/xml")
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return soap.New(srv.Client(), srv.URL+"/ejbca/ejbcaws/ejbcaws"), &got
}

// opElement reads the operation element of a SOAP request envelope.
type opElement struct {
	XMLName xml.Name
	Args    []struct {
		XMLName xml.Name
		Value   string `xml:",chardata"`
	} `xml:",any"`
}

func parseRequest(t *testing.T, raw []byte) opElement {
	t.Helper()
	var env struct {
		XMLName xml.Name `xml:"http://schemas.xmlsoap.org/soap/envelope/ Envelope"`
		Body    struct {
			Op opElement `xml:",any"`
		} `xml:"http://schemas.xmlsoap.org/soap/envelope/ Body"`
	}
	require.NoError(t, xml.Unmarshal(raw, &env), string(raw))
	return env.Body.Op
}

type findUserRequest struct {
	Arg0 struct {
		MatchType  int    `xml:"matchtype"`
		MatchValue string `xml:"matchvalue"`
	} `xml:"arg0"`
}

func TestEnvelope_RoundTrip(t *testing.T) {
	c, got := server(t, http.StatusOK, fixture(t, "getEjbcaVersion-response.xml"))

	v, err := c.Version(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "EJBCA 9.1.1 Community (5045c834d0c99315db96d88d32cc449ff334b07f)", v)

	// Our request is the same operation, in the same namespace, as the
	// recorded fixture request.
	want := parseRequest(t, fixture(t, "getEjbcaVersion-request.xml"))
	have := parseRequest(t, *got)
	assert.Equal(t, want.XMLName, have.XMLName)
	assert.Equal(t, soap.Namespace, have.XMLName.Space)
	assert.Empty(t, have.Args)

	// Arguments are unqualified children with escaped text.
	c, got = server(t, http.StatusOK, fixture(t, "findUser-empty-response.xml"))
	var req findUserRequest
	req.Arg0.MatchValue = `a<b&"c"`
	var resp struct{}
	require.NoError(t, c.Call(context.Background(), "findUser", &req, &resp))
	op := parseRequest(t, *got)
	assert.Equal(t, xml.Name{Space: soap.Namespace, Local: "findUser"}, op.XMLName)
	require.Len(t, op.Args, 1)
	assert.Equal(t, xml.Name{Local: "arg0"}, op.Args[0].XMLName)
	assert.Contains(t, string(*got), "<matchvalue>a&lt;b&amp;&#34;c&#34;</matchvalue>")
}

func TestFault_Mapping(t *testing.T) {
	for file, want := range map[string]error{
		"fault-NotFoundException.xml":                                                              soap.ErrNotFound,
		"fault-CADoesntExistsException.xml":                                                        soap.ErrNotFound,
		"fault-UserDoesntFullfillEndEntityProfile.xml":                                             soap.ErrProfileViolation,
		"fault-EjbcaException-FIELD_VALUE_NOT_VALID.xml":                                           soap.ErrProfileViolation,
		"fault-AuthorizationDeniedException.xml":                                                   soap.ErrAuthorizationDenied,
		"fault-ApprovalException.xml":                                                              soap.ErrApprovalExists,
		"fault-ApprovalRequestExpiredException.xml":                                                soap.ErrApprovalExpired,
		"fault-ApprovalRequestExecutionException.xml":                                              soap.ErrApprovalDenied,
		"fault-CAOfflineException.xml":                                                             soap.ErrCAOffline,
		"fault-EjbcaException-CA_OFFLINE.xml":                                                      soap.ErrCAOffline,
		"fault-EjbcaException-USER_ALREADY_EXISTS.xml":                                             soap.ErrAlreadyExists,
		"fault-EjbcaException-CUSTOM_CERTIFICATE_EXTENSION_ERROR.xml":                              soap.ErrExtensionRefused,
		"fault-EjbcaException-BAD_REQUEST_SIGNATURE.xml":                                           soap.ErrBadRequestSignature,
		"fault-EjbcaException-CERTIFICATE_WITH_THIS_SUBJECTDN_ALREADY_EXISTS_FOR_ANOTHER_USER.xml": soap.ErrSubjectDNNotUnique,
		"fault-EjbcaException-CERTIFICATE_FOR_THIS_KEY_ALREADY_EXISTS_FOR_ANOTHER_USER.xml":        soap.ErrPublicKeyNotUnique,
		"fault-EjbcaException-LOGIN_ERROR.xml":                                                     soap.ErrLoginRefused,
		"fault-EjbcaException-USER_WRONG_STATUS.xml":                                               soap.ErrLoginRefused,
		"fault-AlreadyRevokedException.xml":                                                        soap.ErrAlreadyRevoked,
		"fault-EjbcaException-INTERNAL_SOMETHING_NEW.xml":                                          soap.ErrUnknown,
		"fault-IllegalQueryException.xml":                                                          soap.ErrUnknown,
		"fault-noDetail.xml":                                                                       soap.ErrUnknown,
	} {
		t.Run(file, func(t *testing.T) {
			c, _ := server(t, http.StatusInternalServerError, fixture(t, file))
			_, err := c.Version(context.Background())
			require.ErrorIs(t, err, want)
			assert.NotContains(t, err.Error(), "internal", "raw fault text leaked: %v", err)
		})
	}

	t.Run("waiting for approval", func(t *testing.T) {
		c, _ := server(t, http.StatusInternalServerError, fixture(t, "fault-WaitingForApprovalException.xml"))
		_, err := c.Version(context.Background())
		var wait *soap.ErrWaitingForApproval
		require.ErrorAs(t, err, &wait)
		assert.Equal(t, 198271199, wait.RequestID)
		assert.NotContains(t, err.Error(), "authorizer")
	})
}

func TestFault_AlreadyRevoked(t *testing.T) {
	c, _ := server(t, http.StatusInternalServerError, fixture(t, "fault-AlreadyRevokedException.xml"))
	_, err := c.Version(context.Background())
	require.ErrorIs(t, err, soap.ErrAlreadyRevoked)
	assert.NotErrorIs(t, err, soap.ErrAlreadyExists)
}

func TestFault_RawTextOnlyInDebugLog(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	c, _ := server(t, http.StatusInternalServerError, fixture(t, "fault-NotFoundException.xml"))
	_, err := c.Version(context.Background())
	require.ErrorIs(t, err, soap.ErrNotFound)
	assert.NotContains(t, err.Error(), "7a11cafe")
	assert.Contains(t, logs.String(), "7a11cafe")
}

func TestCall_UnexpectedResponses(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"html error page":       {http.StatusNotFound, "<html><body>Not Found</body></html>"},
		"not xml":               {http.StatusOK, "garbage"},
		"200 without envelope":  {http.StatusOK, "<foo/>"},
		"500 without a fault":   {http.StatusInternalServerError, `<soap:Envelope xmlns:soap="` + soapEnvNS + `"><soap:Body/></soap:Envelope>`},
		"empty body with 502":   {http.StatusBadGateway, ""},
		"malformed fault parts": {http.StatusInternalServerError, `<soap:Envelope xmlns:soap="` + soapEnvNS + `"><soap:Body><soap:Fault><detail><NotFoundException><message>x</NotFoundException></detail></soap:Fault></soap:Body></soap:Envelope>`},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := server(t, tc.status, []byte(tc.body))
			_, err := c.Version(context.Background())
			require.ErrorIs(t, err, soap.ErrUnknown)
		})
	}
}

func TestCall_TransportErrorIsReturnedAsIs(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	c := soap.New(http.DefaultClient, url)
	_, err := c.Version(context.Background())
	require.Error(t, err)
	assert.False(t, errors.Is(err, soap.ErrUnknown))
}

func TestCall_BadEndpoint(t *testing.T) {
	c := soap.New(http.DefaultClient, "http://bad host/")
	_, err := c.Version(context.Background())
	require.Error(t, err)
}

func TestCall_RequestNotEncodable(t *testing.T) {
	c := soap.New(http.DefaultClient, "http://127.0.0.1:1/")
	err := c.Call(context.Background(), "x", make(chan int), nil)
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "encode"), err.Error())
}

func TestCall_WaitingForApprovalNeedsRequestID(t *testing.T) {
	valid := string(fixture(t, "fault-WaitingForApprovalException.xml"))
	start, end := strings.Index(valid, "<requestId"), strings.Index(valid, "</requestId>")+len("</requestId>")
	for name, id := range map[string]string{
		"missing": "",
		"empty":   "<requestId></requestId>",
		"invalid": "<requestId>none</requestId>",
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := server(t, http.StatusInternalServerError, []byte(valid[:start]+id+valid[end:]))
			err := c.Call(context.Background(), "editUser", nil, nil)
			require.ErrorIs(t, err, soap.ErrUnknown)
			var wait *soap.ErrWaitingForApproval
			assert.NotErrorAs(t, err, &wait)
		})
	}
}

// TestCall_RequiresOperationResponse: without EJBCA's own response element a
// call such as revokeCert, which returns nothing, did not succeed.
func TestCall_RequiresOperationResponse(t *testing.T) {
	const ws = ` xmlns="http://ws.protocol.core.ejbca.org/"`
	for name, tc := range map[string]struct {
		body string
		ok   bool
	}{
		"empty body":         {body: ""},
		"other operation":    {body: `<editUserResponse` + ws + `/>`},
		"other namespace":    {body: `<revokeCertResponse xmlns="urn:other"/>`},
		"no namespace":       {body: `<revokeCertResponse/>`},
		"two responses":      {body: `<revokeCertResponse` + ws + `/><revokeCertResponse` + ws + `/>`},
		"operation response": {body: `<revokeCertResponse` + ws + `/>`, ok: true},
		"prefix on envelope": {body: `<ws:revokeCertResponse/>`, ok: true},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := server(t, http.StatusOK, []byte(`<soap:Envelope xmlns:soap="`+soapEnvNS+
				`" xmlns:ws="http://ws.protocol.core.ejbca.org/"><soap:Body>`+tc.body+`</soap:Body></soap:Envelope>`))
			err := c.Call(context.Background(), "revokeCert", nil, nil)
			if tc.ok {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, soap.ErrUnknown)
		})
	}
}
