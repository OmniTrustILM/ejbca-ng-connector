package soap_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
)

// bodyElements returns the local names of the elements inside the operation
// element of a request, with their text, in document order.
func bodyElements(t *testing.T, raw []byte) [][2]string {
	t.Helper()
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var out [][2]string
	depth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			return out
		}
		switch v := tok.(type) {
		case xml.StartElement:
			depth++
			if depth > 3 {
				out = append(out, [2]string{v.Name.Local, ""})
			}
		case xml.EndElement:
			depth--
		case xml.CharData:
			if depth > 3 && len(out) > 0 {
				out[len(out)-1][1] += string(v)
			}
		}
	}
}

func TestFindUser(t *testing.T) {
	c, got := server(t, http.StatusOK, fixture(t, "findUser-response.xml"))

	u, err := c.FindUser(context.Background(), "ee-alice")
	require.NoError(t, err)
	require.NotNil(t, u)
	assert.Equal(t, soap.UserData{
		CAName: "Management CA", CertificateProfileName: "ENDUSER", Email: "alice@example.com",
		EndEntityProfileName: "EMPTY", SendNotification: true, Status: soap.StatusNew,
		ExtendedInformation: []soap.ExtendedInformation{{Name: "customdata_team", Value: "blue"}},
		SubjectAltName:      "dNSName=a.example", SubjectDN: "CN=alice,O=Acme",
		TokenType: soap.TokenUserGenerated, Username: "ee-alice",
	}, *u)

	op := parseRequest(t, *got)
	assert.Equal(t, "findUser", op.XMLName.Local)
	assert.Equal(t, [][2]string{
		{"arg0", ""}, {"matchwith", "0"}, {"matchtype", "0"}, {"matchvalue", "ee-alice"},
	}, bodyElements(t, *got))

	c, _ = server(t, http.StatusOK, fixture(t, "findUser-empty-response.xml"))
	u, err = c.FindUser(context.Background(), "nobody")
	require.NoError(t, err)
	assert.Nil(t, u)
}

// TestFindUser_EditUserKeepsCardNumber writes back what findUser read: the
// card number EJBCA answers survives the round trip, in WSDL order.
func TestFindUser_EditUserKeepsCardNumber(t *testing.T) {
	body := strings.Replace(string(fixture(t, "findUser-live-response.xml")),
		"</caName>", "</caName><cardNumber>4711</cardNumber>", 1)
	c, _ := server(t, http.StatusOK, []byte(body))
	u, err := c.FindUser(context.Background(), "it-cap-cdd1d08f")
	require.NoError(t, err)
	require.NotNil(t, u)

	c, got := server(t, http.StatusOK, fixture(t, "editUser-response.xml"))
	require.NoError(t, c.EditUser(context.Background(), *u))
	elements := bodyElements(t, *got)
	require.GreaterOrEqual(t, len(elements), 4)
	assert.Equal(t, [][2]string{{"caName", "ILMIssuingCA"}, {"cardNumber", "4711"}, {"certificateProfileName", "ILMTest"}},
		elements[1:4])
}

// TestFindUser_LiveAnswer reads findUser as EJBCA CE answered it for an end
// entity without email or extension data.
func TestFindUser_LiveAnswer(t *testing.T) {
	c, _ := server(t, http.StatusOK, fixture(t, "findUser-live-response.xml"))
	u, err := c.FindUser(context.Background(), "it-cap-cdd1d08f")
	require.NoError(t, err)
	require.NotNil(t, u)
	assert.Equal(t, soap.UserData{
		CAName: "ILMIssuingCA", CertificateProfileName: "ILMTest", EndEntityProfileName: "ILMTest",
		Status: soap.StatusNew, SubjectDN: "CN=it-cap-cdd1d08f,C=CZ", TokenType: soap.TokenUserGenerated,
		Username: "it-cap-cdd1d08f",
	}, *u)
}

func TestFindUser_Fault(t *testing.T) {
	c, _ := server(t, http.StatusInternalServerError, fixture(t, "fault-AuthorizationDeniedException.xml"))
	_, err := c.FindUser(context.Background(), "x")
	require.ErrorIs(t, err, soap.ErrAuthorizationDenied)
}

func TestEditUser_Request(t *testing.T) {
	c, got := server(t, http.StatusOK, fixture(t, "editUser-response.xml"))

	err := c.EditUser(context.Background(), soap.UserData{
		CAName: "Management CA", CertificateProfileName: "ENDUSER", Email: "a@example.com",
		EndEntityProfileName: "EMPTY", Password: "s3cret", SendNotification: true, Status: soap.StatusNew,
		ExtendedInformation: []soap.ExtendedInformation{{Name: "a", Value: "1"}, {Name: "b", Value: "2"}},
		SubjectAltName:      "dNSName=a.example", SubjectDN: "CN=alice",
		TokenType: soap.TokenUserGenerated, Username: "ee-alice",
	})
	require.NoError(t, err)

	assert.Equal(t, "editUser", parseRequest(t, *got).XMLName.Local)
	assert.Equal(t, [][2]string{
		{"arg0", ""},
		{"caName", "Management CA"},
		{"certificateProfileName", "ENDUSER"},
		{"clearPwd", "false"},
		{"email", "a@example.com"},
		{"endEntityProfileName", "EMPTY"},
		{"extendedInformation", ""}, {"name", "a"}, {"value", "1"},
		{"extendedInformation", ""}, {"name", "b"}, {"value", "2"},
		{"keyRecoverable", "false"},
		{"password", "s3cret"},
		{"sendNotification", "true"},
		{"status", "10"},
		{"subjectAltName", "dNSName=a.example"},
		{"subjectDN", "CN=alice"},
		{"tokenType", "USERGENERATED"},
		{"username", "ee-alice"},
	}, bodyElements(t, *got))
}

func TestEditUser_OptionalElementsOmitted(t *testing.T) {
	c, got := server(t, http.StatusOK, fixture(t, "editUser-response.xml"))
	require.NoError(t, c.EditUser(context.Background(), soap.UserData{Username: "u"}))
	body := string(*got)
	assert.NotContains(t, body, "<email>")
	assert.NotContains(t, body, "<subjectAltName>")
	assert.NotContains(t, body, "<extendedInformation>")
}

func TestEditUser_Faults(t *testing.T) {
	for file, want := range map[string]error{
		"fault-UserDoesntFullfillEndEntityProfile.xml": soap.ErrProfileViolation,
		"fault-CADoesntExistsException.xml":            soap.ErrNotFound,
		"fault-AuthorizationDeniedException.xml":       soap.ErrAuthorizationDenied,
	} {
		t.Run(file, func(t *testing.T) {
			c, _ := server(t, http.StatusInternalServerError, fixture(t, file))
			require.ErrorIs(t, c.EditUser(context.Background(), soap.UserData{}), want)
		})
	}
	t.Run("fault-WaitingForApprovalException.xml", func(t *testing.T) {
		c, _ := server(t, http.StatusInternalServerError, fixture(t, "fault-WaitingForApprovalException.xml"))
		var wait *soap.ErrWaitingForApproval
		require.ErrorAs(t, c.EditUser(context.Background(), soap.UserData{}), &wait)
	})
}

func TestEnroll_PKCS10AndCRMF(t *testing.T) {
	leaf := mustDER(t, "getLastCAChain-response.xml")
	request := []byte("request-der")
	for op, fixtureName := range map[string]string{
		"pkcs10Request": "pkcs10Request-response.xml",
		"crmfRequest":   "crmfRequest-response.xml",
	} {
		t.Run(op, func(t *testing.T) {
			c, got := server(t, http.StatusOK, fixture(t, fixtureName))
			call := c.PKCS10Request
			if op == "crmfRequest" {
				call = c.CRMFRequest
			}
			der, err := call(context.Background(), "ee-alice", "s3cret", request)
			require.NoError(t, err)
			assert.Equal(t, leaf, der)
			_, err = x509.ParseCertificate(der)
			require.NoError(t, err)

			assert.Equal(t, op, parseRequest(t, *got).XMLName.Local)
			assert.Equal(t, [][2]string{
				{"arg0", "ee-alice"}, {"arg1", "s3cret"}, {"arg2", base64.StdEncoding.EncodeToString(request)},
				{"arg4", "CERTIFICATE"},
			}, bodyElements(t, *got))
		})
	}
}

func TestEnroll_BadAnswers(t *testing.T) {
	body := func(data string) []byte {
		return []byte(`<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>` +
			`<ns2:pkcs10RequestResponse xmlns:ns2="http://ws.protocol.core.ejbca.org/"><return><data>` + data +
			`</data></return></ns2:pkcs10RequestResponse></soap:Body></soap:Envelope>`)
	}
	for name, data := range map[string]string{
		"not base64":      "!!!",
		"not certificate": doubleBase64([]byte("hello")),
		"empty":           "",
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := server(t, http.StatusOK, body(data))
			_, err := c.PKCS10Request(context.Background(), "u", "p", []byte("x"))
			require.ErrorIs(t, err, soap.ErrUnknown)
		})
	}
}

func TestEnroll_Faults(t *testing.T) {
	c, _ := server(t, http.StatusInternalServerError, fixture(t, "fault-WaitingForApprovalException.xml"))
	var wait *soap.ErrWaitingForApproval
	_, err := c.CRMFRequest(context.Background(), "u", "p", []byte("x"))
	require.ErrorAs(t, err, &wait)

	c, _ = server(t, http.StatusInternalServerError, fixture(t, "fault-NotFoundException.xml"))
	_, err = c.PKCS10Request(context.Background(), "u", "p", []byte("x"))
	require.ErrorIs(t, err, soap.ErrNotFound)
}

func TestUsers_PasswordScrubbedFromDebugLog(t *testing.T) {
	const password = "Enr0ll-p4ss!"
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	c, _ := server(t, http.StatusOK, fixture(t, "editUser-response.xml"))
	require.NoError(t, c.EditUser(context.Background(), soap.UserData{Username: "ee-alice", Password: password}))
	c, _ = server(t, http.StatusOK, fixture(t, "pkcs10Request-response.xml"))
	_, err := c.PKCS10Request(context.Background(), "ee-alice", password, []byte("der"))
	require.NoError(t, err)

	out := logs.String()
	assert.Contains(t, out, "editUser")
	assert.Contains(t, out, "pkcs10Request")
	assert.Contains(t, out, "ee-alice")
	assert.False(t, strings.Contains(out, password), "password leaked into the DEBUG log")
}

func TestEnroll_PKCS10RefusesCVCAnswer(t *testing.T) {
	data := doubleBase64(cvcFixture(t, "terminal-00001.cvc-der"))
	body := []byte(`<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>` +
		`<ns2:pkcs10RequestResponse xmlns:ns2="http://ws.protocol.core.ejbca.org/"><return><data>` + data +
		`</data></return></ns2:pkcs10RequestResponse></soap:Body></soap:Envelope>`)
	c, _ := server(t, http.StatusOK, body)
	_, err := c.PKCS10Request(context.Background(), "u", "p", []byte("x"))
	require.ErrorIs(t, err, soap.ErrUnknown)
}
