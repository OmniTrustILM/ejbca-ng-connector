package soap_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"log/slog"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
)

func TestProfiles_Decode(t *testing.T) {
	cases := []struct {
		op   string
		call func(*soap.Client) ([]soap.NameAndID, error)
		args []string
		want []soap.NameAndID
	}{
		{
			op:   "getAuthorizedEndEntityProfiles",
			call: func(c *soap.Client) ([]soap.NameAndID, error) { return c.EndEntityProfiles(context.Background()) },
			want: []soap.NameAndID{{ID: 1, Name: "EMPTY"}, {ID: 1234567, Name: "Server EEP"}},
		},
		{
			op: "getAvailableCertificateProfiles",
			call: func(c *soap.Client) ([]soap.NameAndID, error) {
				return c.CertificateProfiles(context.Background(), 1234567)
			},
			args: []string{"1234567"},
			want: []soap.NameAndID{{ID: 1, Name: "ENDUSER"}, {ID: 9, Name: "SERVER"}},
		},
		{
			op:   "getAvailableCAsInProfile",
			call: func(c *soap.Client) ([]soap.NameAndID, error) { return c.CAsInProfile(context.Background(), 1234567) },
			args: []string{"1234567"},
			want: []soap.NameAndID{{ID: -1688117755, Name: "Management CA"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.op, func(t *testing.T) {
			c, got := server(t, http.StatusOK, fixture(t, tc.op+"-response.xml"))
			list, err := tc.call(c)
			require.NoError(t, err)
			assert.Equal(t, tc.want, list)

			op := parseRequest(t, *got)
			assert.Equal(t, tc.op, op.XMLName.Local)
			var args []string
			for _, a := range op.Args {
				assert.Equal(t, "arg0", a.XMLName.Local)
				args = append(args, a.Value)
			}
			assert.Equal(t, tc.args, args)
		})
	}
}

func TestProfiles_EmptyAnswer(t *testing.T) {
	for op, call := range map[string]func(*soap.Client) ([]soap.NameAndID, error){
		"getAuthorizedEndEntityProfiles":  func(c *soap.Client) ([]soap.NameAndID, error) { return c.EndEntityProfiles(context.Background()) },
		"getAvailableCertificateProfiles": func(c *soap.Client) ([]soap.NameAndID, error) { return c.CertificateProfiles(context.Background(), 1) },
		"getAvailableCAsInProfile":        func(c *soap.Client) ([]soap.NameAndID, error) { return c.CAsInProfile(context.Background(), 1) },
	} {
		t.Run(op, func(t *testing.T) {
			body := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>` +
				`<ns2:` + op + `Response xmlns:ns2="http://ws.protocol.core.ejbca.org/"/></soap:Body></soap:Envelope>`
			c, _ := server(t, http.StatusOK, []byte(body))
			list, err := call(c)
			require.NoError(t, err)
			assert.Empty(t, list)
		})
	}
}

func TestProfiles_Fault(t *testing.T) {
	c, _ := server(t, http.StatusInternalServerError, fixture(t, "fault-AuthorizationDeniedException.xml"))
	_, err := c.EndEntityProfiles(context.Background())
	require.ErrorIs(t, err, soap.ErrAuthorizationDenied)
}

// getProfileResponse is a getProfile answer whose return element holds ret.
func getProfileResponse(ret string) string {
	return `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>` +
		`<ns2:getProfileResponse xmlns:ns2="http://ws.protocol.core.ejbca.org/"><return>` + ret +
		`</return></ns2:getProfileResponse></soap:Body></soap:Envelope>`
}

func TestProfile_SOAP(t *testing.T) {
	xmlDoc := []byte(`<?xml version="1.0" encoding="UTF-8"?><java><object class="java.util.LinkedHashMap"/></java>`)
	encoded := base64.StdEncoding.EncodeToString(xmlDoc)
	c, got := server(t, http.StatusOK, []byte(getProfileResponse(encoded[:20]+"\n"+encoded[20:])))

	b, err := c.Profile(context.Background(), -1688117755, "eep")
	require.NoError(t, err)
	assert.Equal(t, xmlDoc, b)

	op := parseRequest(t, *got)
	assert.Equal(t, "getProfile", op.XMLName.Local)
	require.Len(t, op.Args, 2)
	assert.Equal(t, "arg0", op.Args[0].XMLName.Local)
	assert.Equal(t, "-1688117755", op.Args[0].Value)
	assert.Equal(t, "arg1", op.Args[1].XMLName.Local)
	assert.Equal(t, "eep", op.Args[1].Value)
}

func TestProfile_AnswerBodyNotLogged(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	encoded := base64.StdEncoding.EncodeToString([]byte(`<java><string>preset-enrollment-secret</string></java>`))
	c, _ := server(t, http.StatusOK, []byte(getProfileResponse(encoded)))

	_, err := c.Profile(context.Background(), 1, "eep")
	require.NoError(t, err)

	assert.Contains(t, logs.String(), "EJBCA SOAP response")
	assert.Contains(t, logs.String(), "op=getProfile")
	assert.Contains(t, logs.String(), "status=200")
	assert.NotContains(t, logs.String(), encoded)
}

func TestProfile_Problems(t *testing.T) {
	c, _ := server(t, http.StatusOK, []byte(getProfileResponse("!!")))
	_, err := c.Profile(context.Background(), 1, "eep")
	require.ErrorIs(t, err, soap.ErrUnknown)

	c, _ = server(t, http.StatusInternalServerError, fixture(t, "fault-AuthorizationDeniedException.xml"))
	_, err = c.Profile(context.Background(), 1, "eep")
	require.ErrorIs(t, err, soap.ErrAuthorizationDenied)
}
