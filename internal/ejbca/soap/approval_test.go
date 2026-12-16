package soap_test

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/soap"
)

func remainingResponse(n string) []byte {
	return []byte(`<soap:Envelope xmlns:soap="` + soapEnvNS + `"><soap:Body>` +
		`<ns2:getRemainingNumberOfApprovalsResponse xmlns:ns2="` + soap.Namespace + `"><return>` + n +
		`</return></ns2:getRemainingNumberOfApprovalsResponse></soap:Body></soap:Envelope>`)
}

func TestRemainingApprovals(t *testing.T) {
	t.Run("request", func(t *testing.T) {
		c, got := server(t, http.StatusOK, fixture(t, "getRemainingNumberOfApprovals-response.xml"))
		n, err := c.RemainingApprovals(context.Background(), 1234)
		require.NoError(t, err)
		assert.Equal(t, 2, n)
		op := parseRequest(t, *got)
		assert.Equal(t, "getRemainingNumberOfApprovals", op.XMLName.Local)
		require.Len(t, op.Args, 1)
		assert.Equal(t, "arg0", op.Args[0].XMLName.Local)
		assert.Equal(t, "1234", op.Args[0].Value)
	})

	for _, want := range []int{0, -1, -2} {
		t.Run(strconv.Itoa(want), func(t *testing.T) {
			c, _ := server(t, http.StatusOK, remainingResponse(strconv.Itoa(want)))
			n, err := c.RemainingApprovals(context.Background(), 1)
			require.NoError(t, err)
			assert.Equal(t, want, n)
		})
	}

	for name, body := range map[string][]byte{
		"no count":      []byte(strings.Replace(string(remainingResponse("0")), "<return>0</return>", "", 1)),
		"empty count":   remainingResponse(""),
		"invalid count": remainingResponse("none"),
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := server(t, http.StatusOK, body)
			_, err := c.RemainingApprovals(context.Background(), 1)
			require.ErrorIs(t, err, soap.ErrUnknown)
		})
	}

	t.Run("expired", func(t *testing.T) {
		c, _ := server(t, http.StatusInternalServerError, fixture(t, "fault-ApprovalRequestExpiredException.xml"))
		_, err := c.RemainingApprovals(context.Background(), 1)
		require.ErrorIs(t, err, soap.ErrApprovalExpired)
	})

	t.Run("unknown request", func(t *testing.T) {
		c, _ := server(t, http.StatusInternalServerError, fixture(t, "fault-ApprovalException.xml"))
		_, err := c.RemainingApprovals(context.Background(), 1)
		require.ErrorIs(t, err, soap.ErrApprovalExists)
	})
}

func TestRevocationStatus(t *testing.T) {
	t.Run("revoked", func(t *testing.T) {
		c, got := server(t, http.StatusOK, fixture(t, "checkRevokationStatus-response.xml"))
		st, err := c.RevocationStatus(context.Background(), "CN=Management CA,O=Acme", "7F3A0B")
		require.NoError(t, err)
		require.NotNil(t, st)
		assert.Equal(t, 1, st.Reason)
		op := parseRequest(t, *got)
		assert.Equal(t, "checkRevokationStatus", op.XMLName.Local)
		var args [][2]string
		for _, a := range op.Args {
			args = append(args, [2]string{a.XMLName.Local, a.Value})
		}
		assert.Equal(t, [][2]string{{"arg0", "CN=Management CA,O=Acme"}, {"arg1", "7F3A0B"}}, args)
	})

	t.Run("not revoked", func(t *testing.T) {
		body := strings.Replace(string(fixture(t, "checkRevokationStatus-response.xml")), "<reason>1</reason>", "<reason>-1</reason>", 1)
		c, _ := server(t, http.StatusOK, []byte(body))
		st, err := c.RevocationStatus(context.Background(), "CN=x", "01")
		require.NoError(t, err)
		assert.Equal(t, soap.NotRevoked, st.Reason)
	})

	for name, reason := range map[string]string{
		"no reason":      "",
		"empty reason":   "<reason></reason>",
		"invalid reason": "<reason>none</reason>",
	} {
		t.Run(name, func(t *testing.T) {
			body := strings.Replace(string(fixture(t, "checkRevokationStatus-response.xml")), "<reason>1</reason>", reason, 1)
			c, _ := server(t, http.StatusOK, []byte(body))
			_, err := c.RevocationStatus(context.Background(), "CN=x", "01")
			require.ErrorIs(t, err, soap.ErrUnknown)
		})
	}

	t.Run("unknown certificate", func(t *testing.T) {
		c, _ := server(t, http.StatusOK, fixture(t, "checkRevokationStatus-empty-response.xml"))
		st, err := c.RevocationStatus(context.Background(), "CN=x", "01")
		require.NoError(t, err)
		assert.Nil(t, st)
	})

	t.Run("fault", func(t *testing.T) {
		c, _ := server(t, http.StatusInternalServerError, fixture(t, "fault-AuthorizationDeniedException.xml"))
		_, err := c.RevocationStatus(context.Background(), "CN=x", "01")
		require.ErrorIs(t, err, soap.ErrAuthorizationDenied)
	})
}
