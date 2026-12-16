package rest_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/rest"
)

func testCertDER(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "alice"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

func finalizeServer(t *testing.T, status int, body string, got *[]byte) *rest.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/base/v1/certificate/1234/finalize", r.URL.Path)
		*got, _ = io.ReadAll(r.Body)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return rest.New(srv.Client(), srv.URL+"/base")
}

func TestFinalize_Issued(t *testing.T) {
	der := testCertDER(t)
	for _, status := range []int{http.StatusCreated, http.StatusOK} {
		var got []byte
		c := finalizeServer(t, status, `{"certificate":"`+base64.StdEncoding.EncodeToString(der)+`","serial_number":"01","response_format":"DER"}`, &got)

		out, pending, err := c.Finalize(context.Background(), 1234, "S3cret-pass")
		require.NoError(t, err)
		assert.False(t, pending)
		assert.Equal(t, der, out)
		assert.JSONEq(t, `{"password":"S3cret-pass","response_format":"DER"}`, string(got))
	}
}

func TestFinalize_CVC(t *testing.T) {
	der, err := os.ReadFile("../../cvc/testdata/terminal-00001.cvc-der")
	require.NoError(t, err)
	var got []byte
	c := finalizeServer(t, http.StatusCreated, `{"certificate":"`+base64.StdEncoding.EncodeToString(der)+`","serial_number":"00001","response_format":"DER"}`, &got)

	out, pending, err := c.Finalize(context.Background(), 1234, "pw")
	require.NoError(t, err)
	assert.False(t, pending)
	assert.Equal(t, der, out)
}

func TestFinalize_Pending(t *testing.T) {
	var got []byte
	c := finalizeServer(t, http.StatusAccepted, `{"status_code":202,"info_message":"Request with Id '1234' is still waiting for approval"}`, &got)

	out, pending, err := c.Finalize(context.Background(), 1234, "pw")
	require.NoError(t, err)
	assert.True(t, pending)
	assert.Nil(t, out)
}

func TestFinalize_Errors(t *testing.T) {
	cvcRequest, err := os.ReadFile("../../cvc/testdata/request-00001.cvreq")
	require.NoError(t, err)
	for name, status := range map[string]int{"bad request": http.StatusBadRequest, "not found": http.StatusNotFound, "server error": http.StatusInternalServerError} {
		t.Run(name, func(t *testing.T) {
			var got []byte
			c := finalizeServer(t, status, `{"error_code":400,"error_message":"Request with Id '1234' has been rejected"}`, &got)
			_, pending, err := c.Finalize(context.Background(), 1234, "pw")
			var se *rest.StatusError
			require.ErrorAs(t, err, &se)
			assert.Equal(t, status, se.Status)
			assert.False(t, pending)
		})
	}

	for name, body := range map[string]string{
		"not json":          `garbage`,
		"no certificate":    `{}`,
		"not base64":        `{"certificate":"!!!"}`,
		"not a certificate": `{"certificate":"` + base64.StdEncoding.EncodeToString([]byte("not der")) + `"}`,
		"CVC request":       `{"certificate":"` + base64.StdEncoding.EncodeToString(cvcRequest) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			var got []byte
			c := finalizeServer(t, http.StatusCreated, body, &got)
			_, _, err := c.Finalize(context.Background(), 1234, "pw")
			require.ErrorIs(t, err, rest.ErrMalformedResponse)
		})
	}
}

// TestFinalize_OtherSuccessStatus: only 201, 200 with a certificate and 202
// are answers; any other 2xx is malformed.
func TestFinalize_OtherSuccessStatus(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"no content":               {http.StatusNoContent, ""},
		"non-authoritative":        {http.StatusNonAuthoritativeInfo, `{}`},
		"ok without a certificate": {http.StatusOK, `{"status_code":200}`},
	} {
		t.Run(name, func(t *testing.T) {
			var got []byte
			c := finalizeServer(t, tc.status, tc.body, &got)
			out, pending, err := c.Finalize(context.Background(), 1234, "pw")
			require.ErrorIs(t, err, rest.ErrMalformedResponse)
			assert.False(t, pending)
			assert.Nil(t, out)
		})
	}
}

// TestFinalize_ServiceDisabled recognises the page EJBCA answers when the
// protocol is disabled in its System Configuration.
func TestFinalize_ServiceDisabled(t *testing.T) {
	disabled, err := os.ReadFile("testdata/finalize-disabled-response.html")
	require.NoError(t, err)
	for name, tc := range map[string]struct {
		status   int
		body     string
		disabled bool
	}{
		"disabled":       {http.StatusForbidden, string(disabled), true},
		"not authorized": {http.StatusForbidden, `{"error_code":403,"error_message":"Not authorized to resource /ca/1/."}`, false},
		"other status":   {http.StatusBadRequest, string(disabled), false},
	} {
		t.Run(name, func(t *testing.T) {
			var got []byte
			c := finalizeServer(t, tc.status, tc.body, &got)
			_, _, err := c.Finalize(context.Background(), 1234, "pw")
			var se *rest.StatusError
			require.ErrorAs(t, err, &se)
			assert.Equal(t, tc.disabled, se.ServiceDisabled)
			assert.NotContains(t, err.Error(), "This service")
		})
	}
}

// TestFinalize_Refusal tells EJBCA's refusals of the end entity from each other
// and from other answers with the same text or status.
func TestFinalize_Refusal(t *testing.T) {
	message := func(text string) string { return `{"error_code":403,"error_message":"` + text + `"}` }
	for name, tc := range map[string]struct {
		status  int
		body    string
		refusal rest.Refusal
	}{
		"password":          {http.StatusForbidden, message("Wrong username or password"), rest.RefusalPassword},
		"password, older":   {http.StatusForbidden, message("Got request for user with invalid password: alice."), rest.RefusalPassword},
		"status":            {http.StatusForbidden, message("Got request with status INITIALIZED (20). Status NEW, FAILED or INPROCESS required: alice."), rest.RefusalStatus},
		"finalized":         {http.StatusBadRequest, message("Enrollment with Id '1234' has already been finalized"), rest.RefusalFinalized},
		"not authorized":    {http.StatusForbidden, message("Not authorized to resource /ca/1/."), rest.RefusalOther},
		"text not at start": {http.StatusForbidden, message("Login: Wrong username or password"), rest.RefusalOther},
		"other status":      {http.StatusBadRequest, message("Wrong username or password"), rest.RefusalOther},
		"proxy page":        {http.StatusForbidden, "<html><body>Wrong username or password</body></html>", rest.RefusalOther},
		"proxy JSON":        {http.StatusForbidden, `{"message":"Wrong username or password"}`, rest.RefusalOther},
	} {
		t.Run(name, func(t *testing.T) {
			var got []byte
			c := finalizeServer(t, tc.status, tc.body, &got)
			_, _, err := c.Finalize(context.Background(), 1234, "pw")
			var se *rest.StatusError
			require.ErrorAs(t, err, &se)
			assert.Equal(t, tc.refusal, se.Refusal)
			assert.NotContains(t, err.Error(), "alice")
		})
	}
}

func TestFinalize_PasswordScrubbed(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	var got []byte
	c := finalizeServer(t, http.StatusAccepted, `{"status_code":202}`, &got)
	_, _, err := c.Finalize(context.Background(), 1234, "S3cret-pass")
	require.NoError(t, err)

	assert.Contains(t, string(got), "S3cret-pass")
	assert.Contains(t, logs.String(), "response_format")
	assert.NotContains(t, logs.String(), "S3cret-pass")
}
