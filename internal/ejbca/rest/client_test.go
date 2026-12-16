package rest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/ejbca/rest"
)

type enrollRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (r enrollRequest) Secrets() []string { return []string{r.Password} }

func TestDo_JSONRoundTrip(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/base/v1/certificate/pkcs10enroll", r.URL.Path)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		assert.Equal(t, "application/json", r.Header.Get("Accept"))
		var in enrollRequest
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&in))
		assert.Equal(t, "alice", in.Username)
		_, _ = w.Write([]byte(`{"certificate":"MIIC","password":"echoed-S3cret"}`))
	}))
	defer srv.Close()

	c := rest.New(srv.Client(), srv.URL+"/base")
	var out struct{ Certificate string }
	err := c.Do(context.Background(), http.MethodPost, "/v1/certificate/pkcs10enroll",
		enrollRequest{Username: "alice", Password: "S3cret-pass"}, &out)
	require.NoError(t, err)
	assert.Equal(t, "MIIC", out.Certificate)
	assert.Contains(t, logs.String(), "alice")
	assert.NotContains(t, logs.String(), "S3cret-pass")
	assert.NotContains(t, logs.String(), "echoed-S3cret")
}

func TestDo_NoBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		assert.Empty(t, b)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	require.NoError(t, rest.New(srv.Client(), srv.URL).Do(context.Background(), http.MethodGet, "/v1/x", nil, nil))
}

func TestDo_ErrorStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error_code":404,"error_message":"End entity internal-alice not found"}`))
	}))
	defer srv.Close()

	err := rest.New(srv.Client(), srv.URL).Do(context.Background(), http.MethodGet, "/v1/x", nil, nil)
	var se *rest.StatusError
	require.ErrorAs(t, err, &se)
	assert.Equal(t, http.StatusNotFound, se.Status)
	assert.NotContains(t, err.Error(), "internal-alice")
}

func TestDo_UndecodableResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`not json`))
	}))
	defer srv.Close()
	var out struct{}
	err := rest.New(srv.Client(), srv.URL).Do(context.Background(), http.MethodGet, "/v1/x", nil, &out)
	require.ErrorIs(t, err, rest.ErrMalformedResponse)
}

func TestDo_RequestErrors(t *testing.T) {
	c := rest.New(http.DefaultClient, "http://bad host")
	require.Error(t, c.Do(context.Background(), http.MethodGet, "/v1/x", nil, nil))
	require.Error(t, c.Do(context.Background(), http.MethodPost, "/v1/x", make(chan int), nil))
}

// jsonWithPadding is a JSON object followed by whitespace up to size bytes.
func jsonWithPadding(size int) []byte {
	return append([]byte(`{}`), bytes.Repeat([]byte(" "), size-2)...)
}

func TestDo_ResponseTooLarge(t *testing.T) {
	for name, c := range map[string]struct {
		size   int
		status int
		want   error
	}{
		"one byte over":         {rest.MaxResponseBytes + 1, http.StatusOK, rest.ErrResponseTooLarge},
		"over before status":    {rest.MaxResponseBytes + 1, http.StatusInternalServerError, rest.ErrResponseTooLarge},
		"exactly the limit":     {rest.MaxResponseBytes, http.StatusOK, nil},
		"error status at limit": {rest.MaxResponseBytes, http.StatusInternalServerError, &rest.StatusError{Status: 500}},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(c.status)
				_, _ = w.Write(jsonWithPadding(c.size))
			}))
			defer srv.Close()
			var out struct{}
			err := rest.New(srv.Client(), srv.URL).Do(context.Background(), http.MethodGet, "/v1/x", nil, &out)
			if c.want == nil {
				require.NoError(t, err)
				return
			}
			var se *rest.StatusError
			if errors.As(c.want, &se) {
				require.ErrorAs(t, err, &se)
				assert.Equal(t, c.status, se.Status)
				return
			}
			require.ErrorIs(t, err, c.want)
		})
	}
}
