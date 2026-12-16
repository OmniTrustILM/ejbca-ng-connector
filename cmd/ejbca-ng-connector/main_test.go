package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/config"
)

func testServer(t *testing.T) http.Handler {
	t.Helper()
	h, err := newServer(config.Config{Port: 8080, EnrollmentPasswordKey: "k"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)
	return h
}

func get(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestServer_InfoWithoutCredentials(t *testing.T) {
	rec := get(t, testServer(t), "/v2/info")
	require.Equal(t, http.StatusOK, rec.Code)

	var info struct {
		Connector struct {
			ID string `json:"id"`
		} `json:"connector"`
		Interfaces []struct {
			Code    string `json:"code"`
			Version string `json:"version"`
		} `json:"interfaces"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &info))
	assert.Equal(t, "ejbca-ng-connector", info.Connector.ID)
	var got []string
	for _, i := range info.Interfaces {
		got = append(got, i.Code+"/"+i.Version)
	}
	assert.Contains(t, got, "authority/v3")
	assert.Contains(t, got, "discovery/v2")
}

// features returns the features /v2/info lists for the interface code.
func features(t *testing.T, code string) []string {
	t.Helper()
	rec := get(t, testServer(t), "/v2/info")
	require.Equal(t, http.StatusOK, rec.Code)

	var info struct {
		Interfaces []struct {
			Code     string   `json:"code"`
			Features []string `json:"features"`
		} `json:"interfaces"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &info))
	for _, i := range info.Interfaces {
		if i.Code == code {
			return i.Features
		}
	}
	t.Fatalf("no %s interface", code)
	return nil
}

func TestServer_AuthorityFeatures(t *testing.T) {
	assert.Equal(t, []string{"stateless", "certificateRequestStructured", "certificateIdentityOverride",
		"certificateRegistration", "certificateStatusPolling"}, features(t, "authority"))
}

func TestServer_DiscoveryFeatures(t *testing.T) {
	assert.Equal(t, []string{"stateless", "discoveryIncremental", "discoveryStopResume"}, features(t, "discovery"))
}

func TestServer_NoV1Info(t *testing.T) {
	assert.Equal(t, http.StatusNotFound, get(t, testServer(t), "/v1").Code)
}

func TestServer_HealthLiveness(t *testing.T) {
	assert.Equal(t, http.StatusOK, get(t, testServer(t), "/v2/health/liveness").Code)
}

func TestServer_UnknownPath404(t *testing.T) {
	assert.Equal(t, http.StatusNotFound, get(t, testServer(t), "/nope").Code)
}

func TestParseLevel(t *testing.T) {
	cases := map[string]slog.Level{
		"DEBUG": slog.LevelDebug, " warn ": slog.LevelWarn, "WARNING": slog.LevelWarn,
		"error": slog.LevelError, "": slog.LevelInfo, "bogus": slog.LevelInfo,
	}
	for in, want := range cases {
		assert.Equal(t, want, parseLevel(in), in)
	}
}

func TestNewServer_ToleratesBundleWithoutCertificates(t *testing.T) {
	// A bundle with no certificate is tolerated, so the server still builds.
	t.Setenv("TRUSTED_CERTIFICATES", "not a pem bundle")
	_, err := newServer(config.Config{Port: 8080, EnrollmentPasswordKey: "k"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)
}

func TestServer_ConnectionCheckIsWired(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v3/authorityProvider/authorities", strings.NewReader(`[]`))
	req.Header.Set("Content-Type", "application/json")
	testServer(t).ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "data_ejbcaUrl")
}

func TestServer_AttributeRoutes(t *testing.T) {
	h := testServer(t)
	post := func(path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		h.ServeHTTP(rec, req)
		return rec
	}
	count := func(rec *httptest.ResponseRecorder) int {
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var defs []json.RawMessage
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &defs))
		return len(defs)
	}

	assert.Equal(t, 3, count(get(t, h, "/v3/authorityProvider/authorities/attributes")))
	assert.Equal(t, 7, count(post("/v3/authorityProvider/authorities/raProfile/attributes", `[]`)))
	// The issue and request attribute schemas come from the end entity
	// profile: without an RA profile the provider refuses, so the routes are
	// wired.
	for _, op := range []string{"issue", "request", "register"} {
		rec := post("/v3/authorityProvider/certificates/"+op+"/attributes", `{"authorityAttributes":[],"raProfileAttributes":[]}`)
		assert.Equal(t, http.StatusBadRequest, rec.Code, op)
		assert.Contains(t, rec.Body.String(), "data_endEntityProfile", op)
	}

	rec := get(t, h, "/v2/attributes")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "data_endEntityProfile")

	// A callback for another interface is refused by the provider, so the
	// route is wired.
	rec = post("/v2/attributes/callback", `{"connectorInterface":"discovery","interfaceVersion":"v2",`+
		`"attributeUuid":"2c0cde78-96e5-47ac-9126-576846c1d518","attributeName":"data_endEntityProfile",`+
		`"contextAttributes":[],"currentAttributes":[]}`)
	assert.Equal(t, http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "VALIDATION_FAILED")
}

func TestServer_CertificateTypesRoute(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v3/authorityProvider/authorities/certificateTypes",
		strings.NewReader(`{"authorityAttributes":[]}`))
	req.Header.Set("Content-Type", "application/json")
	testServer(t).ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "data_ejbcaUrl")
}

func TestWriteTimeout(t *testing.T) {
	assert.Equal(t, 160*time.Second, writeTimeout(config.Config{HTTPTimeout: 30 * time.Second}),
		"five EJBCA calls of 30 s and the time to answer")
	assert.Equal(t, 15*time.Second, writeTimeout(config.Config{HTTPTimeout: time.Second}))
	assert.Equal(t, 24*time.Hour, writeTimeout(config.Config{HTTPTimeout: math.MaxInt64}), "capped, no overflow")
}
