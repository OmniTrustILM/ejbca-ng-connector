package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setRequired(t *testing.T) {
	t.Helper()
	t.Setenv("EJBCA_ENROLLMENT_PASSWORD_KEY", "secret-key")
}

func TestLoad_Defaults(t *testing.T) {
	setRequired(t)
	cfg, err := Load()
	require.NoError(t, err)
	assert.Equal(t, 8080, cfg.Port)
	assert.Equal(t, 30*time.Second, cfg.HTTPTimeout)
	assert.Equal(t, 100, cfg.SearchPageSize)
	assert.Equal(t, "secret-key", cfg.EnrollmentPasswordKey)
	assert.Equal(t, "INFO", cfg.LogLevel)
	assert.Equal(t, "ejbca-ng-connector", cfg.OTelServiceName)
	assert.InDelta(t, 1.0, cfg.TracingSamplingProbability, 0)
}

func TestLoad_RequiresEnrollmentPasswordKey(t *testing.T) {
	t.Setenv("EJBCA_ENROLLMENT_PASSWORD_KEY", "")
	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "EJBCA_ENROLLMENT_PASSWORD_KEY")
}

func TestLoad_RejectsBadValues(t *testing.T) {
	tests := []struct {
		name, key, value string
	}{
		{"timeout not a duration", "EJBCA_HTTP_TIMEOUT", "abc"},
		{"timeout not positive", "EJBCA_HTTP_TIMEOUT", "0s"},
		{"page size zero", "EJBCA_SEARCH_PAGE_SIZE", "0"},
		{"page size not a number", "EJBCA_SEARCH_PAGE_SIZE", "many"},
		{"port not a number", "PORT", "http"},
		{"port out of range", "PORT", "70000"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setRequired(t)
			t.Setenv(tc.key, tc.value)
			_, err := Load()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.key)
		})
	}
}

func TestLoad_ReadsOverrides(t *testing.T) {
	setRequired(t)
	t.Setenv("PORT", "9090")
	t.Setenv("EJBCA_HTTP_TIMEOUT", "1m")
	t.Setenv("EJBCA_SEARCH_PAGE_SIZE", "25")
	t.Setenv("LOG_LEVEL", "DEBUG")
	t.Setenv("OTEL_SERVICE_NAME", "custom")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4318")
	cfg, err := Load()
	require.NoError(t, err)
	assert.Equal(t, 9090, cfg.Port)
	assert.Equal(t, time.Minute, cfg.HTTPTimeout)
	assert.Equal(t, 25, cfg.SearchPageSize)
	assert.Equal(t, "DEBUG", cfg.LogLevel)
	assert.Equal(t, "custom", cfg.OTelServiceName)
	assert.Equal(t, "http://collector:4318", cfg.OTLPEndpoint)
}

func TestLoad_SamplingProbability(t *testing.T) {
	tests := []struct {
		raw  string
		want float64
		warn bool
	}{
		{"", 1, false},
		{"0.25", 0.25, false},
		{"abc", 1, true},
		{"-1", 0, true},
		{"5", 1, true},
	}
	for _, tc := range tests {
		t.Run(tc.raw, func(t *testing.T) {
			setRequired(t)
			t.Setenv("TRACING_SAMPLING_PROBABILITY", tc.raw)
			cfg, err := Load()
			require.NoError(t, err)
			assert.InDelta(t, tc.want, cfg.TracingSamplingProbability, 0)
			assert.Equal(t, tc.warn, len(cfg.Warnings) > 0)
		})
	}
}
