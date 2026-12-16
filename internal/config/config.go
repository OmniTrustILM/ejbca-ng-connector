// Package config reads the connector's environment contract. Env names are the
// connector's deployment contract and must not change.
//
// Recognized variables (defaults shown):
//
//	PORT                          default 8080
//	LOG_LEVEL                     default INFO
//	TRUSTED_CERTIFICATES          unset (read by internal/tlstrust)
//	EJBCA_ENROLLMENT_PASSWORD_KEY required, secret: derives end entity enrollment passwords
//	EJBCA_HTTP_TIMEOUT            default 30s: how long one EJBCA call may run
//	EJBCA_SEARCH_PAGE_SIZE        default 100: page size of EJBCA certificate searches
//	OTEL_SERVICE_NAME             default ejbca-ng-connector
//	OTEL_EXPORTER_OTLP_ENDPOINT   unset
//	TRACING_SAMPLING_PROBABILITY  default 1.0
package config

import (
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	defaultPort            = 8080
	defaultLogLevel        = "INFO"
	defaultHTTPTimeout     = 30 * time.Second
	defaultSearchPageSize  = 100
	defaultOTelServiceName = "ejbca-ng-connector"
	defaultSampling        = 1.0
	maxPort                = 65535
)

// Config is the connector's resolved environment contract. Built by Load.
type Config struct {
	Port                       int
	LogLevel                   string
	EnrollmentPasswordKey      string // secret: never log
	HTTPTimeout                time.Duration
	SearchPageSize             int
	OTelServiceName            string
	OTLPEndpoint               string
	TracingSamplingProbability float64

	// Warnings collects notices about values Load fell back on; main logs each
	// at WARN once the logger exists.
	Warnings []string
}

// Load reads the configuration from the environment. A missing
// EJBCA_ENROLLMENT_PASSWORD_KEY or a malformed PORT, EJBCA_HTTP_TIMEOUT or
// EJBCA_SEARCH_PAGE_SIZE is an error naming the variable; the raw value is
// never echoed. A malformed TRACING_SAMPLING_PROBABILITY only falls back, with
// a warning, because tracing must not stop the connector from serving.
func Load() (Config, error) {
	cfg := Config{
		LogLevel:              getenvDefault("LOG_LEVEL", defaultLogLevel),
		EnrollmentPasswordKey: os.Getenv("EJBCA_ENROLLMENT_PASSWORD_KEY"),
		OTelServiceName:       getenvDefault("OTEL_SERVICE_NAME", defaultOTelServiceName),
		OTLPEndpoint:          os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"),
	}
	if cfg.EnrollmentPasswordKey == "" {
		return Config{}, errors.New("EJBCA_ENROLLMENT_PASSWORD_KEY is required")
	}

	var err error
	if cfg.Port, err = intFromEnv("PORT", defaultPort, maxPort); err != nil {
		return Config{}, err
	}
	if cfg.SearchPageSize, err = intFromEnv("EJBCA_SEARCH_PAGE_SIZE", defaultSearchPageSize, math.MaxInt32); err != nil {
		return Config{}, err
	}
	if cfg.HTTPTimeout, err = durationFromEnv("EJBCA_HTTP_TIMEOUT", defaultHTTPTimeout); err != nil {
		return Config{}, err
	}

	prob, warning := samplingProbability()
	cfg.TracingSamplingProbability = prob
	if warning != "" {
		cfg.Warnings = append(cfg.Warnings, warning)
	}
	return cfg, nil
}

func getenvDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// intFromEnv parses key as an integer in [1, maxValue], or returns def when
// the variable is unset or blank.
func intFromEnv(key string, def, maxValue int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > maxValue {
		return 0, fmt.Errorf("%s must be a whole number between 1 and %d", key, maxValue)
	}
	return n, nil
}

// durationFromEnv parses key as a positive duration with a unit, such as 30s
// or 1m, or returns def when the variable is unset or blank.
func durationFromEnv(key string, def time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration with a unit, such as 30s or 1m", key)
	}
	return d, nil
}

// samplingWarningFormat names only the applied value: the raw env value is
// operator input and is not echoed.
const samplingWarningFormat = "TRACING_SAMPLING_PROBABILITY is invalid or out of range; using %s"

// samplingProbability parses TRACING_SAMPLING_PROBABILITY, defaulting to 1.0
// and clamping to [0,1].
func samplingProbability() (float64, string) {
	v := os.Getenv("TRACING_SAMPLING_PROBABILITY")
	if v == "" {
		return defaultSampling, ""
	}
	p, err := strconv.ParseFloat(v, 64)
	switch {
	case err != nil || math.IsNaN(p):
		return defaultSampling, fmt.Sprintf(samplingWarningFormat, "1.0")
	case p < 0:
		return 0, fmt.Sprintf(samplingWarningFormat, "0.0")
	case p > 1:
		return 1, fmt.Sprintf(samplingWarningFormat, "1.0")
	}
	return p, ""
}
