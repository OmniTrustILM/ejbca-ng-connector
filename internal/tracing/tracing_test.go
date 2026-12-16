package tracing

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/config"
)

// discardLogger is a *slog.Logger for tests that don't care about this
// package's own DEBUG/WARN output, keeping test output clean.
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// The shutdown must succeed with nothing to flush.
func TestSetupWithoutExporterSucceeds(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	shutdown, err := Setup(context.Background(), config.Config{OTelServiceName: "test", TracingSamplingProbability: 0.5}, logger)
	if err != nil {
		t.Fatalf("Setup without exporter: %v", err)
	}
	if shutdown == nil {
		t.Fatal("Setup returned a nil shutdown func")
	}
	if err := shutdown(context.Background()); err != nil {
		t.Errorf("shutdown: %v", err)
	}

	// The only observable difference between "not configured" and "configured
	// but broken" is this troubleshooting line; assert on it so a future
	// change that silently starts attaching an exporter without an endpoint
	// is caught.
	if !strings.Contains(buf.String(), `"exporter":"none"`) {
		t.Errorf("expected exporter=none in the log output, got: %s", buf.String())
	}
}

// TestSetupShutdownIsIdempotent proves the returned shutdown function is
// safe to call more than once, as main.go's deferred call and any explicit
// caller-triggered shutdown both may.
func TestSetupShutdownIsIdempotent(t *testing.T) {
	shutdown, err := Setup(context.Background(), config.Config{OTelServiceName: "test", TracingSamplingProbability: 1.0}, discardLogger())
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}

	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("first shutdown: %v", err)
	}
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("second shutdown: %v", err)
	}
}

// TestSetupWithEndpointAttachesExporter proves that a syntactically valid
// OTEL_EXPORTER_OTLP_ENDPOINT causes Setup to build and attach an OTLP HTTP
// exporter. otlptracehttp.New does not dial the collector, so this must
// succeed even though the endpoint below is unreachable; the "exporter":
// "otlp" troubleshooting line is the only externally observable signal that
// the batcher was actually attached (the provider does not expose it).
func TestSetupWithEndpointAttachesExporter(t *testing.T) {
	const endpoint = "http://127.0.0.1:1/otel"
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint)

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	shutdown, err := Setup(context.Background(), config.Config{
		OTelServiceName: "test", OTLPEndpoint: endpoint, TracingSamplingProbability: 1.0,
	}, logger)
	if err != nil {
		t.Fatalf("Setup with a valid endpoint: %v", err)
	}
	t.Cleanup(func() { _ = shutdown(context.Background()) })

	out := buf.String()
	if !strings.Contains(out, `"exporter":"otlp"`) {
		t.Errorf("expected exporter=otlp in the log output, got: %s", out)
	}
	if !strings.Contains(out, endpoint) {
		t.Errorf("expected the sanitized endpoint to appear in the log, got: %s", out)
	}
}

// The gate must not rest on cfg.OTLPEndpoint alone.
func TestSetupWithOnlyTracesEndpointAttachesExporter(t *testing.T) {
	const endpoint = "http://127.0.0.1:1/otel"
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", endpoint)

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	shutdown, err := Setup(context.Background(), config.Config{
		OTelServiceName: "test", TracingSamplingProbability: 1.0,
	}, logger)
	if err != nil {
		t.Fatalf("Setup with only OTEL_EXPORTER_OTLP_TRACES_ENDPOINT set: %v", err)
	}
	t.Cleanup(func() { _ = shutdown(context.Background()) })

	out := buf.String()
	if !strings.Contains(out, `"exporter":"otlp"`) {
		t.Errorf("expected exporter=otlp in the log output when only the traces-specific endpoint is set, got: %s", out)
	}
	if !strings.Contains(out, endpoint) {
		t.Errorf("expected the sanitized traces endpoint to appear in the log, got: %s", out)
	}
}

// TestSetupSamplerReflectsConfiguredRatio proves the tracer provider Setup
// installs actually applies cfg.TracingSamplingProbability, using the two
// boundary values for which go.opentelemetry.io/otel/sdk/trace.
// TraceIDRatioBased is documented as deterministic (fraction <= 0 never
// samples, fraction >= 1 always samples) so the assertion carries no
// statistical flakiness. Each case starts a root span (no inbound
// traceparent) so the ratio sampler itself decides, undelegated.
func TestSetupSamplerReflectsConfiguredRatio(t *testing.T) {
	tests := []struct {
		name        string
		probability float64
		wantSampled bool
	}{
		{name: "zero probability never samples", probability: 0, wantSampled: false},
		{name: "probability of one always samples", probability: 1, wantSampled: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			shutdown, err := Setup(context.Background(), config.Config{
				OTelServiceName: "test", TracingSamplingProbability: tt.probability,
			}, discardLogger())
			if err != nil {
				t.Fatalf("Setup: %v", err)
			}
			t.Cleanup(func() { _ = shutdown(context.Background()) })

			_, span := otel.Tracer("tracing_test").Start(context.Background(), "root-span")
			defer span.End()

			if got := span.SpanContext().IsSampled(); got != tt.wantSampled {
				t.Errorf("probability %v: span sampled = %v, want %v", tt.probability, got, tt.wantSampled)
			}
		})
	}
}

// The endpoint carries userinfo credentials; a control character makes
// url.Parse reject it, as otlptracehttp.New's own parsing would.
func TestSetupNeverLogsRawEndpointOnUnparseableURL(t *testing.T) {
	const badEndpoint = "https://\x7fuser:supersecret@collector:4318"
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", badEndpoint)

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	shutdown, err := Setup(context.Background(), config.Config{
		OTelServiceName: "test", OTLPEndpoint: badEndpoint, TracingSamplingProbability: 1.0,
	}, logger)
	if err != nil {
		t.Fatalf("Setup with an unparseable endpoint must not fail startup: %v", err)
	}
	t.Cleanup(func() { _ = shutdown(context.Background()) })

	out := buf.String()
	if strings.Contains(out, `"exporter":"otlp"`) {
		t.Errorf("exporter must not be attached for an unparseable endpoint, got: %s", out)
	}
	if !strings.Contains(out, `"level":"WARN"`) {
		t.Errorf("expected a WARN line about the invalid endpoint, got: %s", out)
	}
	for _, leak := range []string{"user", "supersecret", badEndpoint} {
		if strings.Contains(out, leak) {
			t.Errorf("log output leaked %q: %s", leak, out)
		}
	}
}

// TestSetupSkipsExporterOnMalformedHeaders proves a malformed
// OTEL_EXPORTER_OTLP_HEADERS entry (here, one with no "=") also disables the
// exporter rather than reaching otlptracehttp.New, whose own parse-error
// path would log the raw header entry via OpenTelemetry's global logger.
func TestSetupSkipsExporterOnMalformedHeaders(t *testing.T) {
	const endpoint = "http://127.0.0.1:1/otel"
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint)
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "not-a-valid-header-entry")

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	shutdown, err := Setup(context.Background(), config.Config{
		OTelServiceName: "test", OTLPEndpoint: endpoint, TracingSamplingProbability: 1.0,
	}, logger)
	if err != nil {
		t.Fatalf("Setup with malformed headers must not fail startup: %v", err)
	}
	t.Cleanup(func() { _ = shutdown(context.Background()) })

	out := buf.String()
	if strings.Contains(out, `"exporter":"otlp"`) {
		t.Errorf("exporter must not be attached when a header entry is malformed, got: %s", out)
	}
	if !strings.Contains(out, `"level":"WARN"`) {
		t.Errorf("expected a WARN line about malformed headers, got: %s", out)
	}
}

// TestSetupSkipsExporterOnHeaderWithInvalidPercentEncoding proves a header
// value whose percent-encoding cannot be decoded — the same failure mode
// that makes the OTel SDK's own header parser log the raw, credential-bearing
// value via its global logger — also disables the exporter and never
// reaches the log output, exercising the
// headersParseCleanly/url.PathUnescape branch that the "no equals" case in
// TestSetupSkipsExporterOnMalformedHeaders does not.
func TestSetupSkipsExporterOnHeaderWithInvalidPercentEncoding(t *testing.T) {
	const endpoint = "http://127.0.0.1:1/otel"
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint)
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "authorization=Bearer%ZZsecrettoken")

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	shutdown, err := Setup(context.Background(), config.Config{
		OTelServiceName: "test", OTLPEndpoint: endpoint, TracingSamplingProbability: 1.0,
	}, logger)
	if err != nil {
		t.Fatalf("Setup with an invalid header percent-encoding must not fail startup: %v", err)
	}
	t.Cleanup(func() { _ = shutdown(context.Background()) })

	out := buf.String()
	if strings.Contains(out, `"exporter":"otlp"`) {
		t.Errorf("exporter must not be attached when a header value's percent-encoding is invalid, got: %s", out)
	}
	if !strings.Contains(out, `"level":"WARN"`) {
		t.Errorf("expected a WARN line about malformed headers, got: %s", out)
	}
	for _, leak := range []string{"secrettoken", "Bearer%ZZsecrettoken"} {
		if strings.Contains(out, leak) {
			t.Errorf("log output leaked %q: %s", leak, out)
		}
	}
}

// TestSetupInstallsTraceContextOnlyPropagator proves Setup installs the W3C
// traceparent propagator (so an inbound trace is continued and outbound
// outbound calls carry traceparent) but deliberately never installs
// baggage propagation: caller-supplied baggage must not reach outbound or
// telemetry.
func TestSetupInstallsTraceContextOnlyPropagator(t *testing.T) {
	shutdown, err := Setup(context.Background(), config.Config{OTelServiceName: "test", TracingSamplingProbability: 1.0}, discardLogger())
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	t.Cleanup(func() { _ = shutdown(context.Background()) })

	fields := otel.GetTextMapPropagator().Fields()
	var hasTraceparent, hasBaggage bool
	for _, f := range fields {
		switch f {
		case "traceparent":
			hasTraceparent = true
		case "baggage":
			hasBaggage = true
		}
	}
	if !hasTraceparent {
		t.Error("traceparent propagation missing")
	}
	if hasBaggage {
		t.Error("baggage propagation must be disabled")
	}
}

// A semconv schema mismatch with the pinned SDK would drop the default
// attributes (telemetry.sdk.*).
func TestNewResourcePreservesDefaultAttributes(t *testing.T) {
	res, err := newResource("ejbca-ng-connector-test", discardLogger())
	if err != nil {
		t.Fatalf("newResource: %v", err)
	}

	var hasServiceName, hasTelemetrySDK bool
	for _, kv := range res.Attributes() {
		if kv.Key == semconv.ServiceNameKey && kv.Value.AsString() == "ejbca-ng-connector-test" {
			hasServiceName = true
		}
		if strings.HasPrefix(string(kv.Key), "telemetry.sdk.") {
			hasTelemetrySDK = true
		}
	}
	if !hasServiceName {
		t.Error("resource missing service.name=ejbca-ng-connector-test")
	}
	if !hasTelemetrySDK {
		t.Error("resource missing telemetry.sdk.* attributes; resource.Merge likely failed (schema URL conflict) and fell back to a service-name-only resource")
	}
}
