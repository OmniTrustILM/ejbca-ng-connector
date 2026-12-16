// Package tracing wires the OpenTelemetry SDK. The W3C TraceContext
// propagator and a sampling tracer provider are always installed, so the
// connector continues an inbound traceparent and mints a fresh trace when the
// caller sent none, with or without an exporter. Baggage is not propagated:
// caller-supplied baggage must not reach outbound calls or telemetry. An OTLP
// HTTP batch exporter is attached when OTEL_EXPORTER_OTLP_ENDPOINT or
// OTEL_EXPORTER_OTLP_TRACES_ENDPOINT is set; without either, spans are still
// sampled but not exported.
package tracing

import (
	"context"
	"log/slog"
	"net/url"
	"os"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	// semconv version must match the schema URL used internally by
	// resource.Default() in the pinned go.opentelemetry.io/otel/sdk version,
	// otherwise resource.Merge below always fails with ErrSchemaURLConflict
	// and every exported trace silently loses the default resource
	// attributes (telemetry.sdk.*, OTEL_RESOURCE_ATTRIBUTES, ...).
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/config"
)

// Setup installs the propagator and tracer provider the package doc describes
// and returns a shutdown function that flushes and stops the provider. Either
// endpoint variable alone turns the exporter on; the SDK resolves the
// destination from them with base-URL semantics (/v1/traces is appended).
// Malformed endpoint or header values skip the exporter rather than fail
// startup. Construction is lazy: the collector is first dialled on export, so
// an unreachable endpoint does not fail Setup. A nil logger means
// slog.Default().
func Setup(ctx context.Context, cfg config.Config, logger *slog.Logger) (shutdown func(context.Context) error, err error) {
	if logger == nil {
		logger = slog.Default()
	}

	otel.SetTextMapPropagator(propagation.TraceContext{})

	res, err := newResource(cfg.OTelServiceName, logger)
	if err != nil {
		return nil, err
	}

	opts := []sdktrace.TracerProviderOption{
		sdktrace.WithSampler(sdktrace.ParentBased(
			sdktrace.TraceIDRatioBased(cfg.TracingSamplingProbability),
		)),
		sdktrace.WithResource(res),
	}
	if cfg.OTLPEndpoint != "" || os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") != "" {
		// otlptracehttp.New reads the OTEL_EXPORTER_OTLP_* endpoint and header
		// variables itself and logs a malformed value raw, through the global
		// OpenTelemetry logger this package's redaction never reaches; the
		// helpers pre-check them so it is skipped instead. No WithEndpointURL:
		// it uses the path as is, while the SDK appends /v1/traces to a base
		// URL. cfg.OTLPEndpoint only gates the exporter and is logged sanitized.
		switch {
		case !endpointsParseCleanly(cfg.OTLPEndpoint, os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")):
			logger.WarnContext(ctx, "OTLP exporter endpoint is not a valid URL; trace export disabled")
		case !headersParseCleanly(os.Getenv("OTEL_EXPORTER_OTLP_HEADERS"), os.Getenv("OTEL_EXPORTER_OTLP_TRACES_HEADERS")):
			logger.WarnContext(ctx, "OTLP exporter headers are malformed; trace export disabled")
		default:
			// Log whichever variable supplied the endpoint, the base one first.
			loggedEndpoint := cfg.OTLPEndpoint
			if loggedEndpoint == "" {
				loggedEndpoint = os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
			}
			logger.DebugContext(ctx, "tracing configured", "exporter", "otlp", "endpoint", config.SanitizeURLForLog(loggedEndpoint))
			exporter, expErr := otlptracehttp.New(ctx)
			if expErr != nil {
				return nil, expErr
			}
			opts = append(opts, sdktrace.WithBatcher(exporter))
		}
	} else {
		logger.DebugContext(ctx, "tracing configured", "exporter", "none")
	}

	provider := sdktrace.NewTracerProvider(opts...)
	otel.SetTracerProvider(provider)

	return provider.Shutdown, nil
}

// endpointsParseCleanly reports whether every non-empty endpoint parses as a
// URL. It pre-checks the values otlptracehttp.New would log raw.
func endpointsParseCleanly(endpoints ...string) bool {
	for _, ep := range endpoints {
		// The SDK trims the value before url.Parse; a trailing newline from a
		// templated ConfigMap must not disable an exporter it would accept.
		ep = strings.TrimSpace(ep)
		if ep == "" {
			continue
		}
		if _, err := url.Parse(ep); err != nil {
			return false
		}
	}
	return true
}

// headersParseCleanly reports whether every non-empty header value is a
// comma-separated list of name=value entries with a non-empty name and a value
// url.PathUnescape accepts, the rules of the SDK's own parser.
func headersParseCleanly(headerEnvs ...string) bool {
	for _, raw := range headerEnvs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		for _, entry := range strings.Split(raw, ",") {
			name, value, found := strings.Cut(entry, "=")
			if !found {
				return false
			}
			if strings.TrimSpace(name) == "" {
				return false
			}
			if _, err := url.PathUnescape(value); err != nil {
				return false
			}
		}
	}
	return true
}

// newResource merges the SDK default resource with service.name; on a
// schema-URL conflict it falls back to service.name alone and logs a WARN, as
// exported traces then lose the default attributes.
func newResource(serviceName string, logger *slog.Logger) (*resource.Resource, error) {
	res, err := resource.Merge(
		resource.Default(),
		resource.NewWithAttributes(
			semconv.SchemaURL,
			semconv.ServiceName(serviceName),
		),
	)
	if err != nil {
		logger.Warn("resource schema conflict, using minimal resource")
		res = resource.NewWithAttributes(
			semconv.SchemaURL,
			semconv.ServiceName(serviceName),
		)
	}
	return res, nil
}
