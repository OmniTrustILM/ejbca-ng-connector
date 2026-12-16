// Command ejbca-ng-connector is the entry point for the EJBCA Authority
// Provider v3 and Discovery Provider v2 connector.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	dmdl "github.com/OmniTrustILM/go-sdk/connector/model/discovery/v2"
	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"
	sdkdiscovery "github.com/OmniTrustILM/go-sdk/connector/provider/discovery/v2"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
	"github.com/OmniTrustILM/go-sdk/connector/shared/handlerbase"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/OmniTrustILM/ejbca-ng-connector/internal/config"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/discovery"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/provider"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/tlstrust"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/tracing"
	"github.com/OmniTrustILM/ejbca-ng-connector/internal/version"
)

const (
	connectorID          = "ejbca-ng-connector"
	connectorName        = "EJBCA Connector"
	connectorDescription = "ILM connector for EJBCA: Authority Provider v3 and Discovery Provider v2"

	tracingShutdownTimeout = 5 * time.Second

	// sequentialCalls is the most EJBCA calls one operation makes one after
	// another: a renewal identifies the end entity, reads its profile, finds
	// it, writes it and enrolls.
	sequentialCalls = 5
	// answerMargin is the time left to write the answer after the last call.
	answerMargin = 10 * time.Second
	// maxWriteTimeout caps the write deadline, so a very long EJBCA_HTTP_TIMEOUT
	// cannot overflow it.
	maxWriteTimeout = 24 * time.Hour
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid configuration:", err)
		os.Exit(1)
	}

	logger := slog.New(shared.NewLogHandler(os.Stdout, &shared.LogHandlerOptions{
		Level:          parseLevel(cfg.LogLevel),
		ServiceName:    cfg.OTelServiceName,
		ServiceVersion: version.Version,
	}))
	slog.SetDefault(logger)

	for _, w := range cfg.Warnings {
		logger.Warn(w)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Tracing is observability, not issuance: a failed exporter must not stop
	// the connector from serving.
	shutdownTracing, err := tracing.Setup(ctx, cfg, logger)
	if err != nil {
		logger.Warn("tracing setup failed; continuing without trace export", "err", err)
		shutdownTracing = func(context.Context) error { return nil }
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), tracingShutdownTimeout)
		defer cancel()
		_ = shutdownTracing(shutdownCtx)
	}()

	conn, err := buildConnector(cfg, logger)
	if err != nil {
		logger.Error("connector wiring failed", "err", err)
		os.Exit(1)
	}

	logger.Info("starting "+connectorID, "version", version.Version, "commit", version.Commit, "port", cfg.Port)
	if err := conn.Run(ctx); err != nil {
		logger.Error("connector failed", "err", err)
		os.Exit(1)
	}
}

// newServer builds the connector's HTTP handler, for tests that exercise the
// served surface without binding a port.
func newServer(cfg config.Config, log *slog.Logger) (http.Handler, error) {
	conn, err := buildConnector(cfg, log)
	if err != nil {
		return nil, err
	}
	return conn.Handler(), nil
}

// buildConnector wires the providers into a shared.Connector so /v2/info
// lists both interfaces next to the common health and metrics routes.
func buildConnector(cfg config.Config, log *slog.Logger) (*shared.Connector, error) {
	trust, err := tlstrust.NewFromEnv(log)
	if err != nil {
		return nil, fmt.Errorf("load trusted certificates: %w", err)
	}
	authorityProvider := provider.New(trust, cfg)
	authorityHandler, err := authority.NewHandler(authorityProvider,
		authority.Base(handlerbase.WithFeatures(
			string(mdl.FEATUREFLAG_STATELESS),
			string(mdl.FEATUREFLAG_CERTIFICATE_REQUEST_STRUCTURED),
			string(mdl.FEATUREFLAG_CERTIFICATE_IDENTITY_OVERRIDE),
			string(mdl.FEATUREFLAG_CERTIFICATE_REGISTRATION),
			string(mdl.FEATUREFLAG_CERTIFICATE_STATUS_POLLING))),
		authority.WithAuthorityMetadata(authorityProvider),
		authority.WithAuthorityAttributes(authorityProvider),
		authority.WithRAProfileAttributes(authorityProvider),
		authority.WithIssueAttributes(authorityProvider),
		authority.WithRegisterAttributes(authorityProvider),
		authority.WithRequestAttributes(authorityProvider),
		authority.WithAttributeDefinitions(authorityProvider),
		authority.WithCertificateTypes(authorityProvider))
	if err != nil {
		return nil, err
	}
	discoveryHandler, err := sdkdiscovery.NewHandler(discovery.New(trust, cfg),
		sdkdiscovery.Base(handlerbase.WithFeatures(
			string(dmdl.FEATUREFLAG_STATELESS),
			string(dmdl.FEATUREFLAG_DISCOVERY_INCREMENTAL),
			string(dmdl.FEATUREFLAG_DISCOVERY_STOP_RESUME))))
	if err != nil {
		return nil, err
	}
	return shared.New(
		shared.WithAddr(fmt.Sprintf(":%d", cfg.Port)),
		shared.WithWriteTimeout(writeTimeout(cfg)),
		shared.WithLogger(log),
		shared.WithInfo(shared.Info{
			ID:          connectorID,
			Name:        connectorName,
			Description: connectorDescription,
			Version:     version.Version,
		}),
		shared.WithMetrics(shared.DefaultPrometheus(shared.BuildInfo{
			Version: version.Version,
			Commit:  version.Commit,
			Runtime: runtime.Version(),
		})),
		shared.WithMiddleware(func(next http.Handler) http.Handler {
			return otelhttp.NewHandler(next, connectorID)
		}),
		shared.Register(authorityHandler),
		shared.Register(discoveryHandler),
	)
}

// writeTimeout is the server's write deadline: long enough for an issue or a
// renewal whose EJBCA calls each take EJBCA_HTTP_TIMEOUT to still write its
// answer.
func writeTimeout(cfg config.Config) time.Duration {
	return min(sequentialCalls*min(cfg.HTTPTimeout, maxWriteTimeout)+answerMargin, maxWriteTimeout)
}

// parseLevel maps LOG_LEVEL to a slog.Level; anything unrecognized is INFO so
// a typo cannot stop the connector from serving.
func parseLevel(s string) slog.Level {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "DEBUG":
		return slog.LevelDebug
	case "WARN", "WARNING":
		return slog.LevelWarn
	case "ERROR":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
