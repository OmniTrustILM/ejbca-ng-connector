---
sidebar_position: 2
---

# Deployment

The connector is one stateless container. It needs no database, so several replicas can run side by
side.

Image: `hub.omnitrustregistry.com/ilm/ejbca-ng-connector`, listening on port 8080, running as uid
65532 on a read-only root filesystem.

## Enrollment password key

The connector derives the enrollment password of each request for an EJBCA end entity from
`EJBCA_ENROLLMENT_PASSWORD_KEY` and does not start without it. Create it once as a Secret and keep
it: every replica needs the same value, and a request waiting for approval in EJBCA is finished
with a password derived from it.

```bash
kubectl -n ilm create secret generic ejbca-ng-connector-enrollment-password \
  --from-literal=enrollment-password-key="$(openssl rand -base64 32)"
```

## With the ILM operator (recommended)

The ILM operator renders the Deployment, Service and ServiceAccount from one `Connector` resource
and registers the connector with ILM Core once it runs.

1. Copy `deploy/operator/ejbca-ng-connector.connector.yaml` from the repository and replace its
   placeholders: the namespace, the image tag, the enrollment password Secret and the Core API URL.
2. Apply it and wait for the resource to report `Running`:

   ```bash
   kubectl apply -f ejbca-ng-connector.connector.yaml
   kubectl -n <NAMESPACE> get connector ejbca-ng-connector
   ```

3. An administrator approves the registered connector in ILM before an authority can use it.

The operator does not deregister the connector when the resource is deleted; remove the
registration in ILM by hand.

## With Helm

The chart is published to `oci://hub.omnitrustregistry.com/ilm-helm/ejbca-ng-connector`.

```bash
helm install --namespace ilm --version <CHART_VERSION> \
  --set enrollmentPasswordKey.existingSecret=ejbca-ng-connector-enrollment-password \
  ejbca-ng-connector oci://hub.omnitrustregistry.com/ilm-helm/ejbca-ng-connector
helm test --namespace ilm ejbca-ng-connector
```

The chart does not register the connector. Add it in ILM as a connector with the URL of its Service
and authentication type none, for the release above
`http://ejbca-ng-connector.ilm.svc.cluster.local:8080`.

`deploy/charts/ejbca-ng-connector/README.md` in the repository lists every chart value.

## Configuration reference

The connector reads its configuration from the environment. Empty variables take the default.

| Variable | Default | Chart value | Meaning |
|---|---|---|---|
| `PORT` | `8080` | `service.port` | Port the connector listens on. Keep it equal to the Service port. |
| `LOG_LEVEL` | `INFO` | `config.logLevel` | `DEBUG`, `INFO`, `WARN` or `ERROR`; another value falls back to `INFO`. |
| `EJBCA_ENROLLMENT_PASSWORD_KEY` | required | `enrollmentPasswordKey.existingSecret` | Key from which end entity enrollment passwords are derived. Read from a Secret. |
| `EJBCA_HTTP_TIMEOUT` | `30s` | `config.ejbcaHttpTimeout` | How long one call to EJBCA may run, as a duration with a unit. Keep it below the Core connector response timeout, 35s by default. The connector's HTTP write deadline is five times this value plus 10s, at most 24h, so an issue or renewal still answers when each of its EJBCA calls takes this long. |
| `EJBCA_SEARCH_PAGE_SIZE` | `100` | `config.ejbcaSearchPageSize` | Certificates per EJBCA search request. EJBCA serves at most its maximum query count (500 by default); a larger value makes the discovery read at that size. |
| `TRUSTED_CERTIFICATES` | unset | `trusted.certificates` | Additional CA certificates, PEM-encoded and concatenated, trusted for outbound TLS to every EJBCA. Read from a Secret, key `ca.crt`. |
| `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` | unset | `httpProxy`, `httpsProxy`, `noProxy` | Outbound proxy, honored by the Go HTTP transport. The proxy URL must start with `http://` or `socks5://`: calls to EJBCA through an `https://` proxy are refused, because the proxy would receive the client certificate. |
| `OTEL_SERVICE_NAME` | `ejbca-ng-connector` | `otel.serviceName` | OpenTelemetry service name of logs and traces. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | unset | `otel.exporterOtlpEndpoint` | OTLP collector base URL; traces are exported when it or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` is set. |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | unset | `additionalEnv` | Full OTLP URL for traces, used as is. |
| `OTEL_EXPORTER_OTLP_HEADERS` | unset | `additionalEnv` | Headers for every OTLP export, as comma-separated `key=value` pairs. Read from a Secret you create. |
| `OTEL_EXPORTER_OTLP_TRACES_HEADERS` | unset | `additionalEnv` | Headers for trace exports only. Read from a Secret you create. |
| `TRACING_SAMPLING_PROBABILITY` | `1.0` | `tracing.samplingProbability` | Trace sampling ratio from 0 to 1. |

## Upgrade notes

Version 2.0 does not upgrade a 1.x connector in place: it is a rewrite that keeps no database and
needs ILM 2.21 or a later 2.x release. Deploy 2.0 next to 1.x, create the authorities, RA profiles and
discoveries again against it, then remove 1.x.

From 2.0 on, the connector keeps no state, so an upgrade needs no migration; the pods are replaced
by a rolling update. When a pod stops, it finishes the requests it is serving for up to 30
seconds, then flushes traces for up to 5; the chart and the operator manifest allow 40 seconds.

## What a chart cannot do

- It does not register the connector in ILM; register it by hand, or use the operator.
- It does not create the enrollment password key Secret.
- It does not restart the pods when a referenced Secret changes; restart them with
  `kubectl -n ilm rollout restart deployment/ejbca-ng-connector`.
