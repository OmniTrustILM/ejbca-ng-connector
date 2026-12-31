---
sidebar_position: 2
---

# Deployment

The connector runs in Kubernetes as one container without a database. Deploy it with the ILM operator,
or with Helm if you do not use the operator.

The examples use the namespace `ilm` and connector version `2.0.0`. Replace them with your namespace
and the version you install.

## Before you start

- Check the [requirements](overview.md#requirements).
- Have `kubectl` access to the cluster, and Helm 3.8 or later for the Helm installation.
- Make sure the cluster can pull from `hub.omnitrustregistry.com` and reach your EJBCA over HTTPS.

## Create the enrollment password key {#enrollment-password-key}

The connector protects the EJBCA end entities it creates with passwords derived from a secret key. It
does not start without the key. Create it once, as a Kubernetes Secret. If the
namespace does not exist yet, create it first with `kubectl create namespace ilm`.

```bash
kubectl -n ilm create secret generic ejbca-ng-connector-enrollment-password \
  --from-literal=enrollment-password-key="$(openssl rand -base64 32)"
```

Back the key up and use the same one when you reinstall the connector. If it changes, requests that
are waiting for an approval in EJBCA at that time can no longer be finished and have to be submitted
again.

## Deploy with the ILM operator (recommended)

The operator deploys the connector and registers it in ILM. The operator itself must already be
[installed](https://docs.otilm.com/docs/certificate-key/installation-guide/deployment/deployment-operator/installation).

1. Download the example manifest:

   ```bash
   curl -fsSLO https://raw.githubusercontent.com/OmniTrustILM/ejbca-ng-connector/main/deploy/operator/ejbca-ng-connector.connector.yaml
   ```

2. Replace the placeholders in the file:

   | Placeholder | Value |
   |---|---|
   | `<NAMESPACE>` | `ilm` |
   | `<IMAGE_TAG>` | `2.0.0` |
   | `<ENROLLMENT_PASSWORD_SECRET_NAME>` | `ejbca-ng-connector-enrollment-password` |
   | `<ILM_CORE_API_URL>` | Address of the ILM Core API with the `/api` path, as the operator reaches it |

3. Apply the file and check that the connector reports `Running`:

   ```bash
   kubectl apply -f ejbca-ng-connector.connector.yaml
   kubectl -n ilm get connectors.otilm.com ejbca-ng-connector
   ```

4. In ILM, open **Connectors** and approve the connector `EJBCA-NG`.

All settings of the manifest are described in
[Connector](https://docs.otilm.com/docs/certificate-key/installation-guide/deployment/deployment-operator/custom-resources/connector).

If you delete the `Connector` resource later, remove the connector in ILM as well; the operator does
not do it.

## Deploy with Helm {#with-helm}

Replace `<CHART_VERSION>` with a chart version released after 2.0.0. The chart 2.0.0 ignores the values
`networkPolicy` and `registration` without a message.

1. Create the file `values.yaml` and keep it for later upgrades:

   ```yaml
   enrollmentPasswordKey:
     existingSecret: ejbca-ng-connector-enrollment-password
   ```

2. [Restrict the network access](#restrict-the-network-access) in the same file.

3. Install the chart:

   ```bash
   helm install ejbca-ng-connector \
     oci://hub.omnitrustregistry.com/ilm-helm/ejbca-ng-connector \
     --namespace ilm --version <CHART_VERSION> -f values.yaml
   ```

4. Check that the connector runs and answers:

   ```bash
   kubectl -n ilm rollout status deployment/ejbca-ng-connector
   helm test --namespace ilm ejbca-ng-connector
   ```

5. Register the connector in ILM, or let the [chart register it](#register-the-connector-with-the-chart). See
   [Register connectors](https://docs.otilm.com/docs/certificate-key/quick-start/certificate-management/register-connectors)
   for the procedure, and use the URL `http://ejbca-ng-connector.ilm.svc.cluster.local:8080` with
   authentication type none.

Other settings go into the same file. For example, to run two replicas and trust a private CA, add:

```yaml
replicaCount: 2
trusted:
  certificates: |
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----
```

The
[chart README](https://github.com/OmniTrustILM/ejbca-ng-connector/blob/main/deploy/charts/ejbca-ng-connector/README.md)
lists every value.

### Restrict the network access

The connector does not authenticate its callers, so admit only ILM Core. The network plugin of the
cluster must enforce NetworkPolicies. Add this to `values.yaml`. The example fits a platform that its Helm
chart installed in the same namespace:

```yaml
networkPolicy:
  enabled: true
  ingress:
    - podSelector:
        matchLabels:
          app.kubernetes.io/name: platform-core
    - podSelector:
        matchLabels:
          app.kubernetes.io/component: test-connection
```

The second entry admits the pod that `helm test` starts. If you leave out `ingress`, the policy admits all
pods in the namespace.

If the operator installed the platform, the label of ILM Core is `app.kubernetes.io/name: core`. Check the
labels of your Core pods with `kubectl -n ilm get pods --show-labels`.

If ILM Core or Prometheus runs in another namespace, name the namespace and the pods in one entry. An entry
with only a `namespaceSelector` admits every pod of that namespace:

```yaml
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: <NAMESPACE>
      podSelector:
        matchLabels:
          app.kubernetes.io/name: platform-core
```

### Register the connector with the chart

The chart can register the connector after each installation and upgrade, unless the number of replicas is
0. Add this to `values.yaml`:

```yaml
registration:
  platformUrl: http://core-service.ilm.svc.cluster.local:8080/api
  name: EJBCA-NG
```

`platformUrl` is the address of ILM Core with `/api` at the end. If the operator installed the platform, use
the service `core` instead of `core-service`.

1. Install the chart, or run `helm upgrade` with the same options.
2. Check the result. A failed registration does not make the upgrade fail, but Helm waits up to three minutes
   while the chart tries again:

   ```bash
   kubectl -n ilm logs job/ejbca-ng-connector-register
   ```

   The log is available for one hour. It says `Registered` or `Not registered`, with the reason below.
   `Already registered` means that ILM already has a connector with this name or URL.
3. In ILM, open **Connectors** and approve the connector.

A later change of the name or of the URL does not change a connector that is already registered.

The next step is to [connect EJBCA](integration-guide.md).

## Configuration reference

The connector is configured with environment variables. With Helm, set the chart value; with the
operator, set the variable in the manifest. Only `EJBCA_ENROLLMENT_PASSWORD_KEY` is required.

### Connector and EJBCA

| Variable | Default | Chart value | Description |
|---|---|---|---|
| `EJBCA_ENROLLMENT_PASSWORD_KEY` | required | `enrollmentPasswordKey.existingSecret` | The [enrollment password key](#enrollment-password-key), read from a Secret. |
| `TRUSTED_CERTIFICATES` | none | `trusted.certificates` or `trusted.existingSecret` | CA certificates in PEM format, one after another, trusted for connections to every EJBCA. `trusted.existingSecret` takes the `name` and `key` of a Secret you created; it cannot be the Secret `ejbca-ng-connector-trusted-certificates` of the chart. With the operator, read from the key `ca.crt` of a Secret. |
| `EJBCA_HTTP_TIMEOUT` | `30s` | `config.ejbcaHttpTimeout` | Longest time for one call to EJBCA, for example `20s` or `1m`. Keep it below the time ILM Core waits for a connector, `CONNECTOR_API_CLIENT_RESPONSE_TIMEOUT` (35 seconds by default). |
| `EJBCA_SEARCH_PAGE_SIZE` | `100` | `config.ejbcaSearchPageSize` | Number of certificates a discovery reads from EJBCA at once. EJBCA limits it to its maximum query count, 500 by default. |
| `LOG_LEVEL` | `INFO` | `config.logLevel` | `DEBUG`, `INFO`, `WARN` or `ERROR`. |
| `PORT` | `8080` | `service.port` | Port the connector listens on. It must equal the port of the Service. |

### Proxy

| Variable | Default | Chart value | Description |
|---|---|---|---|
| `HTTPS_PROXY`, `HTTP_PROXY` | none | `httpsProxy`, `httpProxy` | Proxy for outgoing connections. The address must start with `http://` or `socks5://`; EJBCA is not called through an `https://` proxy. |
| `NO_PROXY` | none | `noProxy` | Hosts and domains reached without the proxy, separated by commas. |

### Tracing

Traces are sent only when one of the two endpoints is set.

| Variable | Default | Chart value | Description |
|---|---|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | none | `otel.exporterOtlpEndpoint` | Address of the OpenTelemetry collector, for example `https://otel-collector.example.com:4318`. |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | none | `additionalEnv` | Full address for traces, used instead of the address above. |
| `OTEL_EXPORTER_OTLP_HEADERS` | none | `additionalEnv` | Headers for the collector, such as an authorization header, as `key=value` pairs separated by commas. Read them from a Secret. |
| `OTEL_EXPORTER_OTLP_TRACES_HEADERS` | none | `additionalEnv` | The same, for traces only. |
| `OTEL_SERVICE_NAME` | `ejbca-ng-connector` | `otel.serviceName` | Name of the connector in logs and traces. |
| `TRACING_SAMPLING_PROBABILITY` | `1.0` | `tracing.samplingProbability` | Share of requests that are traced, from `0` to `1`. |

## Operation

**Replicas.** You can run several replicas. All of them need the same enrollment password key.

**Changed Secrets.** The pods do not restart when a Secret you created changes. They restart when you change
`trusted.certificates` or `secret.data` in the values and upgrade. Restart them yourself with:

```bash
kubectl -n ilm rollout restart deployment/ejbca-ng-connector
```

**Restarts and upgrades.** The pods are replaced one after another. A stopping pod has 30 seconds to
finish the requests it is working on.

**Container.** The image is `hub.omnitrustregistry.com/ilm/ejbca-ng-connector`. It runs as the non-root
user 65532 with a read-only root filesystem.

## Upgrade notes

### From 2.0 to a later 2.x release

Install the new version over the old one. No data has to be migrated.

With Helm, use the `values.yaml` of the installation:

```bash
helm upgrade ejbca-ng-connector \
  oci://hub.omnitrustregistry.com/ilm-helm/ejbca-ng-connector \
  --namespace ilm --version <NEW_VERSION> -f values.yaml
```

If the values name the same pull secret in `global.image.pullSecrets` and in `image.pullSecrets`, the first
upgrade from the chart 2.0.0 can remove it from the Deployment. The
[library chart](https://github.com/OmniTrustILM/helm-common#upgrade-from-210-or-older)
describes how to keep it.

With the operator, change the image tag in the manifest and apply it again.

### From 1.x to 2.0

Version 2.0 is a new connector and cannot replace a 1.x connector in place. It needs ILM 2.21 or a later
2.x release and no longer uses a database.

1. Deploy 2.0 next to the 1.x connector and register it in ILM as a new connector.
2. Create the authorities, RA profiles and discoveries again with the new connector.
3. When nothing uses the 1.x connector any more, remove it.
