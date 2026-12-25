# ejbca-ng-connector

A Helm chart for the EJBCA Authority Provider v3 and Discovery Provider v2 connector for the ILM
platform.

## Prerequisites

- Kubernetes 1.19+
- Helm 3.8.0+
- A Secret holding the enrollment password key (see below)

## Using this chart

### Installation

Pass `--version` with the chart version to install. Without it, Helm takes the highest version
that is not a pre-release.

Create the namespace and the Secret with the enrollment password key. Keep this key: every replica
needs the same value, and it must survive a reinstall.

```bash
kubectl create namespace ilm
kubectl -n ilm create secret generic ejbca-ng-connector-enrollment-password \
  --from-literal=enrollment-password-key="$(openssl rand -base64 32)"
```

Copy the default `values.yaml`, set `enrollmentPasswordKey.existingSecret` to the name of that
Secret, and adjust the rest:

```bash
helm show values --version <CHART_VERSION> oci://hub.omnitrustregistry.com/ilm-helm/ejbca-ng-connector > values.yaml
helm install --namespace ilm --version <CHART_VERSION> -f values.yaml ejbca-ng-connector oci://hub.omnitrustregistry.com/ilm-helm/ejbca-ng-connector
```

### Upgrade

```bash
helm upgrade --namespace ilm --version <CHART_VERSION> -f values.yaml ejbca-ng-connector oci://hub.omnitrustregistry.com/ilm-helm/ejbca-ng-connector
```

### Uninstall

```bash
helm uninstall --namespace ilm ejbca-ng-connector
```

The Secret with the enrollment password key is not part of the release and stays.

### Test

```bash
helm test --namespace ilm ejbca-ng-connector
```

Runs a `helm.sh/hook: test` Pod that curls the running connector's `/v2/health` endpoint.

## Configurable parameters

Every parameter, with its default, is in [values.yaml](values.yaml).

| Parameter | Default value | Description |
|---|---|---|
| `replicaCount` | `1` | Number of pod replicas. |
| `image.registry` | `hub.omnitrustregistry.com` | Container registry hostname. |
| `image.repository` | `ilm` | Repository path within the registry. |
| `image.name` | `ejbca-ng-connector` | Image name. |
| `image.tag` | `""` | Image tag; empty defers to the chart's own `appVersion`. |
| `image.digest` | `""` | Image digest; overrides `image.tag` when set. |
| `image.pullPolicy` | `IfNotPresent` | Image pull policy. |
| `image.pullSecrets` | `[]` | Names of image pull secrets. |
| `image.securityContext` | uid/gid `65532`, non-root, read-only root filesystem | Matches the Dockerfile. |
| `image.probes.*` | enabled | Liveness and startup probes on `/v2/health/liveness`, readiness on `/v2/health/readiness`. |
| `image.resources` | `{}` | Container resource requests and limits. Recommended values, commented out in `values.yaml`: requests `100m` CPU, `128Mi` memory and `128Mi` ephemeral storage; limits `256Mi` memory and `256Mi` ephemeral storage. |
| `service.type` | `ClusterIP` | Kubernetes Service type. |
| `service.port` | `8080` | Port the connector listens on and is exposed on; also sets `PORT`. |
| `config.logLevel` | `INFO` | `LOG_LEVEL`: `DEBUG`, `INFO`, `WARN` or `ERROR`. |
| `config.ejbcaHttpTimeout` | `""` | `EJBCA_HTTP_TIMEOUT`: how long one call to EJBCA may run; empty uses `30s`. Keep it below Core's connector response timeout, 35 seconds by default. |
| `config.ejbcaSearchPageSize` | `""` | `EJBCA_SEARCH_PAGE_SIZE`: certificates per EJBCA search request; empty uses `100`. EJBCA serves at most its maximum query count (500 by default). |
| `enrollmentPasswordKey.existingSecret` | `""` | Name of the Secret holding `EJBCA_ENROLLMENT_PASSWORD_KEY`. Required. |
| `enrollmentPasswordKey.existingSecretKey` | `enrollment-password-key` | Key in that Secret. |
| `otel.serviceName` | `ejbca-ng-connector` | `OTEL_SERVICE_NAME`. |
| `otel.exporterOtlpEndpoint` | `""` | `OTEL_EXPORTER_OTLP_ENDPOINT`; tracing exports nothing until this is set. |
| `tracing.samplingProbability` | `"1.0"` | `TRACING_SAMPLING_PROBABILITY`, a ratio in `[0, 1]`. |
| `trusted.certificates` | `""` | `TRUSTED_CERTIFICATES`: PEM bundle trusted for outbound TLS to EJBCA; rendered into its own Secret. |
| `httpProxy` / `httpsProxy` / `noProxy` | `""` | `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY`; honored by Go's HTTP transport. An `https://` proxy URL is refused for EJBCA calls. |
| `secret.data` | `{}` | Extra key/value data rendered into this connector's own Secret and injected as environment variables. |
| `serviceAccount.create` | `true` | Whether to create a ServiceAccount. |
| `serviceAccount.name` | `""` | ServiceAccount name; generated from the release name when empty. |
| `podSecurityContext` | `{}` | Pod-level `securityContext`. |
| `terminationGracePeriodSeconds` | `40` | How long Kubernetes waits after asking the pod to stop. The connector finishes the requests it is serving for up to 30 seconds, then flushes traces for up to 5. |
| `nodeSelector` / `tolerations` / `affinity` | `{}` / `[]` / `{}` | Standard Kubernetes scheduling constraints. |
| `initContainers` | `[]` | Extra init containers. |
| `sidecarContainers` | `[]` | Extra sidecar containers. |
| `additionalVolumes` | `[]` | Extra pod volumes. |
| `additionalVolumeMounts` | `[]` | Extra volume mounts of the connector container. |
| `additionalPorts` | `[]` | Extra ports of the Service. |
| `additionalEnv.variables` | `[]` | Extra environment variables of the connector container. A plain list in `additionalEnv` is also accepted. |
| `additionalEnv.configMaps` | `[]` | Names of ConfigMaps whose keys become environment variables. |
| `additionalEnv.secrets` | `[]` | Names of Secrets whose keys become environment variables. |

### Global parameters

The parameters under `global` are shared with the other charts of a release. A single value set there overrides the chart's own, and a list is added to the chart's own.

| Parameter | Default value | Description |
|---|---|---|
| `global.replicaCount` | `""` | Number of pod replicas. |
| `global.image.registry` / `global.image.repository` | `""` | Registry and repository path of the images. |
| `global.image.pullSecrets` | `[]` | Names of image pull secrets. |
| `global.trusted.certificates` | `""` | PEM bundle of trusted CA certificates. |
| `global.httpProxy` / `global.httpsProxy` / `global.noProxy` | `""` | Proxy settings for outbound connections. |
| `global.initContainers` / `global.sidecarContainers` | `[]` | Extra init and sidecar containers. |
| `global.additionalVolumes` / `global.additionalVolumeMounts` | `[]` | Extra volumes and volume mounts. |
| `global.additionalPorts` | `[]` | Extra ports of the Service. |
| `global.additionalEnv.variables` / `global.additionalEnv.configMaps` / `global.additionalEnv.secrets` | `[]` | Extra environment variables, and names of ConfigMaps and Secrets whose keys become environment variables. |
