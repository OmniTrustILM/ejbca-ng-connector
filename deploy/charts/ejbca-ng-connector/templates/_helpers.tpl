{{/*
Expand the name of the chart.
*/}}
{{- define "ejbca-ng-connector.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "ejbca-ng-connector.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "ejbca-ng-connector.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "ejbca-ng-connector.labels" -}}
helm.sh/chart: {{ include "ejbca-ng-connector.chart" . }}
{{ include "ejbca-ng-connector.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "ejbca-ng-connector.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ejbca-ng-connector.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create the name of the service account to use
*/}}
{{- define "ejbca-ng-connector.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "ejbca-ng-connector.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Name of the Secret holding the operator-supplied TRUSTED_CERTIFICATES bundle.
*/}}
{{- define "ejbca-ng-connector.trustedCertificatesSecretName" -}}
{{- printf "%s-trusted-certificates" (include "ejbca-ng-connector.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Resolve an image reference from a {registry, repository, name, tag, digest}
values block (first list element), falling back to the chart's own
appVersion (second list element) when no tag is set. A registry or repository
set in global.image (third list element) takes precedence.
*/}}
{{- define "ejbca-ng-connector.imageRef" -}}
{{- $image := index . 0 -}}
{{- $chart := index . 1 -}}
{{- $global := (index . 2).image | default dict -}}
{{- $ref := $image.name -}}
{{- with $global.repository | default $image.repository }}{{- $ref = printf "%s/%s" . $ref }}{{- end }}
{{- with $global.registry | default $image.registry }}{{- $ref = printf "%s/%s" . $ref }}{{- end }}
{{- if $image.digest }}
{{- printf "%s@%s" $ref $image.digest -}}
{{- else -}}
{{- printf "%s:%s" $ref ($image.tag | default $chart.AppVersion | toString) -}}
{{- end -}}
{{- end -}}

{{/*
Return the connector image reference.
*/}}
{{- define "ejbca-ng-connector.image" -}}
{{- include "ejbca-ng-connector.imageRef" (list .Values.image .Chart (.Values.global | default dict)) -}}
{{- end -}}

{{/*
Return the helm-test hook's curl image reference.
*/}}
{{- define "ejbca-ng-connector.curl.image" -}}
{{- include "ejbca-ng-connector.imageRef" (list .Values.curl.image .Chart (.Values.global | default dict)) -}}
{{- end -}}

{{/*
Return the connector image's imagePullSecrets list, if any.
*/}}
{{- define "ejbca-ng-connector.imagePullSecrets" -}}
{{- include "chart-lib.images.pullSecrets" (dict "images" (list .Values.image) "global" .Values.global) -}}
{{- end -}}

{{/*
Return the helm-test hook's curl image's imagePullSecrets list, if any.
*/}}
{{- define "ejbca-ng-connector.curl.imagePullSecrets" -}}
{{- include "chart-lib.images.pullSecrets" (dict "images" (list .Values.curl.image) "global" .Values.global) -}}
{{- end -}}

{{/*
Render the container's command, evaluating any template expressions it contains.
*/}}
{{- define "ejbca-ng-connector.image.command" -}}
{{- include "chart-lib.tplvalues.render" (dict "value" .Values.image.command "context" $) }}
{{- end -}}

{{/*
Render the container's args, evaluating any template expressions they contain.
*/}}
{{- define "ejbca-ng-connector.image.args" -}}
{{- include "chart-lib.tplvalues.render" (dict "value" .Values.image.args "context" $) }}
{{- end -}}

{{/*
Render extra init containers, if any.
*/}}
{{- define "ejbca-ng-connector.customization.initContainers" -}}
{{- include "chart-lib.customizations.render.yaml" (dict "parts" (list (.Values.global).initContainers .Values.initContainers) "context" $) -}}
{{- end -}}

{{/*
Render extra volumes, if any.
*/}}
{{- define "ejbca-ng-connector.customization.volumes" -}}
{{- include "chart-lib.customizations.render.yaml" (dict "parts" (list (.Values.global).additionalVolumes .Values.additionalVolumes) "context" $) -}}
{{- end -}}

{{/*
Render extra volume mounts, if any.
*/}}
{{- define "ejbca-ng-connector.customization.volumeMounts" -}}
{{- include "chart-lib.customizations.render.yaml" (dict "parts" (list (.Values.global).additionalVolumeMounts .Values.additionalVolumeMounts) "context" $) -}}
{{- end -}}

{{/*
Render extra environment variables, if any.
*/}}
{{- define "ejbca-ng-connector.customization.env" -}}
{{- $parts := list -}}
{{- range list (.Values.global).additionalEnv .Values.additionalEnv -}}
{{- if kindIs "map" . }}{{- $parts = append $parts .variables }}{{- else }}{{- $parts = append $parts . }}{{- end -}}
{{- end -}}
{{- include "chart-lib.customizations.render.yaml" (dict "parts" $parts "context" $) -}}
{{- end -}}

{{/*
Render environment variables from ConfigMaps and Secrets, if any.
*/}}
{{- define "ejbca-ng-connector.customization.envFrom" -}}
{{- $configMaps := list -}}
{{- $secrets := list -}}
{{- range list (.Values.global).additionalEnv .Values.additionalEnv -}}
{{- if kindIs "map" . }}{{- $configMaps = append $configMaps .configMaps }}{{- $secrets = append $secrets .secrets }}{{- end -}}
{{- end -}}
{{- include "chart-lib.customizations.render.configMapEnv" (dict "parts" $configMaps "context" $) }}
{{- include "chart-lib.customizations.render.secretEnv" (dict "parts" $secrets "context" $) }}
{{- end -}}

{{/*
Render sidecar containers, if any.
*/}}
{{- define "ejbca-ng-connector.customization.sidecarContainers" -}}
{{- include "chart-lib.customizations.render.yaml" (dict "parts" (list (.Values.global).sidecarContainers .Values.sidecarContainers) "context" $) -}}
{{- end -}}

{{/*
Render additional Service ports, if any.
*/}}
{{- define "ejbca-ng-connector.customization.ports" -}}
{{- include "chart-lib.customizations.render.yaml" (dict "parts" (list (.Values.global).additionalPorts .Values.additionalPorts) "context" $) -}}
{{- end -}}

{{/*
PEM bundle of trusted certificates; the global one takes precedence.
*/}}
{{- define "ejbca-ng-connector.trustedCertificates" -}}
{{- ((.Values.global).trusted).certificates | default .Values.trusted.certificates | default "" -}}
{{- end -}}
