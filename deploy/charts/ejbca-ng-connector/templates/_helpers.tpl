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
values block (first list element). Without a tag, a release of the chart
(second list element) takes its appVersion and a development version, whose
appVersion is not published yet, takes develop-latest.
*/}}
{{- define "ejbca-ng-connector.imageRef" -}}
{{- $image := index . 0 -}}
{{- $chart := index . 1 -}}
{{- $ref := $image.name -}}
{{- if $image.repository }}{{- $ref = printf "%s/%s" $image.repository $ref }}{{- end }}
{{- if $image.registry }}{{- $ref = printf "%s/%s" $image.registry $ref }}{{- end }}
{{- if $image.digest }}
{{- printf "%s@%s" $ref $image.digest -}}
{{- else -}}
{{- $default := ternary "develop-latest" $chart.AppVersion (hasSuffix "-develop" $chart.Version) -}}
{{- printf "%s:%s" $ref ($image.tag | default $default | toString) -}}
{{- end -}}
{{- end -}}

{{/*
Return the connector image reference.
*/}}
{{- define "ejbca-ng-connector.image" -}}
{{- include "ejbca-ng-connector.imageRef" (list .Values.image .Chart) -}}
{{- end -}}

{{/*
Return the helm-test hook's curl image reference.
*/}}
{{- define "ejbca-ng-connector.curl.image" -}}
{{- include "ejbca-ng-connector.imageRef" (list .Values.curl.image .Chart) -}}
{{- end -}}

{{/*
Return the connector image's imagePullSecrets list, if any.
*/}}
{{- define "ejbca-ng-connector.imagePullSecrets" -}}
{{- include "ilm-lib.images.pullSecrets" (dict "images" (list .Values.image) "global" .Values.global) -}}
{{- end -}}

{{/*
Return the helm-test hook's curl image's imagePullSecrets list, if any.
*/}}
{{- define "ejbca-ng-connector.curl.imagePullSecrets" -}}
{{- include "ilm-lib.images.pullSecrets" (dict "images" (list .Values.curl.image) "global" .Values.global) -}}
{{- end -}}

{{/*
Render the container's command, evaluating any template expressions it contains.
*/}}
{{- define "ejbca-ng-connector.image.command" -}}
{{- include "ilm-lib.tplvalues.render" (dict "value" .Values.image.command "context" $) }}
{{- end -}}

{{/*
Render the container's args, evaluating any template expressions they contain.
*/}}
{{- define "ejbca-ng-connector.image.args" -}}
{{- include "ilm-lib.tplvalues.render" (dict "value" .Values.image.args "context" $) }}
{{- end -}}

{{/*
Render extra init containers, if any.
*/}}
{{- define "ejbca-ng-connector.customization.initContainers" -}}
{{- include "ilm-lib.customizations.render.yaml" (dict "parts" (list .Values.initContainers) "context" $) -}}
{{- end -}}

{{/*
Render extra volumes, if any.
*/}}
{{- define "ejbca-ng-connector.customization.volumes" -}}
{{- include "ilm-lib.customizations.render.yaml" (dict "parts" (list .Values.additionalVolumes) "context" $) -}}
{{- end -}}

{{/*
Render extra volume mounts, if any.
*/}}
{{- define "ejbca-ng-connector.customization.volumeMounts" -}}
{{- include "ilm-lib.customizations.render.yaml" (dict "parts" (list .Values.additionalVolumeMounts) "context" $) -}}
{{- end -}}

{{/*
Render extra environment variables, if any.
*/}}
{{- define "ejbca-ng-connector.customization.env" -}}
{{- include "ilm-lib.customizations.render.yaml" (dict "parts" (list .Values.additionalEnv) "context" $) -}}
{{- end -}}
