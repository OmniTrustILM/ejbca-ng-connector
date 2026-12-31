{{/*
What is fixed for this connector and not a choice of the user. The README of chart-lib describes the settings:
https://github.com/OmniTrustILM/helm-common#settings
*/}}
{{- define "ejbca-ng-connector.settings" -}}
{{- /* the default is the chart name, which is an alias when another chart uses this one under an alias */}}
containerName: ejbca-ng-connector
{{- /* the connector does not use the Kubernetes API */}}
automountServiceAccountToken: false
testPath: /v2/health
env:
  - name: PORT
    value: {{ .Values.service.port | quote }}
  - name: LOG_LEVEL
    value: {{ .Values.config.logLevel | quote }}
  {{- with .Values.enrollmentPasswordKey.existingSecret }}
  - name: EJBCA_ENROLLMENT_PASSWORD_KEY
    valueFrom:
      secretKeyRef:
        name: {{ . | quote }}
        key: {{ $.Values.enrollmentPasswordKey.existingSecretKey | quote }}
  {{- end }}
  {{- with .Values.config.ejbcaHttpTimeout }}
  - name: EJBCA_HTTP_TIMEOUT
    value: {{ . | quote }}
  {{- end }}
  {{- with .Values.config.ejbcaSearchPageSize }}
  - name: EJBCA_SEARCH_PAGE_SIZE
    value: {{ . | quote }}
  {{- end }}
{{- /* values.yaml has the keys of the older charts, so a key that is missing was set to null by the user */}}
legacyValues: true
proxy: true
{{- end -}}
