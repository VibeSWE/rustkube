{{/* Labels every object of the release carries. */}}
{{- define "rk-two-tier.labels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end }}

{{/* Selector labels of one tier: (dict "root" $ "tier" "backend"). */}}
{{- define "rk-two-tier.selector" -}}
app.kubernetes.io/name: {{ .root.Chart.Name }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .tier }}
{{- end }}

{{/*
Absolute Service DNS name of the backend. The trailing dot makes the resolver
ask for exactly this name: no search domain of the pod (or of the node) is
tried first, so the lookup needs nothing but cluster DNS.
*/}}
{{- define "rk-two-tier.backendHost" -}}
{{ .Release.Name }}-backend.{{ .Release.Namespace }}.svc.{{ .Values.clusterDomain }}.
{{- end }}

{{/* Checksum of everything the pods consume from the ConfigMap and Secret. */}}
{{- define "rk-two-tier.configChecksum" -}}
{{ printf "%s/%s" .Values.message .Values.token | sha256sum }}
{{- end }}
