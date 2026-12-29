{{- define "inventory-app.namespace" -}}
app-{{ required "appName is required" .Values.appName }}
{{- end -}}

{{- define "inventory-app.secretName" -}}
{{ .Values.appName }}-db-credentials
{{- end -}}

{{- define "inventory-app.commonLabels" -}}
kubeops.io/managed-by: kubeops-agent
kubeops.io/app-name: {{ .Values.appName | quote }}
kubeops.io/environment: {{ .Values.environment | quote }}
kubeops.io/team: {{ .Values.team | quote }}
app.kubernetes.io/part-of: inventory-app
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
{{- end -}}

{{- define "inventory-app.selectorLabels" -}}
app.kubernetes.io/name: {{ .appName | quote }}
app.kubernetes.io/component: {{ .component | quote }}
{{- end -}}

{{- define "inventory-app.validate" -}}
{{- $ttl := int .Values.ttlHours -}}
{{- if or (lt $ttl 1) (gt $ttl 72) -}}
{{- fail "ttlHours must be an integer between 1 and 72" -}}
{{- end -}}
{{- $validEnvs := list "dev" "staging" "prod" -}}
{{- if not (has .Values.environment $validEnvs) -}}
{{- fail (printf "environment must be one of: %s" (join ", " $validEnvs)) -}}
{{- end -}}
{{- if not (regexMatch "^[a-z][a-z0-9-]{0,40}[a-z0-9]$" .Values.appName) -}}
{{- fail "appName must be a lowercase DNS slug (letters, digits, hyphens)" -}}
{{- end -}}
{{- if and .Values.expiresAt (not (regexMatch "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$" .Values.expiresAt)) -}}
{{- fail "expiresAt must be empty or an ISO-8601 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)" -}}
{{- end -}}
{{- if eq .Values.images.backend.tag "latest" -}}
{{- fail "images.backend.tag must not be 'latest'" -}}
{{- end -}}
{{- if eq .Values.images.frontend.tag "latest" -}}
{{- fail "images.frontend.tag must not be 'latest'" -}}
{{- end -}}
{{- if eq .Values.images.postgres.tag "latest" -}}
{{- fail "images.postgres.tag must not be 'latest'" -}}
{{- end -}}
{{- end -}}
