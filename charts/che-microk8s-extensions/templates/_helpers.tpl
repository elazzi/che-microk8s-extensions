{{- define "che-microk8s-extensions.labels" -}}
app.kubernetes.io/part-of: che-microk8s-extensions
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}
