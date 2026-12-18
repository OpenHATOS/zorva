{{- define "zorva.name" -}}
{{- .Release.Name | trunc 53 | trimSuffix "-" -}}
{{- end -}}

{{- define "zorva.openobserveName" -}}
{{- if gt (len .Release.Name) 49 -}}
{{- printf "%s-%s-openobserve" (.Release.Name | trunc 40 | trimSuffix "-") (.Release.Name | sha256sum | trunc 8) -}}
{{- else -}}
{{- printf "%s-openobserve" .Release.Name -}}
{{- end -}}
{{- end -}}

{{- define "zorva.selector" -}}
app.kubernetes.io/instance: {{ .release | quote }}
app.kubernetes.io/component: {{ .component | quote }}
{{- end -}}

{{- define "zorva.podSecurity" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "zorva.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end -}}

{{- define "zorva.relayTicketEnv" -}}
- name: ZORVA_RELAY_TICKET_KEY
  valueFrom:
    secretKeyRef:
      name: {{ required "relay.ticketSecret is required when the relay is enabled" .Values.relay.ticketSecret | quote }}
      key: ZORVA_RELAY_TICKET_KEY
{{- end -}}
