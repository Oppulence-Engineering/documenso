{{- define "documenso.selector" -}}
app.kubernetes.io/name: documenso
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/component: web
{{- end }}

{{- define "documenso.digest" -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .) -}}
{{- fail "Provide a pinned sha256 image digest" -}}
{{- end -}}
{{- . -}}
{{- end }}

{{- define "documenso.pod" -}}
{{- if .Values.gotenbergDigest -}}
{{- fail "Use the standalone converter chart instead of a sidecar" -}}
{{- end -}}
{{- if ne (len (uniq (list .Values.runtimeSecret .Values.migrationSecret .Values.preflightSecret))) 3 -}}
{{- fail "Use distinct runtime, migration and signing preflight Secrets" -}}
{{- end -}}
automountServiceAccountToken: false
enableServiceLinks: false
{{- if .Values.awsWebIdentity }}
# Resolve external names before search suffixes so exact DNS policies can authorize the first query.
dnsConfig:
  options: [{name: ndots, value: "1"}]
{{- end }}
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
securityContext:
  runAsNonRoot: true
  seccompProfile:
    type: RuntimeDefault
volumes:
  {{- if and .Values.awsWebIdentity (not .migration) }}
  - name: aws-sts
    projected:
      sources:
        - serviceAccountToken:
            audience: sts.amazonaws.com
            expirationSeconds: 3600
            path: token
  {{- end }}
  - name: tmp
    emptyDir:
      sizeLimit: 512Mi
  {{- if and .Values.databaseCA (not .Values.preflightOnly) }}
  - name: database-ca
    configMap:
      name: {{ .Values.databaseCA | quote }}
      items:
        - key: ca.crt
          path: ca.crt
  {{- end }}
  {{- if .converterCA }}
  - name: converter-ca
    configMap:
      name: {{ .converterCA | quote }}
      items:
        - key: ca.crt
          path: ca.crt
  {{- end }}
{{- end }}

{{- define "documenso.container" -}}
image: {{ printf "%s@%s" .Values.image.repository (include "documenso.digest" .Values.image.digest) | quote }}
securityContext:
  runAsUser: 1001
  runAsGroup: 1001
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: [ALL]
volumeMounts:
  {{- if and .Values.awsWebIdentity (not .migration) }}
  - name: aws-sts
    mountPath: /var/run/secrets/aws
    readOnly: true
  {{- end }}
  - name: tmp
    mountPath: /tmp
  {{- if and .Values.databaseCA (not .Values.preflightOnly) }}
  - name: database-ca
    mountPath: /etc/database
    readOnly: true
  {{- end }}
  {{- if .converterCA }}
  - name: converter-ca
    mountPath: /etc/converter
    readOnly: true
  {{- end }}
resources:
  {{- $resources := deepCopy .Values.resources }}
  {{- if and (not .migration) .Values.signingCPURequest }}
  {{- $_ := set $resources.requests "cpu" .Values.signingCPURequest }}
  {{- end }}
  {{- toYaml $resources | nindent 2 }}
{{- end }}

{{- define "documenso.approvedSigner" -}}
{{- if not (kindIs "bool" .Values.awsWebIdentity) }}
{{- fail "awsWebIdentity must be a boolean" }}
{{- end }}
{{- if and .Values.awsWebIdentity (not (regexMatch "^[0-9a-f]{64}$" .Values.expectedKeyVersion)) }}
{{- fail "AWS web identity requires the SHA-256 of the signing key ARN" }}
{{- end }}
{{- if or .Values.expectedKeyVersion .Values.expectedCertificate }}
{{- if not (and (regexMatch "^([1-9][0-9]*|[0-9a-f]{64})$" .Values.expectedKeyVersion) (regexMatch "^[0-9a-f]{64}$" .Values.expectedCertificate)) }}
{{- fail "Pin both the signing key version and certificate SHA-256" }}
{{- end }}
- name: PREFLIGHT_KEY_VERSION
  value: {{ .Values.expectedKeyVersion | quote }}
- name: PREFLIGHT_CERT_SHA256
  value: {{ .Values.expectedCertificate | quote }}
{{- if .Values.awsWebIdentity }}
- name: AWS_WEB_IDENTITY_TOKEN_FILE
  value: /var/run/secrets/aws/token
- name: AWS_EC2_METADATA_DISABLED
  value: "true"
{{- end }}
{{- end }}
{{- end }}
