{{/*
Expand the name of the chart.
*/}}
{{- define "lupid.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Create a default fully qualified app name. Truncated at 63 chars (DNS-1123).
*/}}
{{- define "lupid.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Chart label value.
*/}}
{{- define "lupid.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Common labels, shared by every resource regardless of component. Deliberately
does NOT include app.kubernetes.io/instance — lupid.selectorLabels already
sets that, and lupid.componentLabels concatenates both; a duplicate map key
across the two is invalid YAML (kubeconform/strict parsers reject it even
though helm's own non-strict YAML decoder silently let the second value win).
*/}}
{{- define "lupid.labels" -}}
helm.sh/chart: {{ include "lupid.chart" . }}
app.kubernetes.io/part-of: {{ include "lupid.name" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/*
Per-component name, e.g. "myrelease-agentum", "myrelease-zitadel-setup".
Usage: {{ include "lupid.componentName" (list $ "agentum") }}
*/}}
{{- define "lupid.componentName" -}}
{{- $root := index . 0 -}}
{{- $component := index . 1 -}}
{{- printf "%s-%s" (include "lupid.fullname" $root) $component | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Per-component selector labels (stable identity — matchLabels/selector must
never change across releases). Usage: {{ include "lupid.selectorLabels" (list $ "agentum") }}
*/}}
{{- define "lupid.selectorLabels" -}}
{{- $root := index . 0 -}}
{{- $component := index . 1 -}}
app.kubernetes.io/name: {{ include "lupid.name" $root }}
app.kubernetes.io/instance: {{ $root.Release.Name }}
app.kubernetes.io/component: {{ $component }}
{{- end -}}

{{/*
Per-component full labels = common + selector.
Usage: {{ include "lupid.componentLabels" (list $ "agentum") }}
*/}}
{{- define "lupid.componentLabels" -}}
{{- $root := index . 0 -}}
{{- include "lupid.labels" $root }}
{{ include "lupid.selectorLabels" . }}
{{- end -}}

{{/*
Storage class: per-component override, else global default, else "" (cluster default).
Usage: {{ include "lupid.storageClass" (list $ .Values.postgres.persistence.storageClass) }}
*/}}
{{- define "lupid.storageClass" -}}
{{- $root := index . 0 -}}
{{- $override := index . 1 -}}
{{- if $override -}}
{{- $override -}}
{{- else -}}
{{- $root.Values.global.storageClass -}}
{{- end -}}
{{- end -}}

{{/*
The frontend's own externally-reachable base URL (scheme://host[:port], no
trailing slash) — used for NEXTAUTH_URL and the Zitadel OIDC app's
redirect/post-logout-redirect URIs. `zitadel.oidcRedirectBaseUrl` wins when
set; otherwise derived from `exposure.ingress.frontendHost` when
exposure.mode=ingress. Fails loudly for exposure.mode=nodeport with no
override, since the node's reachable IP can't be known at template time.
Usage: {{ include "lupid.frontendPublicBase" $ }}
*/}}
{{- define "lupid.frontendPublicBase" -}}
{{- if .Values.zitadel.oidcRedirectBaseUrl -}}
{{- .Values.zitadel.oidcRedirectBaseUrl -}}
{{- else if eq .Values.exposure.mode "ingress" -}}
{{- printf "http://%s" .Values.exposure.ingress.frontendHost -}}
{{- else -}}
{{- fail "zitadel.oidcRedirectBaseUrl must be set when exposure.mode=nodeport (the node's reachable IP is not known at template time) — e.g. --set zitadel.oidcRedirectBaseUrl=http://<node-ip>:<exposure.nodePort.frontend>" -}}
{{- end -}}
{{- end -}}

{{/*
The Zitadel OIDC issuer exactly as Zitadel stamps it into the `iss` claim:
scheme://externalDomain[:externalPort], with the port omitted only when it
is the scheme default (Zitadel omits it too). The API's OIDC verifier
(Task K) compares `iss` against this string verbatim.
Usage: {{ include "lupid.zitadelIssuer" $ }}
*/}}
{{- define "lupid.zitadelIssuer" -}}
{{- $scheme := ternary "https" "http" (.Values.zitadel.externalSecure | default false) -}}
{{- $port := .Values.zitadel.externalPort | toString -}}
{{- if or (and (eq $scheme "http") (eq $port "80")) (and (eq $scheme "https") (eq $port "443")) (eq $port "") -}}
{{- printf "%s://%s" $scheme .Values.zitadel.externalDomain -}}
{{- else -}}
{{- printf "%s://%s:%s" $scheme .Values.zitadel.externalDomain $port -}}
{{- end -}}
{{- end -}}

{{/*
Backend (agentum) image. The Infra Platform Service Catalogue deploys with
--set image.name=<registry>/<service> --set image.tag=<build tag>; when both are
present they take precedence, so "Deploy Only, tag N" deploys build N.
Otherwise agentum.image.repository:tag from the values file is used.
*/}}
{{- define "lupid.agentumImage" -}}
{{- $cat := .Values.image | default dict -}}
{{- if and $cat.name $cat.tag -}}
{{- printf "%s:%v" $cat.name $cat.tag -}}
{{- else -}}
{{- printf "%s:%v" .Values.agentum.image.repository .Values.agentum.image.tag -}}
{{- end -}}
{{- end -}}

{{/*
Name of the zitadel-setup Job. As a Helm hook (upstream default) it keeps a
fixed name (hook-delete-policy recreates it every revision). As a regular
release resource (zitadel.setup.asHelmHook=false — needed for `helm --wait`
deploys such as the Infra Platform Service Catalogue) it gets a per-revision
name, because a Job's pod template is immutable; Helm deletes the previous
revision's Job automatically on upgrade.
*/}}
{{- define "lupid.zitadelSetupJobName" -}}
{{- if .Values.zitadel.setup.asHelmHook -}}
{{- include "lupid.componentName" (list . "zitadel-setup") -}}
{{- else -}}
{{- printf "%s-r%d" (include "lupid.componentName" (list . "zitadel-setup")) .Release.Revision | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

