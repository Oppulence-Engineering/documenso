#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
digest=sha256:$(printf '%064d' 1)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for chart in documenso documenso-converter; do
  helm lint --strict "$chart" --set-string image.digest="$digest"
  for n in 0 -1 1.5 4; do
    if helm template test "$chart" --set-string image.digest="$digest" --set "replicaCount=$n" >/dev/null 2>&1; then
      echo "Accepted $n replicas for $chart" >&2
      exit 1
    fi
  done
  for n in 1 2 3; do
    helm template test "$chart" --set-string image.digest="$digest" --set "replicaCount=$n" > "$work/$chart-$n.yaml"
    replicas=$n yq -e 'select(.kind == "Deployment") | .spec | ((.replicas == env(replicas)) and
      ((.replicas + .strategy.rollingUpdate.maxSurge) <= 3) and
      ((.strategy.rollingUpdate.maxUnavailable + .strategy.rollingUpdate.maxSurge) == 1))' "$work/$chart-$n.yaml" >/dev/null
  done
  helm package "$chart" -d "$work" >/dev/null
  if helm template test "$chart" --set-string image.digest=latest >/dev/null 2>&1; then
    echo "Accepted unpinned $chart" >&2
    exit 1
  fi
done

for value in serverTLS=false awsWebIdentity=false expectedKeyVersion=1 expectedCertificate=bad migrationSecret=documenso-runtime preflightSecret=documenso-migrations gotenbergDigest="$digest"; do
  if helm template signing documenso --set-string "image.digest=$digest,$value" >/dev/null 2>&1; then
    echo "Accepted $value" >&2
    exit 1
  fi
done

helm template test documenso --set-string image.digest="$digest" --set serverTLS=true > "$work/https.yaml"
yq -e 'select(.kind == "Service") | .spec.ports[0] |
  (.port == 443 and .name == "https" and .targetPort == "https")' "$work/https.yaml" >/dev/null
yq -e 'select(.kind == "Deployment") | .spec.template.spec.containers[0] |
  (.ports[0].name == "https" and .ports[0].containerPort == 3000 and
  .startupProbe.tcpSocket.port == "https" and .livenessProbe.tcpSocket.port == "https" and
  .readinessProbe.httpGet.port == "https" and .readinessProbe.httpGet.scheme == "HTTPS" and
  (.env[] | select(.name == "NEXT_PRIVATE_SERVER_TLS_REQUIRED") | .value == "true") and
  (.env[] | select(.name == "NEXT_PRIVATE_INTERNAL_WEBAPP_URL") | .value == "https://127.0.0.1:3000"))' "$work/https.yaml" >/dev/null
yq -e 'select(.kind == "Service") | .spec.ports[0] |
  (.port == 80 and .name == "http" and .targetPort == "http")' "$work/documenso-1.yaml" >/dev/null
yq -e 'select(.kind == "Deployment") | .spec.template.spec.containers[0] |
  (.readinessProbe.httpGet.scheme == "HTTP" and
  (.env[] | select(.name == "NEXT_PRIVATE_INTERNAL_WEBAPP_URL") | .value == "http://127.0.0.1:3000"))' "$work/documenso-1.yaml" >/dev/null

signer="expectedCertificate=${digest#*:},image.digest=$digest"
helm template signing documenso --set-string "$signer,expectedKeyVersion=3" > "$work/versioned.yaml"
! grep -q 'aws-sts' "$work/versioned.yaml" || exit 1
if helm template signing documenso --set awsWebIdentity=true --set-string "$signer,expectedKeyVersion=3" >/dev/null 2>&1; then
  echo "Accepted an unpinned AWS key" >&2
  exit 1
fi
for preflight in true false; do
  manifest="$work/aws-$preflight.yaml"
  helm template signing documenso --set "awsWebIdentity=true,preflightOnly=$preflight" \
    --set-string "$signer,expectedKeyVersion=${digest#*:}" > "$manifest"
  yq -e 'select(.kind == "Deployment" or .kind == "Job") | .spec.template.spec |
    select(.serviceAccountName != "documenso-migration") |
    (.dnsConfig.options[0].name == "ndots" and .dnsConfig.options[0].value == "1" and
    .automountServiceAccountToken == false and
    (.volumes[] | select(.name=="aws-sts") | .projected.sources[0].serviceAccountToken.audience == "sts.amazonaws.com") and
    (.containers[0].env[] | select(.name=="AWS_WEB_IDENTITY_TOKEN_FILE") | .value == "/var/run/secrets/aws/token"))' "$manifest" >/dev/null
done
yq -e 'select(.kind=="Job") | .spec.template.spec | ((.volumes | length) == 1 and
  .volumes[0].name == "tmp" and .dnsConfig.options[0].value == "1")' "$work/aws-false.yaml" >/dev/null

for mode in install upgrade; do
  helm template signing documenso --is-upgrade="$([[ $mode == upgrade ]] && echo true || echo false)" \
    --set-string image.digest="$digest" > "$work/$mode.yaml"
  yq -e 'select(.kind == "Deployment") | .spec.template.spec |
    (.serviceAccountName == "documenso-web" and (.containers | length) == 1 and
    .containers[0].command == null and .containers[0].envFrom[0].secretRef.name == "documenso-runtime" and
    (.containers[0].env[] | select(.name == "SKIP_MIGRATIONS") | .value == "true"))' "$work/$mode.yaml" >/dev/null
  yq -e 'select(.kind == "Job") |
    (.metadata.annotations."helm.sh/hook" == "pre-install,pre-upgrade" and
    .spec.template.spec.serviceAccountName == "documenso-migration" and
    ([.. | select(has("secretKeyRef")) | .secretKeyRef.name] | join(",")) == "documenso-migrations")' "$work/$mode.yaml" >/dev/null
  ! grep -q 'preflight' "$work/$mode.yaml" || exit 1
done

helm template signing documenso --set-string image.digest="$digest" --set preflightOnly=true > "$work/preflight.yaml"
[[ $(yq '.kind' "$work/preflight.yaml") == Job ]]
yq -e '.spec.template.spec |
  (.dnsConfig == null and .serviceAccountName == "documenso-preflight" and (.containers | length) == 1 and
  (.containers[0].command | join(" ")) == "node /app/apps/remix/preflight.mjs" and
  .containers[0].envFrom[0].secretRef.name == "documenso-preflight" and (.volumes | length) == 1)' "$work/preflight.yaml" >/dev/null

helm template converter documenso-converter --set-string image.digest="$digest" > "$work/converter.yaml"
yq -e 'select(.kind == "Deployment") | .spec.template.spec |
  (.serviceAccountName == "documenso-converter" and .automountServiceAccountToken == false and
  .containers[0].securityContext.readOnlyRootFilesystem == true and .volumes[0].emptyDir.sizeLimit == "1Gi" and
  .containers[0].readinessProbe.httpGet.scheme == "HTTPS" and
  .containers[0].livenessProbe.httpGet.path == "/health" and
  ([.. | select(has("secretKeyRef")) | .secretKeyRef.name] | join(",")) == "documenso-converter")' "$work/converter.yaml" >/dev/null
yq -e 'select(.kind == "Service") | .spec.type == "ClusterIP" and .spec.ports[0].port == 3001' "$work/converter.yaml" >/dev/null
kubeconform -strict -summary -kubernetes-version 1.34.0 "$work"/*.yaml
