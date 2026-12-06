#!/usr/bin/env bash
# Restore a Lupid onprem central onto a fresh k3d cluster on a remote host,
# from artefacts exported off an existing central (see README in this dir).
#
# Runs ON the remote host. Never prints secrets. Every kubectl/helm call uses
# the explicit lab kubeconfig, never the default context.
#
#   restore-on-remote.sh seed        # before the first `helm install`:
#                                    #   postgres (adoptable by Helm) + DB restore,
#                                    #   agentum PVC files, zitadel-credentials Secret
#   restore-on-remote.sh install     # helm install with the exported values
#   restore-on-remote.sh restore-db  # on a running install: quiesce agentum/zitadel/
#                                    #   frontend, re-restore both DBs, bring them back
#   restore-on-remote.sh clickhouse  # replace audit_events + endpoint_audit_events
#                                    #   with the exported Native files
#
# Inputs (env, with defaults):
#   LAB=~/.lupid-onprem-lab                    lab dir (kubeconfig + secrets/)
#   CHART=~/lupid-build/deploy/onprem-single-tenant
#   MIG=$LAB/secrets/migration                 agentum.dump, zitadel.dump,
#                                              agentum-pvc.tar, *.native
#   VALUES=$LAB/secrets/values-from-mac.yaml   `helm get values -o yaml` of the source
#   CREDS=$LAB/secrets/zitadel-credentials-secret.json   source Secret, metadata trimmed
set -euo pipefail

LAB=${LAB:-$HOME/.lupid-onprem-lab}
CHART=${CHART:-$HOME/lupid-build/deploy/onprem-single-tenant}
MIG=${MIG:-$LAB/secrets/migration}
VALUES=${VALUES:-$LAB/secrets/values-from-mac.yaml}
CREDS=${CREDS:-$LAB/secrets/zitadel-credentials-secret.json}
export PATH=$HOME/.local/bin:$PATH
KC=$LAB/k3d-lupid-onprem.kubeconfig
NS=lupid
REL=lupid
P=$REL-lupid-onprem
k() { kubectl --kubeconfig "$KC" -n "$NS" "$@"; }

adopt() { # $1 = kind/name: give it Helm ownership metadata so `helm install` adopts it
  k annotate --overwrite "$1" meta.helm.sh/release-name=$REL meta.helm.sh/release-namespace=$NS >/dev/null
  k label --overwrite "$1" app.kubernetes.io/managed-by=Helm >/dev/null
}

restore_dbs() {
  k rollout status deploy/$P-postgres --timeout=300s
  for db in agentum zitadel; do
    k exec deploy/$P-postgres -- psql -q -U agentum -d postgres \
      -c "DROP DATABASE IF EXISTS $db WITH (FORCE);" -c "CREATE DATABASE $db OWNER agentum;"
    k exec -i deploy/$P-postgres -- pg_restore -U agentum -d $db --no-owner --exit-on-error <"$MIG/$db.dump"
    echo "restored $db"
  done
  k exec deploy/$P-postgres -- psql -U agentum -d agentum -Atc \
    "select 'migrations max=' || max(version) from _sqlx_migrations"
}

case "${1:-}" in
seed)
  k get ns "$NS" >/dev/null 2>&1 || kubectl --kubeconfig "$KC" create ns "$NS"
  helm template $REL "$CHART" -n $NS -f "$VALUES" \
    --show-only templates/postgres-secret.yaml --show-only templates/postgres-configmap.yaml \
    --show-only templates/postgres-pvc.yaml --show-only templates/postgres-service.yaml \
    --show-only templates/postgres-deployment.yaml --show-only templates/agentum-pvc.yaml \
    | k apply --server-side --field-manager=helm -f - >/dev/null
  for r in secret/$P-postgres configmap/$P-postgres-init pvc/$P-postgres service/$P-postgres \
    deploy/$P-postgres pvc/$P-agentum; do adopt "$r"; done
  restore_dbs
  # agentum PVC (policies/, certs/): populate via a throwaway pod (postgres image, already pulled)
  img=$(k get deploy/$P-postgres -o jsonpath='{.spec.template.spec.containers[0].image}')
  k delete pod lupid-pvc-seed --ignore-not-found >/dev/null
  k run lupid-pvc-seed --image="$img" --restart=Never --overrides='{"spec":{"containers":[{"name":"s","image":"'"$img"'","command":["sleep","600"],"volumeMounts":[{"name":"d","mountPath":"/data"}]}],"volumes":[{"name":"d","persistentVolumeClaim":{"claimName":"'"$P"'-agentum"}}]}}' >/dev/null
  k wait --for=condition=Ready pod/lupid-pvc-seed --timeout=180s >/dev/null
  k exec -i lupid-pvc-seed -- tar -C /data -xpf - <"$MIG/agentum-pvc.tar"
  k exec lupid-pvc-seed -- sh -c 'chown -R 1000:1000 /data/policies /data/certs; ls /data/certs'
  k delete pod lupid-pvc-seed --wait=true >/dev/null
  # zitadel-credentials: the setup Job can only scrape the PAT on a first-ever init,
  # so carry the source Secret over (it already has Helm ownership metadata).
  k apply --server-side --field-manager=helm -f "$CREDS" >/dev/null
  echo "seed done"
  ;;
install)
  helm --kubeconfig "$KC" upgrade --install $REL "$CHART" -n $NS -f "$VALUES" \
    --set zitadel.oidcRedirectBaseUrl=http://localhost:13000 --timeout 20m
  ;;
restore-db)
  k scale deploy/$P-agentum deploy/$P-zitadel deploy/$P-frontend --replicas=0
  k wait --for=delete pod -l app.kubernetes.io/component=agentum --timeout=180s || true
  k wait --for=delete pod -l app.kubernetes.io/component=zitadel --timeout=180s || true
  restore_dbs
  k apply --server-side --field-manager=helm --force-conflicts -f "$CREDS" >/dev/null
  k scale deploy/$P-zitadel deploy/$P-agentum deploy/$P-frontend --replicas=1
  ;;
clickhouse)
  for t in audit_events endpoint_audit_events; do
    k exec deploy/$P-clickhouse -- sh -c \
      "clickhouse-client -u agentum --password \"\$CLICKHOUSE_PASSWORD\" -d agentum -q 'TRUNCATE TABLE $t'"
    k exec -i deploy/$P-clickhouse -- sh -c \
      "clickhouse-client -u agentum --password \"\$CLICKHOUSE_PASSWORD\" -d agentum -q 'INSERT INTO $t FORMAT Native'" \
      <"$MIG/$t.native"
    k exec deploy/$P-clickhouse -- sh -c \
      "clickhouse-client -u agentum --password \"\$CLICKHOUSE_PASSWORD\" -d agentum -q 'SELECT count() FROM $t'"
  done
  ;;
*)
  sed -n '2,25p' "$0"
  exit 2
  ;;
esac
