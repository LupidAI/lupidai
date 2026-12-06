#!/usr/bin/env bash
# Runs ON the remote central host. Self-restarting kubectl port-forwards for the
# onprem chart, bound to 127.0.0.1 only (kubectl's default address). Uses ONLY
# the lab kubeconfig. Start detached:
#   setsid nohup ~/.lupid-onprem-lab/port-forwards.sh >/dev/null 2>&1 < /dev/null &
export PATH=$HOME/.local/bin:$PATH
K=${KUBECONFIG_LAB:-$HOME/.lupid-onprem-lab/k3d-lupid-onprem.kubeconfig}
pf() { while true; do kubectl --kubeconfig "$K" -n lupid port-forward --address 127.0.0.1 "$1" "${@:2}" >/dev/null 2>&1; sleep 3; done; }
pf svc/lupid-lupid-onprem-agentum 17071:7071 17070:7070 17072:7072 &
pf svc/lupid-lupid-onprem-frontend 13000:3000 &
pf svc/lupid-lupid-onprem-zitadel 18080:8080 &
wait
