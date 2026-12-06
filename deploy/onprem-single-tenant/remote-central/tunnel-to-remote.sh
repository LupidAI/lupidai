#!/usr/bin/env bash
# Runs on the operator's workstation. Self-restarting SSH local forwards to a
# remote central whose services listen on the remote's 127.0.0.1 only (see
# port-forwards.sh). No cloud security-group change is needed: only SSH.
#   tunnel-to-remote.sh <ssh-host>      (e.g. an ~/.ssh/config alias)
# 8080 maps to the remote's 18080 (Zitadel) because the OIDC issuer and the
# browser redirect are http://localhost:8080.
H=${1:?usage: tunnel-to-remote.sh <ssh-host>}
while true; do
  ssh -N -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes \
    -L 127.0.0.1:17071:127.0.0.1:17071 -L 127.0.0.1:17070:127.0.0.1:17070 \
    -L 127.0.0.1:17072:127.0.0.1:17072 -L 127.0.0.1:13000:127.0.0.1:13000 \
    -L 127.0.0.1:18080:127.0.0.1:18080 -L 127.0.0.1:8080:127.0.0.1:18080 "$H"
  sleep 5
done
