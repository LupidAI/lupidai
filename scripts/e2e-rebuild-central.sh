#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  Rebuild + redeploy ONLY the central `agentum` service.
#
#  Use this after Rust changes in agentum-api / agentum-audit that need to
#  be reflected in the running container. Leaves postgres, clickhouse,
#  redis, scylla, zitadel and their VOLUMES intact — no data loss, no
#  dashboard downtime for unrelated parts of the stack.
#
#  Equivalent to:
#    docker compose build agentum
#    docker compose up -d --no-deps --force-recreate agentum
#    <wait for /api/v1/health>
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CENTRAL_URL="${AGENTUM_CENTRAL_URL:-http://localhost:7071}"

log()  { printf "\033[1;34m[rebuild]\033[0m %s\n" "$*"; }
die()  { printf "\033[1;31m[rebuild]\033[0m %s\n" "$*" >&2; exit 1; }

cd "$REPO_ROOT"

# shellcheck source=scripts/lib/detect-compose.sh
source "$REPO_ROOT/scripts/lib/detect-compose.sh"
log "using: $COMPOSE"

log "building agentum service image"
$COMPOSE build agentum

log "recreating agentum container (no-deps, preserves volumes)"
$COMPOSE up -d --no-deps --force-recreate agentum

log "waiting for /api/v1/health"
for i in $(seq 1 60); do
  if curl -fsS -m 3 "$CENTRAL_URL/api/v1/health" >/dev/null 2>&1; then
    log "  central healthy"
    break
  fi
  sleep 2
  [[ $i -eq 60 ]] && die "central did not come back in 120s — '$COMPOSE logs agentum'"
done

log "smoke: new endpoint routes"
for route in /api/v1/logs/recent /api/v1/policy/manifest; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "$CENTRAL_URL$route")
  log "  $route → HTTP $code"
done

log "done"
