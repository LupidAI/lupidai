#!/usr/bin/env bash
# ============================================================================
# extract-openapi.sh — Extract the OpenAPI spec from the running Agentum API
#
# Usage:
#   ./scripts/extract-openapi.sh [--start-server] [--validate] [--output PATH]
#
# Options:
#   --start-server   Start the API server locally (requires a built binary)
#   --validate       Validate the spec with openapi-generator or redocly
#   --output PATH    Output path for the spec (default: sdk/openapi.json)
#   --api-url URL    Base URL of the API (default: http://localhost:7071)
#   --timeout SECS   Seconds to wait for the API to start (default: 30)
#
# Requirements:
#   - curl
#   - jq  (for pretty-printing)
#   - openapi-generator-cli OR redocly (for --validate, optional)
#
# Examples:
#   # Fetch spec from already-running local server:
#   ./scripts/extract-openapi.sh
#
#   # Start the server, extract, validate, then stop:
#   ./scripts/extract-openapi.sh --start-server --validate
#
#   # Save to a custom path:
#   ./scripts/extract-openapi.sh --output /tmp/agentum-openapi.json
# ============================================================================

set -euo pipefail

# ── Defaults ──────────────────────────────────────────────────────────────────
API_URL="${AGENTUM_API_URL:-http://localhost:7071}"
OUTPUT="${AGENTUM_OPENAPI_OUTPUT:-sdk/openapi.json}"
START_SERVER=false
VALIDATE=false
TIMEOUT=30
SERVER_PID=""

# ── Argument parsing ──────────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
  case "$1" in
    --start-server) START_SERVER=true ;;
    --validate)     VALIDATE=true ;;
    --output)       OUTPUT="$2"; shift ;;
    --api-url)      API_URL="$2"; shift ;;
    --timeout)      TIMEOUT="$2"; shift ;;
    -h|--help)
      sed -n '4,30p' "$0" | sed 's/^# //; s/^#//'
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
  shift
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUTPUT_ABS="${OUTPUT}"
if [[ "${OUTPUT}" != /* ]]; then
  OUTPUT_ABS="${REPO_ROOT}/${OUTPUT}"
fi

# ── Helpers ───────────────────────────────────────────────────────────────────
log()  { echo "[extract-openapi] $*"; }
die()  { echo "[extract-openapi] ERROR: $*" >&2; exit 1; }

cleanup() {
  if [[ -n "${SERVER_PID}" ]]; then
    log "Stopping API server (PID ${SERVER_PID})..."
    kill "${SERVER_PID}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

wait_for_api() {
  local url="${API_URL}/health"
  local elapsed=0
  log "Waiting for API at ${url} (timeout: ${TIMEOUT}s)..."
  while ! curl -sf "${url}" >/dev/null 2>&1; do
    sleep 1
    elapsed=$((elapsed + 1))
    if [[ ${elapsed} -ge ${TIMEOUT} ]]; then
      die "API did not start within ${TIMEOUT} seconds."
    fi
  done
  log "API is ready."
}

# ── Start server (optional) ───────────────────────────────────────────────────
if [[ "${START_SERVER}" == "true" ]]; then
  BINARY="${REPO_ROOT}/target/release/agentum-api"
  if [[ ! -x "${BINARY}" ]]; then
    log "Binary not found at ${BINARY}; building in release mode..."
    cargo build --release --manifest-path "${REPO_ROOT}/Cargo.toml" \
      --bin agentum-api 2>&1 | tail -5
  fi
  log "Starting API server..."
  "${BINARY}" &
  SERVER_PID="$!"
  wait_for_api
fi

# ── Fetch spec ────────────────────────────────────────────────────────────────
SPEC_URL="${API_URL}/api-docs/openapi.json"
log "Fetching spec from ${SPEC_URL}..."
mkdir -p "$(dirname "${OUTPUT_ABS}")"

HTTP_STATUS=$(curl -sf -w "%{http_code}" -o "${OUTPUT_ABS}.tmp" "${SPEC_URL}") || true
if [[ "${HTTP_STATUS}" != "200" ]]; then
  die "Failed to fetch spec (HTTP ${HTTP_STATUS}). Is the API running at ${API_URL}?"
fi

# Pretty-print with jq if available, otherwise use raw output.
if command -v jq >/dev/null 2>&1; then
  jq '.' "${OUTPUT_ABS}.tmp" > "${OUTPUT_ABS}"
  rm "${OUTPUT_ABS}.tmp"
else
  mv "${OUTPUT_ABS}.tmp" "${OUTPUT_ABS}"
fi

log "Spec written to ${OUTPUT_ABS}"

# ── Validate (optional) ───────────────────────────────────────────────────────
if [[ "${VALIDATE}" == "true" ]]; then
  if command -v openapi-generator-cli >/dev/null 2>&1; then
    log "Validating spec with openapi-generator-cli..."
    openapi-generator-cli validate -i "${OUTPUT_ABS}"
    log "Validation passed."
  elif command -v redocly >/dev/null 2>&1; then
    log "Validating spec with redocly..."
    redocly lint "${OUTPUT_ABS}"
    log "Validation passed."
  elif command -v npx >/dev/null 2>&1; then
    log "Validating spec with @redocly/cli (via npx)..."
    npx --yes @redocly/cli lint "${OUTPUT_ABS}"
    log "Validation passed."
  else
    log "WARNING: No validator found. Install openapi-generator-cli or @redocly/cli to validate."
  fi
fi

log "Done. OpenAPI spec at: ${OUTPUT_ABS}"
