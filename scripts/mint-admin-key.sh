#!/usr/bin/env bash
# Bootstrap a runtime API key when the DB has none yet.
#
# This script is the operator-path counterpart to the `/api/v1/admin/api-keys`
# superadmin route. It authenticates directly against the running Agentum API
# using a fresh HMAC-signed `X-Agentum-Operator` header — same scheme the
# Next.js proxy uses — and issues a `POST /api/v1/admin/api-keys` for a new
# key. The plaintext is printed to stdout and MUST be captured immediately;
# the server will never expose it again.
#
# Typical usage right after standing up a fresh cluster:
#
#     AGENTUM_OPERATOR_SECRET=$(grep ^operator_secret_hex agentum.yaml | awk '{print $2}') \
#     ./scripts/mint-admin-key.sh \
#         --email sdk@example.com \
#         --role operator
#
# Required env:
#   AGENTUM_OPERATOR_SECRET — 64-hex-char HMAC secret from agentum.yaml.
#
# Optional env:
#   AGENTUM_API_URL          — base URL of the API (default: http://localhost:7071).
#   AGENTUM_OPERATOR_EMAIL   — operator email signed into the header
#                              (default: bootstrap@agentum.local).
#   AGENTUM_TENANT_ID        — tenant scope (default: system tenant).

set -euo pipefail

email=""
role="operator"
tenant_id_flag=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --email)     email="$2";     shift 2 ;;
        --role)      role="$2";      shift 2 ;;
        --tenant-id) tenant_id_flag="$2"; shift 2 ;;
        -h|--help)
            grep '^#' "$0" | sed 's/^# \{0,1\}//' | sed -n '2,/^$/p'
            exit 0
            ;;
        *)
            echo "unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

: "${AGENTUM_OPERATOR_SECRET:?AGENTUM_OPERATOR_SECRET must be set (64 hex chars from agentum.yaml)}"

if [[ -z "$email" ]]; then
    echo "usage: $(basename "$0") --email <email> [--role viewer|operator|admin|superadmin] [--tenant-id <uuid>]" >&2
    exit 2
fi

case "$role" in
    viewer|operator|admin|superadmin) ;;
    *) echo "invalid role: $role" >&2; exit 2 ;;
esac

api_url="${AGENTUM_API_URL:-http://localhost:7071}"
operator_email="${AGENTUM_OPERATOR_EMAIL:-bootstrap@agentum.local}"
tenant_id="${AGENTUM_TENANT_ID:-00000000-0000-0000-0000-000000000001}"

# 5-minute replay window matches the backend's `current_window()` bucketing.
window=$(( $(date +%s) / 300 ))

payload="${operator_email}|superadmin|${tenant_id}|${window}"

# HMAC-SHA256 using the hex-decoded secret as the key.
#
# `openssl dgst -mac hmac -macopt hexkey:...` is the portable way to consume
# a hex-encoded key without writing it to disk. Captures stdout only; errors
# bubble via `set -e`.
hmac_hex=$(printf '%s' "$payload" \
    | openssl dgst -sha256 -mac HMAC -macopt "hexkey:${AGENTUM_OPERATOR_SECRET}" \
    | awk '{print $NF}')

operator_header="${payload}.${hmac_hex}"

body_tenant_clause=""
if [[ -n "$tenant_id_flag" ]]; then
    body_tenant_clause=", \"tenant_id\": \"${tenant_id_flag}\""
fi

request_body="{\"email\": \"${email}\", \"role\": \"${role}\"${body_tenant_clause}}"

response=$(curl -sS \
    --fail-with-body \
    -X POST "${api_url}/api/v1/admin/api-keys" \
    -H 'Content-Type: application/json' \
    -H "X-Agentum-Operator: ${operator_header}" \
    -d "${request_body}")

# Surface the full response for traceability but cleanly extract the
# plaintext for script-friendly consumption.
plaintext=$(printf '%s' "$response" | sed -n 's/.*"plaintext_key":"\([^"]*\)".*/\1/p')

if [[ -z "$plaintext" ]]; then
    echo "error: server response did not include a plaintext_key field:" >&2
    echo "$response" >&2
    exit 1
fi

cat <<EOF
Minted API key:
  email:  ${email}
  role:   ${role}
  tenant: ${tenant_id_flag:-$tenant_id}

Plaintext key (store this now — it will not be retrievable again):
${plaintext}
EOF
