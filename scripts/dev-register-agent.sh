#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  dev-register-agent.sh — mint an API key for Shield enrollment (DEV ONLY).
#
#  Wraps mint-admin-key.sh, captures the minted plaintext key, and either:
#    1. Prints it to stdout for copy/paste, OR
#    2. Writes it into the systemd unit's --api-key flag via Environment=,
#       OR exports it for direct-run (via $AGENTUM_API_KEY).
#
#  Shield's enrollment path (POST /api/v1/device/enroll) accepts any row
#  from the `api_keys` table with `X-API-Key: <plaintext>`. Operator-minted
#  keys go into that same table, so the minted key works as an enrollment
#  key for the short "dev stack is up locally" loop.
#
#  Prereqs (same as e2e-demo-install.sh):
#    - central stack is running and healthy at $AGENTUM_CENTRAL_URL
#      (default http://localhost:7071)
#    - $AGENTUM_OPERATOR_SECRET_HEX is set (normally via .env)
#
#  Usage:
#    # Print the minted key + export one-liner
#    ./scripts/dev-register-agent.sh
#
#    # Also patch the installed systemd unit to use the new key
#    sudo ./scripts/dev-register-agent.sh --write-systemd
#
#    # Print the raw key only (for piping)
#    ./scripts/dev-register-agent.sh --raw
#
#  PRODUCTION: use scripts/mint-admin-key.sh directly + proper secret
#  management (Vault, systemd credentials, etc.) instead of this helper.
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$REPO_ROOT/.env"
CENTRAL_URL="${AGENTUM_CENTRAL_URL:-http://localhost:7071}"
SYSTEMD_UNIT="/etc/systemd/system/agentum-shield.service"
EMAIL="${AGENTUM_OPERATOR_EMAIL:-shield-enrollment@dev.local}"
ROLE="${AGENTUM_OPERATOR_ROLE:-operator}"

WRITE_SYSTEMD=0
RAW=0
for arg in "$@"; do
    case "$arg" in
        --write-systemd) WRITE_SYSTEMD=1 ;;
        --raw)           RAW=1 ;;
        -h|--help)
            sed -n '2,32p' "$0" | sed 's|^#||; s|^ ||'
            exit 0
            ;;
        *) echo "unknown arg: $arg" >&2; exit 2 ;;
    esac
done

log()  { [[ $RAW -eq 1 ]] || printf "\033[1;34m[dev-register]\033[0m %s\n" "$*" >&2; }
warn() { printf "\033[1;33m[dev-register]\033[0m %s\n" "$*" >&2; }
die()  { printf "\033[1;31m[dev-register]\033[0m %s\n" "$*" >&2; exit 1; }

# Load operator secret from .env if not already exported.
if [[ -z "${AGENTUM_OPERATOR_SECRET_HEX:-}" && -r "$ENV_FILE" ]]; then
    # shellcheck disable=SC1090
    set -a; source "$ENV_FILE"; set +a
fi
: "${AGENTUM_OPERATOR_SECRET_HEX:?AGENTUM_OPERATOR_SECRET_HEX is not set; source $ENV_FILE or export it}"

# Central reachability check. Try /api/v1/health first (canonical);
# fall back to /healthz for older central builds.
reachable=0
for ep in /api/v1/health /healthz; do
    code=$(curl -s -o /dev/null -w '%{http_code}' "$CENTRAL_URL$ep" 2>/dev/null || echo 000)
    if [[ "$code" =~ ^2 ]]; then
        reachable=1
        break
    fi
done
[[ $reachable -eq 1 ]] || die "central at $CENTRAL_URL not reachable (tried /api/v1/health + /healthz). Is the docker stack up?"

log "minting API key via $CENTRAL_URL (role=$ROLE, email=$EMAIL)..."

# mint-admin-key.sh expects AGENTUM_OPERATOR_SECRET (without _HEX suffix) +
# AGENTUM_API_URL.
mint_output=$(
    AGENTUM_OPERATOR_SECRET="$AGENTUM_OPERATOR_SECRET_HEX" \
    AGENTUM_API_URL="$CENTRAL_URL" \
    AGENTUM_OPERATOR_EMAIL="$EMAIL" \
    "$REPO_ROOT/scripts/mint-admin-key.sh" --email "$EMAIL" --role "$ROLE" 2>&1
)

# The minted key is printed at the tail. Extract the first line that
# looks like a plaintext key (hex or URL-safe base64; mint-admin-key.sh
# emits 32-48 chars with letters + digits).
minted_key=$(echo "$mint_output" | tail -20 \
    | grep -oE '[A-Za-z0-9_-]{24,}' | tail -1)

if [[ -z "$minted_key" ]]; then
    echo "$mint_output" >&2
    die "failed to extract a key from mint-admin-key.sh output"
fi

if [[ $RAW -eq 1 ]]; then
    printf '%s\n' "$minted_key"
    exit 0
fi

log "✓ minted API key (${#minted_key} chars)"

if [[ $WRITE_SYSTEMD -eq 1 ]]; then
    [[ $(id -u) -eq 0 ]] || die "--write-systemd requires sudo"
    [[ -f "$SYSTEMD_UNIT" ]] || die "$SYSTEMD_UNIT not installed; run install-shield.sh first"

    # Swap the key on the ExecStart line. sed -i in-place; pattern
    # matches --api-key <anything> up to the next whitespace.
    sed -i "s|--api-key [^ ]*|--api-key $minted_key|" "$SYSTEMD_UNIT"
    systemctl daemon-reload
    log "✓ patched $SYSTEMD_UNIT — restart the service to pick up the new key:"
    log "    sudo systemctl restart agentum-shield.service"
    exit 0
fi

# Default: print copy/paste-ready exports.
cat <<EOF

Minted enrollment API key (keep secret — the server won't show it again):

  $minted_key

Use it one of three ways:

  1. For direct-run (./scripts/deploy-uprobe.sh on a host without the
     systemd unit):
       export AGENTUM_API_KEY='$minted_key'
       sudo -E ./scripts/deploy-uprobe.sh

  2. To patch the installed systemd unit (re-run this script with sudo):
       sudo AGENTUM_OPERATOR_SECRET_HEX=\$AGENTUM_OPERATOR_SECRET_HEX \\
           ./scripts/dev-register-agent.sh --write-systemd
       sudo systemctl restart agentum-shield.service

  3. Raw, for piping:
       ./scripts/dev-register-agent.sh --raw

EOF
