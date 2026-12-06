#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────────
# Agentum LLM Filter — DEV MODE deployment
#
# Starts the gateway with LLM filter + transparent proxy alongside the
# existing Docker stack. Runs in foreground so you can see all logs.
#
# Usage:
#   bash scripts/dev-llm-filter.sh          # Start (observe mode)
#   bash scripts/dev-llm-filter.sh enforce  # Start (enforce mode, blocks tool calls)
#   bash scripts/dev-llm-filter.sh stop     # Clean teardown
#
# Prerequisites:
#   - Docker stack running (docker-compose up -d)
#   - cargo build -p agentum-gateway (dev profile)
#
# What this does:
#   1. Builds the gateway binary (debug mode)
#   2. Starts the transparent proxy on port 7073
#   3. Exports the local CA cert for agent trust
#   4. Runs all LLM filter tests
#
# What this does NOT do:
#   - No eBPF hooks (requires root + bpf-linker)
#   - No iptables rules (requires root)
#   - No release-mode binary
#   - No systemd service installation
#
# To fully uninstall: bash scripts/dev-llm-filter.sh stop
# ──────────────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
PID_FILE="${ROOT_DIR}/.dev-gateway.pid"
LOG_FILE="${ROOT_DIR}/.dev-gateway.log"
CA_FILE="${ROOT_DIR}/.dev-local-ca.pem"

MODE="${1:-observe}"

# ── Stop / Teardown ──────────────────────────────────────────────────────────
if [[ "$MODE" == "stop" || "$MODE" == "teardown" || "$MODE" == "uninstall" ]]; then
    echo "  Stopping dev LLM filter gateway..."
    if [[ -f "$PID_FILE" ]]; then
        PID=$(cat "$PID_FILE")
        if kill -0 "$PID" 2>/dev/null; then
            kill "$PID" && echo "  Killed gateway PID $PID"
            # Wait for graceful shutdown
            for i in $(seq 1 10); do
                kill -0 "$PID" 2>/dev/null || break
                sleep 0.5
            done
            kill -0 "$PID" 2>/dev/null && kill -9 "$PID" 2>/dev/null
        else
            echo "  Gateway PID $PID not running"
        fi
        rm -f "$PID_FILE"
    fi

    # Clean up dev artifacts
    rm -f "$LOG_FILE" "$CA_FILE" "$PID_FILE"

    # Unset proxy env vars
    echo "  Dev artifacts cleaned. To unset proxy in your shell:"
    echo "    unset HTTPS_PROXY HTTP_PROXY SSL_CERT_FILE NODE_EXTRA_CA_CERTS REQUESTS_CA_BUNDLE"
    echo "  Done."
    exit 0
fi

# ── Validate mode ────────────────────────────────────────────────────────────
if [[ "$MODE" != "observe" && "$MODE" != "enforce" ]]; then
    echo "Usage: $0 [observe|enforce|stop]"
    exit 1
fi

echo "==========================================="
echo "  Agentum LLM Filter — DEV MODE ($MODE)"
echo "==========================================="

# ── Check prerequisites ──────────────────────────────────────────────────────
if ! docker ps | grep -q agentum-agentum; then
    echo "  ERROR: Docker stack not running. Run: docker-compose up -d"
    exit 1
fi

# ── Build (dev mode — unoptimized, with debug symbols) ───────────────────────
echo ""
echo "  [1/4] Building gateway (dev profile)..."
cd "$ROOT_DIR"
cargo build -p agentum-gateway 2>&1 | tail -2
BINARY="${ROOT_DIR}/target/debug/agentum-gateway"
if [[ ! -x "$BINARY" ]]; then
    echo "  ERROR: Binary not found at $BINARY"
    exit 1
fi
echo "  Binary: $BINARY ($(du -h "$BINARY" | cut -f1))"

# ── Kill any existing dev gateway ────────────────────────────────────────────
if [[ -f "$PID_FILE" ]]; then
    OLD_PID=$(cat "$PID_FILE")
    kill "$OLD_PID" 2>/dev/null && echo "  Killed previous dev gateway (PID $OLD_PID)"
    rm -f "$PID_FILE"
    sleep 1
fi

# ── Run tests first ─────────────────────────────────────────────────────────
echo ""
echo "  [2/4] Running LLM filter tests..."
TEST_OUTPUT=$(cargo test -p agentum-llm-filter --lib --test e2e 2>&1)
UNIT_COUNT=$(echo "$TEST_OUTPUT" | grep "test result" | head -1 | grep -oP '\d+ passed' || echo "0 passed")
E2E_COUNT=$(echo "$TEST_OUTPUT" | grep "test result" | tail -1 | grep -oP '\d+ passed' || echo "0 passed")
echo "  Unit: $UNIT_COUNT | E2E: $E2E_COUNT"

GW_OUTPUT=$(cargo test -p agentum-gateway --lib 2>&1)
GW_COUNT=$(echo "$GW_OUTPUT" | grep "test result" | grep -oP '\d+ passed' || echo "0 passed")
echo "  Gateway: $GW_COUNT"

# Check for failures
if echo "$TEST_OUTPUT $GW_OUTPUT" | grep -q "FAILED"; then
    echo "  ERROR: Tests failed! Fix before deploying."
    echo "$TEST_OUTPUT $GW_OUTPUT" | grep "FAILED"
    exit 1
fi

# ── Start the dev gateway ────────────────────────────────────────────────────
echo ""
echo "  [3/4] Starting dev gateway on :17070 (transparent :17073)..."

# Use non-standard ports to avoid conflicting with the Docker gateway on :7070
# Dev gateway: 17070 (CONNECT proxy), 17071 (API), 17073 (transparent proxy)
export AGENTUM__GATEWAY_PORT=17070
export AGENTUM__API_PORT=17071
export AGENTUM__TRANSPARENT_PROXY_PORT=17073
export AGENTUM__GATEWAY_MODE="$MODE"
export AGENTUM__DATABASE_URL="postgres://agentum:agentum_secret@localhost:5432/agentum"
export AGENTUM__POSTGRES_URL="postgres://agentum:agentum_secret@localhost:5432/agentum"
export AGENTUM__CLICKHOUSE_URL="http://agentum:agentum_secret@localhost:8123"
export AGENTUM__CLICKHOUSE_DATABASE="agentum"
export AGENTUM__SCYLLA_NODES='["127.0.0.1:9042"]'
export AGENTUM__REDIS_URL="redis://localhost:6379"
export AGENTUM__POLICIES_DIR="${ROOT_DIR}/policies/cedar"
export AGENTUM__CERTS_DIR="${ROOT_DIR}/certs"
export AGENTUM__LOG_LEVEL="debug"
export AGENTUM__PRE_WARM_HOSTS="api.anthropic.com,api.openai.com"

# Use the same secrets as the Docker stack
source "${ROOT_DIR}/.env" 2>/dev/null || true
export AGENTUM__ENCRYPTION_KEY_HEX="${AGENTUM_ENCRYPTION_KEY_HEX}"
export AGENTUM__CAPABILITY_SECRET_HEX="${AGENTUM_CAPABILITY_SECRET_HEX}"
export AGENTUM__OPERATOR_SECRET_HEX="${AGENTUM_OPERATOR_SECRET_HEX}"

# Start in background, log to file
$BINARY > "$LOG_FILE" 2>&1 &
GW_PID=$!
echo "$GW_PID" > "$PID_FILE"

# Wait for startup
sleep 2
if ! kill -0 "$GW_PID" 2>/dev/null; then
    echo "  ERROR: Gateway failed to start. Check $LOG_FILE"
    tail -20 "$LOG_FILE"
    exit 1
fi

echo "  Gateway PID: $GW_PID"
echo "  Logs: tail -f $LOG_FILE"

# ── Print usage instructions ─────────────────────────────────────────────────
echo ""
echo "  [4/4] Dev gateway ready!"
echo ""
echo "  ┌──────────────────────────────────────────────────────┐"
echo "  │  CONNECT proxy:     http://localhost:17070            │"
echo "  │  Transparent proxy:  127.0.0.1:17073                 │"
echo "  │  Mode:              $MODE                             │"
echo "  │  PID:               $GW_PID                           │"
echo "  └──────────────────────────────────────────────────────┘"
echo ""
echo "  To use with an AI agent:"
echo ""
echo "    export HTTPS_PROXY=http://localhost:17070"
echo "    export HTTP_PROXY=http://localhost:17070"
echo "    export SSL_CERT_FILE=$CA_FILE          # after CA export"
echo "    export NODE_EXTRA_CA_CERTS=$CA_FILE"
echo "    export REQUESTS_CA_BUNDLE=$CA_FILE"
echo ""
echo "  To stop:"
echo "    bash scripts/dev-llm-filter.sh stop"
echo ""
echo "  To view logs:"
echo "    tail -f $LOG_FILE"
echo ""
