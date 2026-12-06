#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────────
# Agentum LLM Filter — Comprehensive Test Suite
#
# Tests all conditions and edge cases without requiring real LLM API keys.
# Uses mock responses to verify the full pipeline.
#
# Usage:
#   bash scripts/test-llm-filter.sh           # Run all tests
#   bash scripts/test-llm-filter.sh unit      # Unit tests only
#   bash scripts/test-llm-filter.sh e2e       # E2E tests only
#   bash scripts/test-llm-filter.sh edge      # Edge case tests only
#   bash scripts/test-llm-filter.sh proxy     # Proxy integration test (requires dev gateway)
#
# Exit codes:
#   0 — all tests passed
#   1 — test failures
# ──────────────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "$ROOT_DIR"

PASS=0
FAIL=0
SKIP=0

pass() { ((PASS++)); echo "  PASS  $1"; }
fail() { ((FAIL++)); echo "  FAIL  $1: $2"; }
skip() { ((SKIP++)); echo "  SKIP  $1: $2"; }

section() { echo ""; echo "═══ $1 ═══"; }

MODE="${1:-all}"

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 1: Unit Tests (cargo test)
# ═══════════════════════════════════════════════════════════════════════════════

if [[ "$MODE" == "all" || "$MODE" == "unit" ]]; then
section "Unit Tests — agentum-llm-filter"

OUTPUT=$(cargo test -p agentum-llm-filter --lib 2>&1)
COUNT=$(echo "$OUTPUT" | grep "test result: ok" | grep -oP '\d+ passed' || echo "0 passed")
if echo "$OUTPUT" | grep -q "FAILED"; then
    fail "llm-filter unit tests" "$(echo "$OUTPUT" | grep FAILED | head -3)"
else
    pass "llm-filter unit tests ($COUNT)"
fi

section "Unit Tests — agentum-gateway"
OUTPUT=$(cargo test -p agentum-gateway --lib 2>&1)
COUNT=$(echo "$OUTPUT" | grep "test result: ok" | grep -oP '\d+ passed' || echo "0 passed")
if echo "$OUTPUT" | grep -q "FAILED"; then
    fail "gateway unit tests" "$(echo "$OUTPUT" | grep FAILED | head -3)"
else
    pass "gateway unit tests ($COUNT)"
fi

section "Unit Tests — agentum-ebpf-common"
OUTPUT=$(cargo test -p agentum-ebpf-common --lib 2>&1)
COUNT=$(echo "$OUTPUT" | grep "test result: ok" | grep -oP '\d+ passed' || echo "0 passed")
if echo "$OUTPUT" | grep -q "FAILED"; then
    fail "ebpf-common unit tests" "$(echo "$OUTPUT" | grep FAILED | head -3)"
else
    pass "ebpf-common unit tests ($COUNT)"
fi

section "Unit Tests — net_enforce module"
OUTPUT=$(cargo test -p agentum-gateway --lib -- net_enforce 2>&1)
COUNT=$(echo "$OUTPUT" | grep "test result: ok" | grep -oP '\d+ passed' || echo "0 passed")
if echo "$OUTPUT" | grep -q "FAILED"; then
    fail "net_enforce tests" "$(echo "$OUTPUT" | grep FAILED | head -3)"
else
    pass "net_enforce tests ($COUNT)"
fi
fi

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 2: E2E Tests (full pipeline)
# ═══════════════════════════════════════════════════════════════════════════════

if [[ "$MODE" == "all" || "$MODE" == "e2e" ]]; then
section "E2E Tests — Full LLM Filter Pipeline"

OUTPUT=$(cargo test -p agentum-llm-filter --test e2e 2>&1)
COUNT=$(echo "$OUTPUT" | grep "test result: ok" | grep -oP '\d+ passed' || echo "0 passed")
if echo "$OUTPUT" | grep -q "FAILED"; then
    fail "E2E pipeline tests" "$(echo "$OUTPUT" | grep FAILED | head -5)"
else
    pass "E2E pipeline tests ($COUNT)"
fi
fi

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 3: Edge Case Tests
# ═══════════════════════════════════════════════════════════════════════════════

if [[ "$MODE" == "all" || "$MODE" == "edge" ]]; then
section "Edge Cases — Provider Detection"

OUTPUT=$(cargo test -p agentum-llm-filter --lib -- provider 2>&1)
if echo "$OUTPUT" | grep -q "FAILED"; then
    fail "provider detection" "$(echo "$OUTPUT" | grep FAILED)"
else
    COUNT=$(echo "$OUTPUT" | grep "test result: ok" | grep -oP '\d+ passed' || echo "?")
    pass "provider detection ($COUNT)"
fi

section "Edge Cases — SNI Parser"
OUTPUT=$(cargo test -p agentum-gateway --lib -- sni 2>&1)
if echo "$OUTPUT" | grep -q "FAILED"; then
    fail "SNI parser" "$(echo "$OUTPUT" | grep FAILED)"
else
    COUNT=$(echo "$OUTPUT" | grep "test result: ok" | grep -oP '\d+ passed' || echo "?")
    pass "SNI parser ($COUNT)"
fi

section "Edge Cases — Corporate Proxy URL Parser"
OUTPUT=$(cargo test -p agentum-gateway --lib -- proxy_addr 2>&1)
if echo "$OUTPUT" | grep -q "FAILED"; then
    fail "proxy addr parser" "$(echo "$OUTPUT" | grep FAILED)"
else
    COUNT=$(echo "$OUTPUT" | grep "test result: ok" | grep -oP '\d+ passed' || echo "?")
    pass "proxy addr parser ($COUNT)"
fi

section "Edge Cases — OS Root Store (DLP CA trust)"
OUTPUT=$(cargo test -p agentum-gateway --lib -- root_store 2>&1)
if echo "$OUTPUT" | grep -q "FAILED"; then
    fail "OS root store" "$(echo "$OUTPUT" | grep FAILED)"
else
    pass "OS root store loaded"
fi

section "Edge Cases — Cgroup Detection"
OUTPUT=$(cargo test -p agentum-gateway --lib -- detect_cgroup 2>&1)
if echo "$OUTPUT" | grep -q "FAILED"; then
    fail "cgroup detection" "$(echo "$OUTPUT" | grep FAILED)"
else
    COUNT=$(echo "$OUTPUT" | grep "test result: ok" | grep -oP '\d+ passed' || echo "?")
    pass "cgroup detection ($COUNT)"
fi

section "Edge Cases — SSE Streaming"
OUTPUT=$(cargo test -p agentum-llm-filter --lib -- sse 2>&1)
if echo "$OUTPUT" | grep -q "FAILED"; then
    fail "SSE streaming" "$(echo "$OUTPUT" | grep FAILED)"
else
    COUNT=$(echo "$OUTPUT" | grep "test result: ok" | grep -oP '\d+ passed' || echo "?")
    pass "SSE streaming ($COUNT)"
fi

section "Edge Cases — Rewriter (all providers)"
OUTPUT=$(cargo test -p agentum-llm-filter --lib -- rewriter 2>&1)
if echo "$OUTPUT" | grep -q "FAILED"; then
    fail "rewriter" "$(echo "$OUTPUT" | grep FAILED)"
else
    COUNT=$(echo "$OUTPUT" | grep "test result: ok" | grep -oP '\d+ passed' || echo "?")
    pass "rewriter ($COUNT)"
fi

section "Edge Cases — Two-Gate Evaluation + Cedar"
OUTPUT=$(cargo test -p agentum-llm-filter --lib -- evaluator 2>&1)
if echo "$OUTPUT" | grep -q "FAILED"; then
    fail "evaluator" "$(echo "$OUTPUT" | grep FAILED)"
else
    COUNT=$(echo "$OUTPUT" | grep "test result: ok" | grep -oP '\d+ passed' || echo "?")
    pass "evaluator ($COUNT)"
fi

section "Edge Cases — Confirm LLM Request (false positive prevention)"
OUTPUT=$(cargo test -p agentum-llm-filter --lib -- confirm 2>&1)
if echo "$OUTPUT" | grep -q "FAILED"; then
    fail "confirm_llm_request" "$(echo "$OUTPUT" | grep FAILED)"
else
    COUNT=$(echo "$OUTPUT" | grep "test result: ok" | grep -oP '\d+ passed' || echo "?")
    pass "confirm_llm_request ($COUNT)"
fi

section "Edge Cases — OpenAI Responses API (12 output types)"
OUTPUT=$(cargo test -p agentum-llm-filter --lib -- responses_api 2>&1)
if echo "$OUTPUT" | grep -q "FAILED"; then
    fail "Responses API parser" "$(echo "$OUTPUT" | grep FAILED)"
else
    COUNT=$(echo "$OUTPUT" | grep "test result: ok" | grep -oP '\d+ passed' || echo "?")
    pass "Responses API parser ($COUNT)"
fi

fi

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 4: Proxy Integration Test (requires running dev gateway)
# ═══════════════════════════════════════════════════════════════════════════════

if [[ "$MODE" == "all" || "$MODE" == "proxy" ]]; then
section "Proxy Integration — Live Gateway"

PID_FILE="${ROOT_DIR}/.dev-gateway.pid"
if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    GW_PORT=17070

    # Test 1: Gateway is listening
    if curl -s --max-time 2 -o /dev/null -w "%{http_code}" "http://localhost:$GW_PORT/" 2>/dev/null | grep -qE "200|400|502"; then
        pass "gateway listening on :$GW_PORT"
    else
        fail "gateway not responding" "curl to :$GW_PORT failed"
    fi

    # Test 2: CONNECT proxy works (even without valid upstream)
    RESP=$(curl -s --max-time 5 -x "http://localhost:$GW_PORT" -k "https://httpbin.org/get" 2>&1 || true)
    if echo "$RESP" | grep -q "origin\|error\|agentum"; then
        pass "CONNECT proxy responds"
    else
        skip "CONNECT proxy" "httpbin.org unreachable or proxy error"
    fi

else
    skip "proxy integration" "dev gateway not running (run: bash scripts/dev-llm-filter.sh)"
fi
fi

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 5: Build Verification
# ═══════════════════════════════════════════════════════════════════════════════

if [[ "$MODE" == "all" ]]; then
section "Build Verification"

# Verify dev binary (not release)
BINARY="${ROOT_DIR}/target/debug/agentum-gateway"
if [[ -x "$BINARY" ]]; then
    SIZE=$(du -h "$BINARY" | cut -f1)
    # Debug binaries are typically >100MB, release <30MB
    pass "dev binary exists ($SIZE, debug profile)"
else
    fail "dev binary" "not found at $BINARY"
fi

# Verify no release binary was built
RELEASE="${ROOT_DIR}/target/release/agentum-gateway"
if [[ -x "$RELEASE" ]]; then
    skip "release binary check" "release binary exists (not from this session)"
else
    pass "no release binary (dev-only deployment)"
fi

# Full workspace compilation check
OUTPUT=$(cargo check --workspace --exclude agentum-ebpf 2>&1)
if echo "$OUTPUT" | grep -q "^error"; then
    fail "workspace check" "compilation errors"
else
    pass "workspace compiles clean"
fi
fi

# ═══════════════════════════════════════════════════════════════════════════════
# SUMMARY
# ═══════════════════════════════════════════════════════════════════════════════

echo ""
echo "═══════════════════════════════════"
echo "  Results: $PASS passed, $FAIL failed, $SKIP skipped"
echo "═══════════════════════════════════"

if [[ $FAIL -gt 0 ]]; then
    echo "  SOME TESTS FAILED"
    exit 1
else
    echo "  ALL TESTS PASSED"
    exit 0
fi
