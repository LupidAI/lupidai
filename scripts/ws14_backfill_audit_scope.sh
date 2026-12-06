#!/usr/bin/env bash
# WS-14 — one-shot backfill of `workspace_id` / `project_id` on the two
# ClickHouse audit tables (`audit_events`, `endpoint_audit_events`) for
# rows persisted before WS-14 shipped.
#
# Forward-only writes after this commit always populate the columns via
# the WS-21 `AgentResolver`. This script only addresses *historical*
# rows whose columns are NULL.
#
# Operational contract (per spec Open Q4):
#   * Kicks off async ClickHouse mutations and RETURNS — does NOT wait
#     for them to finish. Operators monitor progress via
#     `SELECT * FROM system.mutations WHERE not is_done`.
#   * Idempotent: re-running is safe (mutations are no-ops on rows whose
#     `workspace_id` / `project_id` already match) but wastes server
#     work; only run once per environment.
#   * Test-data-grade per spec assumption A8. Production runs should
#     wrap in a maintenance window and verify the mutation count is
#     bounded.
#
# Required env:
#   AGENTUM_PG_URL          — psql connection string for the API
#                             Postgres (used to dump `(agent_id,
#                             workspace_id, project_id)` from `agents`).
#   AGENTUM_CLICKHOUSE_URL  — clickhouse-client connection string
#                             (e.g. `http://default@localhost:8123`).
#   AGENTUM_CH_DATABASE     — ClickHouse database (default: `default`).
#
# Optional:
#   BATCH_SIZE              — rows per ClickHouse mutation (default 100).
#                             100 keeps the `WHERE agent_id IN (...)`
#                             clause well under ClickHouse's query-size
#                             cap while keeping mutation overhead low.

set -euo pipefail

: "${AGENTUM_PG_URL:?AGENTUM_PG_URL required}"
: "${AGENTUM_CLICKHOUSE_URL:?AGENTUM_CLICKHOUSE_URL required}"
CH_DB="${AGENTUM_CH_DATABASE:-default}"
BATCH_SIZE="${BATCH_SIZE:-100}"

echo "WS-14 backfill: dumping (agent_id, workspace_id, project_id) from Postgres..." >&2

TMP_CSV="$(mktemp -t ws14_backfill.XXXXXX.csv)"
trap 'rm -f "$TMP_CSV"' EXIT

# Dump only agents that have BOTH a workspace and a project — rows
# missing either are intentionally left NULL on the audit side. The
# `COPY ... TO STDOUT WITH CSV HEADER` form is the canonical psql
# bulk-export shape and is safe against shell quoting.
psql "$AGENTUM_PG_URL" -v ON_ERROR_STOP=1 -c "\
  COPY (
    SELECT a.agent_id::text, p.workspace_id::text, a.project_id::text
    FROM agents a
    INNER JOIN projects p ON p.project_id = a.project_id
    WHERE a.project_id IS NOT NULL
  ) TO STDOUT WITH CSV HEADER
" > "$TMP_CSV"

ROWS=$(($(wc -l < "$TMP_CSV") - 1))
echo "WS-14 backfill: dumped ${ROWS} agents from Postgres" >&2

if [ "$ROWS" -le 0 ]; then
    echo "WS-14 backfill: no rows to backfill; exiting" >&2
    exit 0
fi

# Helper: send a single SQL statement to ClickHouse via curl. We use
# the HTTP interface (universal, no `clickhouse-client` dep needed) and
# rely on ClickHouse's `?database=` query param to bind the DB.
ch_query() {
    local sql="$1"
    curl --fail --silent --show-error \
        --data-binary "$sql" \
        "${AGENTUM_CLICKHOUSE_URL%/}/?database=${CH_DB}" \
        > /dev/null
}

# Build mutations in batches of $BATCH_SIZE. Each batch issues two
# mutations (one per table); the IN-list groups updates so a single
# server-side mutation rewrites many rows at once.
#
# Per spec: kick off and don't wait. ClickHouse executes mutations
# asynchronously; we rely on `system.mutations` for progress and on
# `ALTER TABLE ... UPDATE` returning fast.

batch_count=0
buffered=0
declare -a AGENT_IDS=()
declare -a WORKSPACE_IDS=()
declare -a PROJECT_IDS=()

flush_batch() {
    if [ "${#AGENT_IDS[@]}" -eq 0 ]; then
        return
    fi

    # Build IN-list literals + per-agent UPDATE expressions. The simplest
    # correct shape: one mutation per (workspace, project) tuple. Each
    # batch is uniform-or-tiny so we issue per-agent mutations inside a
    # single curl roundtrip via `;` separators.
    local sql_audit=""
    local sql_endpoint=""
    for i in "${!AGENT_IDS[@]}"; do
        local aid="${AGENT_IDS[$i]}"
        local wid="${WORKSPACE_IDS[$i]}"
        local pid="${PROJECT_IDS[$i]}"
        # `audit_events` stores workspace_id / project_id as Nullable(String)
        # — quote the literal.
        sql_audit+="ALTER TABLE audit_events UPDATE \
            workspace_id = '${wid}', project_id = '${pid}' \
            WHERE agent_id = '${aid}' \
              AND (workspace_id IS NULL OR project_id IS NULL); "
        # `endpoint_audit_events` stores them as Nullable(UUID) — UUID
        # literals are bare (no quotes), and `agent_id` is also UUID.
        sql_endpoint+="ALTER TABLE endpoint_audit_events UPDATE \
            workspace_id = toUUID('${wid}'), project_id = toUUID('${pid}') \
            WHERE agent_id = toUUID('${aid}') \
              AND (workspace_id IS NULL OR project_id IS NULL); "
    done

    ch_query "$sql_audit" || echo "WS-14 backfill: audit_events batch failed (continuing)" >&2
    ch_query "$sql_endpoint" || echo "WS-14 backfill: endpoint_audit_events batch failed (continuing)" >&2

    batch_count=$((batch_count + 1))
    AGENT_IDS=()
    WORKSPACE_IDS=()
    PROJECT_IDS=()
    buffered=0
}

# Skip CSV header line.
{
    read -r _header
    while IFS=',' read -r aid wid pid; do
        # Strip any quoting from psql CSV output (UUIDs never contain
        # special chars but be defensive).
        aid="${aid//\"/}"
        wid="${wid//\"/}"
        pid="${pid//\"/}"
        if [ -z "$aid" ] || [ -z "$wid" ] || [ -z "$pid" ]; then
            continue
        fi
        AGENT_IDS+=("$aid")
        WORKSPACE_IDS+=("$wid")
        PROJECT_IDS+=("$pid")
        buffered=$((buffered + 1))
        if [ "$buffered" -ge "$BATCH_SIZE" ]; then
            flush_batch
        fi
    done
} < "$TMP_CSV"

flush_batch

echo "WS-14 backfill: kicked off mutations in ${batch_count} batches" >&2
echo "WS-14 backfill: monitor progress with:" >&2
echo "  curl '${AGENTUM_CLICKHOUSE_URL%/}/?query=SELECT+*+FROM+system.mutations+WHERE+not+is_done'" >&2
echo "WS-14 backfill: done dispatching" >&2
