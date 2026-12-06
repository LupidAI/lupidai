#!/usr/bin/env bash
#
# backup_verify.sh — verify that Agentum datastore backups are restorable /
# consistent. Verification aid ONLY; it does not create or manage backups.
#
# Companion to docs/runbooks/disaster_recovery.md. Covers the three persistent
# datastores:
#   Postgres   (primary state — source of truth)      : restore into a SCRATCH db
#   ClickHouse (audit events — best-effort snapshot)   : manifest + table present
#   Scylla     (sessions/leases — reconstructible)     : snapshot dir non-empty
#
# Design contract (matches the test-env conventions):
#   * Env-var driven — connection details come from the environment, like the
#     runtime. Nothing is hard-coded to a live host.
#   * Skip-CLEAN — if a store's env is unset OR the store/tool is unreachable,
#     that check is SKIPPED (not failed). Missing infra != a bad backup.
#   * The Postgres check restores into a throwaway scratch database and drops
#     it afterward. It NEVER writes to the live database.
#   * `--help` runs with no live DBs and no external tools.
#
# Exit codes:
#   0  all attempted checks passed (skipped checks do not fail the run)
#   1  at least one attempted check FAILED (a backup looked bad)
#   2  usage / argument error
#
set -euo pipefail

SCRIPT_NAME="$(basename "$0")"

# ── Tunables (all overridable via env) ───────────────────────────────────────
# Postgres
PG_URL="${AGENTUM_DATABASE_URL:-${DATABASE_URL:-}}"          # live server DSN (for scratch restore target)
PG_BACKUP_FILE="${AGENTUM_PG_BACKUP_FILE:-}"                 # path to pg_dump output (.dump custom or .sql)
PG_SCRATCH_DB="${AGENTUM_PG_SCRATCH_DB:-agentum_bkverify_scratch}"
PG_MIN_ROWS="${AGENTUM_PG_MIN_ROWS:-1}"                      # min rows expected in the sanity table
PG_SANITY_TABLE="${AGENTUM_PG_SANITY_TABLE:-agents}"        # table to row-count after restore

# ClickHouse
CH_URL="${AGENTUM_CLICKHOUSE_URL:-}"                         # http://user:pass@host:8123
CH_DATABASE="${AGENTUM_CLICKHOUSE_DATABASE:-agentum}"
CH_BACKUP_MANIFEST="${AGENTUM_CH_BACKUP_MANIFEST:-}"         # path to a backup manifest / dir to check for

# Scylla
SCYLLA_SNAPSHOT_DIR="${AGENTUM_SCYLLA_SNAPSHOT_DIR:-}"       # path to a nodetool snapshot dir

# ── Output helpers ───────────────────────────────────────────────────────────
log()  { printf '%s\n' "$*" >&2; }
pass() { printf 'PASS  %s\n' "$*" >&2; }
fail() { printf 'FAIL  %s\n' "$*" >&2; }
skip() { printf 'SKIP  %s\n' "$*" >&2; }

FAILURES=0
ATTEMPTED=0

usage() {
  cat <<'EOF'
backup_verify.sh — verify Agentum datastore backups are restorable/consistent.

USAGE:
  backup_verify.sh [--all | --postgres | --clickhouse | --scylla] [--help]

MODES (default: --all):
  --all         Verify every store for which the required env vars are set.
  --postgres    Restore a pg_dump into a scratch DB + row-count sanity.
  --clickhouse  Check the audit backup manifest + audit_events table presence.
  --scylla      Check the Scylla snapshot directory is present + non-empty.
  --help, -h    Show this usage and exit 0 (no DB / no tools required).

BEHAVIOUR:
  * Env-var driven; nothing is hard-coded to a live host.
  * Skip-CLEAN: unset env OR an unreachable store/tool is SKIPPED, not failed.
  * The Postgres check restores into a THROWAWAY scratch DB and drops it after.
    It never writes to the live database.

ENVIRONMENT VARIABLES:
  Postgres
    AGENTUM_DATABASE_URL / DATABASE_URL   Live server DSN (scratch-restore target).
    AGENTUM_PG_BACKUP_FILE                Path to pg_dump output (.dump or .sql).
    AGENTUM_PG_SCRATCH_DB                 Scratch DB name (default: agentum_bkverify_scratch).
    AGENTUM_PG_SANITY_TABLE               Table to row-count (default: agents).
    AGENTUM_PG_MIN_ROWS                   Minimum rows expected (default: 1).

  ClickHouse
    AGENTUM_CLICKHOUSE_URL                http://user:pass@host:8123
    AGENTUM_CLICKHOUSE_DATABASE           Database name (default: agentum).
    AGENTUM_CH_BACKUP_MANIFEST            Path to a backup manifest file/dir to check.

  Scylla
    AGENTUM_SCYLLA_SNAPSHOT_DIR           Path to a nodetool snapshot directory.

EXIT CODES:
  0  all attempted checks passed (skips do not fail the run)
  1  at least one attempted check FAILED
  2  usage / argument error

See docs/runbooks/disaster_recovery.md for the full DR procedure.
EOF
}

# ── Reachability probes (return non-zero => skip cleanly) ────────────────────

# Derive a psql-usable DSN pointed at a specific database name, swapping the
# path component of the given base URL.
pg_dsn_for_db() {
  # $1 = base DSN, $2 = target db name
  local base="$1" db="$2"
  # Strip an existing /dbname (and any ?query) then append the target db.
  local stripped="${base%%\?*}"
  stripped="${stripped%/*}"
  printf '%s/%s' "$stripped" "$db"
}

check_postgres() {
  if [[ -z "$PG_URL" ]]; then
    skip "postgres: AGENTUM_DATABASE_URL/DATABASE_URL unset"
    return 0
  fi
  if [[ -z "$PG_BACKUP_FILE" ]]; then
    skip "postgres: AGENTUM_PG_BACKUP_FILE unset (nothing to verify)"
    return 0
  fi
  if ! command -v psql >/dev/null 2>&1; then
    skip "postgres: psql not installed"
    return 0
  fi
  if [[ ! -f "$PG_BACKUP_FILE" ]]; then
    skip "postgres: backup file not found: $PG_BACKUP_FILE"
    return 0
  fi
  if ! psql "$PG_URL" -tAc 'SELECT 1' >/dev/null 2>&1; then
    skip "postgres: server unreachable at the configured DSN"
    return 0
  fi

  ATTEMPTED=$((ATTEMPTED + 1))
  local admin_dsn scratch_dsn rc=0
  admin_dsn="$PG_URL"
  scratch_dsn="$(pg_dsn_for_db "$PG_URL" "$PG_SCRATCH_DB")"

  # Fresh scratch DB (drop any leftover from a prior interrupted run).
  psql "$admin_dsn" -v ON_ERROR_STOP=1 -q \
    -c "DROP DATABASE IF EXISTS \"$PG_SCRATCH_DB\";" \
    -c "CREATE DATABASE \"$PG_SCRATCH_DB\";" >/dev/null 2>&1 || {
      fail "postgres: could not create scratch DB $PG_SCRATCH_DB"
      FAILURES=$((FAILURES + 1))
      return 0
    }

  # Restore according to file shape: custom-format => pg_restore, else psql.
  case "$PG_BACKUP_FILE" in
    *.dump|*.custom|*.pgc)
      if command -v pg_restore >/dev/null 2>&1; then
        pg_restore --no-owner --no-acl --dbname "$scratch_dsn" "$PG_BACKUP_FILE" >/dev/null 2>&1 || rc=$?
      else
        skip "postgres: pg_restore not installed for custom-format dump"
        psql "$admin_dsn" -q -c "DROP DATABASE IF EXISTS \"$PG_SCRATCH_DB\";" >/dev/null 2>&1 || true
        ATTEMPTED=$((ATTEMPTED - 1))
        return 0
      fi
      ;;
    *)
      psql "$scratch_dsn" -q -f "$PG_BACKUP_FILE" >/dev/null 2>&1 || rc=$?
      ;;
  esac

  # pg_restore can return non-zero on benign warnings; treat the row-count as
  # the authoritative signal but note a hard restore error.
  local rows=""
  rows="$(psql "$scratch_dsn" -tAc \
    "SELECT count(*) FROM \"$PG_SANITY_TABLE\";" 2>/dev/null || true)"

  # Clean up the scratch DB regardless of outcome.
  psql "$admin_dsn" -q -c "DROP DATABASE IF EXISTS \"$PG_SCRATCH_DB\";" >/dev/null 2>&1 || true

  if [[ -z "$rows" ]]; then
    fail "postgres: restore produced no readable '$PG_SANITY_TABLE' table (restore rc=$rc)"
    FAILURES=$((FAILURES + 1))
    return 0
  fi
  if (( rows < PG_MIN_ROWS )); then
    fail "postgres: '$PG_SANITY_TABLE' has $rows rows (< AGENTUM_PG_MIN_ROWS=$PG_MIN_ROWS)"
    FAILURES=$((FAILURES + 1))
    return 0
  fi
  pass "postgres: restored into scratch DB; '$PG_SANITY_TABLE' has $rows rows"
}

check_clickhouse() {
  if [[ -z "$CH_URL" ]]; then
    skip "clickhouse: AGENTUM_CLICKHOUSE_URL unset"
    return 0
  fi
  if ! command -v curl >/dev/null 2>&1; then
    skip "clickhouse: curl not installed"
    return 0
  fi

  # Manifest presence (optional but recommended).
  if [[ -n "$CH_BACKUP_MANIFEST" ]]; then
    if [[ -e "$CH_BACKUP_MANIFEST" ]]; then
      log "      clickhouse: backup manifest present: $CH_BACKUP_MANIFEST"
    else
      ATTEMPTED=$((ATTEMPTED + 1))
      fail "clickhouse: backup manifest missing: $CH_BACKUP_MANIFEST"
      FAILURES=$((FAILURES + 1))
      return 0
    fi
  else
    skip "clickhouse: AGENTUM_CH_BACKUP_MANIFEST unset (manifest check skipped)"
  fi

  # Reachability + table presence.
  if ! curl -fsS --max-time 5 "${CH_URL%/}/ping" >/dev/null 2>&1; then
    skip "clickhouse: server unreachable (ping failed)"
    return 0
  fi

  ATTEMPTED=$((ATTEMPTED + 1))
  local q count=""
  q="SELECT count(*) FROM ${CH_DATABASE}.audit_events"
  count="$(curl -fsS --max-time 15 "${CH_URL%/}/" --data-urlencode "query=${q}" 2>/dev/null || true)"
  count="${count//[$'\t\r\n ']/}"

  if [[ -z "$count" ]]; then
    fail "clickhouse: ${CH_DATABASE}.audit_events not present/queryable after restore"
    FAILURES=$((FAILURES + 1))
    return 0
  fi
  pass "clickhouse: ${CH_DATABASE}.audit_events present ($count rows)"
}

check_scylla() {
  if [[ -z "$SCYLLA_SNAPSHOT_DIR" ]]; then
    skip "scylla: AGENTUM_SCYLLA_SNAPSHOT_DIR unset"
    return 0
  fi
  if [[ ! -d "$SCYLLA_SNAPSHOT_DIR" ]]; then
    skip "scylla: snapshot dir not present: $SCYLLA_SNAPSHOT_DIR"
    return 0
  fi

  ATTEMPTED=$((ATTEMPTED + 1))
  # A valid snapshot dir must contain at least one SSTable data component.
  local n=0
  n="$(find "$SCYLLA_SNAPSHOT_DIR" -type f \( -name '*-Data.db' -o -name '*Data.db' -o -name '*.db' \) 2>/dev/null | wc -l | tr -d '[:space:]')"
  if [[ -z "$n" || "$n" -eq 0 ]]; then
    fail "scylla: snapshot dir '$SCYLLA_SNAPSHOT_DIR' contains no SSTable data files"
    FAILURES=$((FAILURES + 1))
    return 0
  fi
  pass "scylla: snapshot dir non-empty ($n SSTable files)"
}

# ── Argument parsing ─────────────────────────────────────────────────────────
MODE="all"
if [[ $# -gt 0 ]]; then
  case "$1" in
    --help|-h) usage; exit 0 ;;
    --all)        MODE="all" ;;
    --postgres)   MODE="postgres" ;;
    --clickhouse) MODE="clickhouse" ;;
    --scylla)     MODE="scylla" ;;
    *)
      log "$SCRIPT_NAME: unknown argument: $1"
      log "Try '$SCRIPT_NAME --help'."
      exit 2
      ;;
  esac
fi

log "== Agentum backup verification ($MODE) =="

case "$MODE" in
  all)        check_postgres; check_clickhouse; check_scylla ;;
  postgres)   check_postgres ;;
  clickhouse) check_clickhouse ;;
  scylla)     check_scylla ;;
esac

log "== summary: attempted=$ATTEMPTED failed=$FAILURES =="
if (( ATTEMPTED == 0 )); then
  log "note: no checks ran — set the store env vars (see --help) to verify a backup."
fi

if (( FAILURES > 0 )); then
  exit 1
fi
exit 0
