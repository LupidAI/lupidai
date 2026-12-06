# Disaster recovery — three datastores (W4 MISSING-3)

> Operator runbook. Covers backup, restore, restore-ordering, and
> version-skew handling for Agentum's three persistent datastores.
> Grounded in the shipped `docker-compose.yml` image versions
> (Postgres `16-alpine`, ClickHouse `24-alpine`, Scylla `5.4`). Redis is
> a cache/JWT-revocation tier and is **not** a source of truth — it is
> deliberately out of scope for DR (see "Redis" below).
>
> This document describes *procedures and contracts that exist today*. Where
> a control is not yet built, it is called out explicitly under
> "Deferred hardening (NOT built here)" — do not read those as shipped.

## TL;DR

| Store | Role | RPO target | Backup tool | Restore-order |
|-------|------|-----------|-------------|---------------|
| **Postgres 16** | Primary state (agents, policies, identity, tiers, revisions) — **source of truth** | **≈ 0** (WAL/PITR) | `pg_dump` + WAL archiving | **1st** (everything else derives from it) |
| **ClickHouse 24** | Audit events — historical, append-mostly | best-effort snapshot | `BACKUP TABLE` / `clickhouse-backup` | after Postgres; schema self-heals on boot |
| **Scylla 5.4** | Sessions / leases / agent_cache — hot-path, short-lived | best-effort (high tolerance) | `nodetool snapshot` | after Postgres; reconstructible |

- **Postgres is the only RPO-zero store.** Restore it first. Everything else
  either derives from it or self-repairs its schema on the next binary boot.
- **ClickHouse and Scylla are best-effort.** Their schemas evolve at *runtime*
  (not via versioned migration files), so a fresh or partially-restored volume
  converges to the running binary's expected shape on startup. Free-tier audit
  is 30-day auto-purged anyway (`agentum-core/src/tier_limits.rs`), and the
  ClickHouse table itself carries a 365-day TTL
  (`crates/agentum-audit/clickhouse_schema.sql`) — do not promise
  "tamper-evident forever".
- Verify any backup with `scripts/backup_verify.sh` before trusting it (see
  "Verifying a backup" below).

---

## RTO / RPO table (honest tiering)

| Store | RPO (data-loss window) | RTO (time-to-restore) | Why |
|-------|------------------------|-----------------------|-----|
| **Postgres** | **≈ 0** with WAL archiving / PITR; = backup interval with `pg_dump`-only | minutes–low-tens-of-minutes (dump size dependent) | Source of truth. Forward-only migrations re-apply cleanly on the running binary. Losing data here loses tenants/policies/identity. |
| **ClickHouse (audit)** | best-effort — up to your snapshot interval; free-tier rows > 30 days are auto-purged regardless | minutes for the last snapshot; audit is not on the request critical path | Append-mostly historical data. A gap in audit history degrades forensics/reporting but does **not** break enforcement. |
| **Scylla (sessions/leases)** | best-effort — high tolerance; most rows are short-lived and re-establishable | fast (empty keyspace is auto-created on boot; sessions re-establish on next agent/user activity) | Hot-path ephemeral state. A cold Scylla forces sessions/leases to re-establish, not a correctness failure. |

RTO figures are *procedural* (the steps below), not an SLA. Measure against your
own dataset sizes and hardware.

---

## Postgres 16 — RPO-zero source of truth

Postgres holds all primary state: tenants, agents, Cedar policies
(`cedar_policies` — see `policy_backup_restore.md`), identity schema,
customer/tier maps, manifests/revisions, engine credentials. Schema is managed
by **forward-only sqlx migrations** (`migrations/NNN_*.sql`, append-only, never
edited). This matters for restore: a restored dump re-migrates cleanly up to the
running binary's version — there is no down-migration to reconcile.

### Backup — `pg_dump` (baseline)

```bash
# Full logical dump (pair with your existing backup cadence).
# The compose default DSN is postgres://agentum:agentum_secret@postgres:5432/agentum
PGURL="${AGENTUM_DATABASE_URL:-postgres://agentum:agentum_secret@localhost:5432/agentum}"

pg_dump --format=custom --no-owner --no-acl \
  --file "agentum-pg.$(date -u +%Y%m%dT%H%M%SZ).dump" \
  "$PGURL"
```

`--format=custom` (`-Fc`) enables parallel restore (`pg_restore -j`) and
selective table restore. Keep the plain-SQL form (`pg_dump "$PGURL" > x.sql`)
too if you want `psql`-only restore with no `pg_restore` on the recovery host.

> Note: the compose stack also hosts a separate `zitadel` database in the same
> Postgres instance (`infra/postgres-init`). Zitadel is the operator-SSO IdP;
> back it up on the same cadence if you rely on SSO — `pg_dumpall` captures both
> databases at once, or dump `zitadel` explicitly with a second `pg_dump`.

### Backup — WAL archiving / PITR (RPO ≈ 0)

For a near-zero RPO, enable continuous WAL archiving on the Postgres server so
you can point-in-time-recover to any moment between base backups:

```conf
# postgresql.conf on the Postgres server (not a compose override — set on the
# managed instance or via a custom postgres image / mounted config)
wal_level = replica
archive_mode = on
archive_command = 'test ! -f /wal-archive/%f && cp %p /wal-archive/%f'
```

```bash
# Periodic base backup (basis for PITR replay)
pg_basebackup -D /backups/base-$(date -u +%Y%m%dT%H%M%SZ) -Ft -z -X stream "$PGURL"
```

Recover by restoring the base backup, dropping the archived WAL into
`pg_wal`/`restore_command`, and setting `recovery_target_time` to the desired
instant. Follow the PostgreSQL 16 continuous-archiving docs for the exact
`restore_command` / `recovery_target_*` cookbook — the mechanics are standard.

### Restore

```bash
# Cold recovery into a clean instance (custom-format dump)
pg_restore --clean --if-exists --no-owner --no-acl \
  --dbname "$PGURL" \
  agentum-pg.<timestamp>.dump

# Plain-SQL alternative
# psql "$PGURL" < agentum-pg.<timestamp>.sql
```

After restore, start (or restart) the `agentum` binary. Because migrations are
forward-only and idempotent to run, the binary re-applies any migrations newer
than the dump (`make migrate` / `docker compose run --rm agentum migrate`) and
the schema converges to the running version. Then force policy re-warm on every
API replica per `docs/runbooks/policy_backup_restore.md`
(`POST /policies/reload`).

---

## ClickHouse 24 (audit) — best-effort snapshot

The audit store is `ClickHouseAuditStore` writing to `agentum.audit_events`
(HTTP interface on `:8123`, compose DSN
`http://agentum:agentum_secret@clickhouse:8123`, database `agentum`). The base
table is created from `crates/agentum-audit/clickhouse_schema.sql` on first
start, but **the running schema evolves at runtime**: `ensure_schema()`
(`crates/agentum-audit/src/store.rs:4793`) issues
`ALTER TABLE ... ADD COLUMN IF NOT EXISTS ...` on every startup. That runtime
evolution is what makes ClickHouse best-effort-recoverable rather than
migration-locked (see "Version skew" below).

### Backup

Native `BACKUP`/`RESTORE` (ClickHouse 24 supports these first-class):

```bash
# Configure a backup disk in the server config, then:
clickhouse-client --query \
  "BACKUP TABLE agentum.audit_events TO Disk('backups', 'audit_events.$(date -u +%Y%m%dT%H%M%SZ)')"
```

Or the community `clickhouse-backup` tool for freeze/upload to object storage:

```bash
clickhouse-backup create   audit-$(date -u +%Y%m%dT%H%M%SZ)
clickhouse-backup upload   audit-<timestamp>     # to S3/GCS if configured
```

Either approach produces a manifest + data parts. `scripts/backup_verify.sh`
checks for that manifest and for a present-and-readable `audit_events` table.

### Restore

```bash
clickhouse-client --query \
  "RESTORE TABLE agentum.audit_events FROM Disk('backups', 'audit_events.<timestamp>')"
# or:  clickhouse-backup restore audit-<timestamp>
```

Restore can precede the binary start; on the next boot `ensure_schema()` adds
any columns the running binary expects that the restored data lacks (see below).

---

## Scylla 5.4 (sessions / leases) — best-effort / reconstructible

Scylla holds hot-path ephemeral state in keyspace `agentum`:
`sessions`, `credential_leases`, `agent_cache`. The keyspace and tables are
created idempotently on connect —
`CREATE KEYSPACE/TABLE IF NOT EXISTS` in
`crates/agentum-scylla/src/connection.rs:186-279` — with tolerant
`ADD COLUMN IF NOT EXISTS` for column evolution. Because these rows are
short-lived and re-establishable, RPO tolerance is high: a cold Scylla is
recreated empty on boot and sessions/leases re-establish on the next
agent/user activity.

### Backup

```bash
# Flush + snapshot the whole keyspace (hard-links SSTables under each table's
# snapshots/ dir — cheap, no full copy). Run inside the scylla container/host.
nodetool snapshot agentum -t "agentum-$(date -u +%Y%m%dT%H%M%SZ)"

# Snapshot files land under:
#   /var/lib/scylla/data/<keyspace>/<table>-<uuid>/snapshots/<tag>/
```

Copy those snapshot directories off-box for durable retention.

### Restore

Restoring Scylla is usually unnecessary (empty keyspace auto-recreates on boot).
When you *do* need to recover specific session/lease rows, place the snapshot
SSTables back into the corresponding table directory and run
`nodetool refresh agentum <table>`, or use `sstableloader` to stream them in.
The keyspace/table DDL is recreated by the binary on connect, so you only ever
restore data, never schema.

---

## Redis (cache / JWT revocation) — out of scope for DR

Redis (`7-alpine`) is an L2 cache and JWT-revocation blocklist with an AOF
(`appendonly yes`, `appendfsync everysec`). It is **not** a source of truth:
the cache repopulates from Postgres on miss, and the revocation set is
re-derived from suspended-agent state in Postgres. A lost Redis volume costs a
brief cache-cold window and (worst case) a short re-propagation delay for
revocations — not durable data. No DR procedure is required; if you want
belt-and-suspenders durability, back up the AOF file with the Postgres cadence.

---

## Three-store restore order + consistency

Restore in strict order so derived stores converge against authoritative state:

1. **Postgres first.** It is the source of truth. Restore the dump / PITR to the
   target instant, run migrations to the running binary's version, reload
   policies. Nothing else is trustworthy until Postgres is up.
2. **ClickHouse next (optional).** Restore the audit snapshot if forensic
   continuity matters. On binary start, `ensure_schema()` adds any missing
   columns. A gap here is a reporting gap, not an enforcement failure.
3. **Scylla last (usually skip).** Let it auto-create the empty keyspace on
   boot; sessions/leases re-establish. Restore SSTables only if you need
   specific hot-path rows back.

**Consistency note:** there is no cross-store distributed transaction. Postgres
is authoritative; ClickHouse/Scylla lag and converge. After a mixed-store
recovery, a small window of audit rows may reference agents/policies whose
Postgres rows were rolled back — this is expected and harmless (audit is
append-only history, not live state). Enforcement always reads live state from
Postgres-derived bundles, never from audit or session history.

---

## Version skew & upgrade / rollback

Agentum's engine planes (`agentum-pdp` sidecar, endpoint `shield`/`shield-proxy`)
are versioned binaries that talk to central over documented, additive-compatible
contracts. The contracts that exist **today**:

### 1. Heartbeat protocol-version fence (exists)

The engine stamps `ENGINE_PROTOCOL_VERSION = 1`
(`crates/agentum-pdp/src/heartbeat.rs:42`) on every heartbeat. Central rejects
any heartbeat whose version falls outside its supported range
`[ENGINE_PROTOCOL_MIN_SUPPORTED, ENGINE_PROTOCOL_VERSION]`
(`crates/agentum-api/src/routes/launcher.rs:1108-1114`) with a 400. Both bounds
are `1` today; bumping the protocol requires coordinating **both** ends. This
fence is what prevents an out-of-range engine from being treated as healthy.

### 2. Signed `EngineConfig.config_version` (exists)

Enrolled engines carry a signed `EngineConfig` whose `config_version: u32`
(`crates/agentum-pdp/src/engine_creds.rs:64`) versions the credential/config
envelope. It is durable and travels with the enrollment. (See "Deferred
hardening" for the not-yet-built enforcement gate around it.)

### 3. Additive `EnforcementBundle` + `content_hash()` (exists)

The bundle is the PDP contract (no PDP Postgres pool — L01–L03). It is
serde-additive: new fields use `#[serde(default)]` so a newer central can ship a
bundle an older engine can still deserialize (unknown-to-old fields are ignored;
missing-in-old fields default). The bundle carries a `content_hash()`
(`crates/agentum-pdp/src/state.rs:827`); the engine reports the applied hash via
`bundle_content_hash()` (`crates/agentum-pdp/src/engine.rs:1284`) on each
heartbeat, so central can detect an engine running a stale bundle. Within the
protocol range, a bundle is forward/backward additive-compatible.

### Engine binary upgrade / rollback shape (today)

- **Upgrade:** deploy the new engine binary; it enrolls (or refreshes) and pulls
  the current bundle. Because the bundle is additive and the protocol is fenced,
  a newer engine reads an older-central bundle and vice-versa within
  `[MIN, VERSION]`.
- **Rollback:** redeploy the previous binary. The previous binary re-pulls a
  bundle; as long as central's protocol range still includes the old version,
  it is accepted. If a future protocol bump has raised
  `ENGINE_PROTOCOL_MIN_SUPPORTED` above the rolled-back binary's version, that
  binary's heartbeats 400 and it will be treated as unhealthy — coordinate
  protocol bumps with your rollback window.

### Datastore version skew (schema self-heal)

- **Postgres:** forward-only. A newer binary migrates the DB forward; you cannot
  run an older binary against a newer schema (it would expect columns it lacks
  knowledge of, or vice-versa). Roll the binary and the schema together;
  restore-then-migrate always converges up.
- **ClickHouse:** additive runtime evolution. Restoring **old** audit data under
  a **newer** binary is safe — `ensure_schema()` `ADD COLUMN IF NOT EXISTS`s the
  new columns in, and old rows default them. The reverse (new-shaped data under
  an older binary) is *not* guaranteed: the old binary simply won't read/write
  the newer columns. Prefer restoring under a binary at least as new as the one
  that wrote the backup.
- **Scylla:** same additive `IF NOT EXISTS` posture; keyspace/tables recreate on
  boot, columns are added tolerantly. Cold-start is always safe.

### Deferred hardening (NOT built here)

These are explicit follow-ups, not shipped controls — do not assume they exist:

- **Per-store stored schema-version markers.** ClickHouse/Scylla evolve their
  schema implicitly on boot; there is no persisted "schema at version N" marker
  in those stores to detect/refuse a dangerous downgrade automatically.
- **A `config_version` enforcement gate.** `config_version` is carried and
  signed but there is no central-side gate that *rejects* an engine on
  config-version mismatch (only the protocol-version fence rejects today).
- **A `lupid engine upgrade` / `lupid engine rollback` CLI.** Upgrade/rollback
  is currently "redeploy the binary + it re-enrolls/re-pulls". A first-class
  CLI that orchestrates version pinning, staged rollout, and coordinated
  protocol bumps is not built.

---

## Verifying a backup

`scripts/backup_verify.sh` is a portable, env-var-driven verification aid (not an
automated backup system). It:

- restores a `pg_dump` into a **scratch** database and does a row-count sanity
  check (never touches the live DB);
- confirms a ClickHouse backup manifest exists and that `audit_events` is
  present/queryable;
- confirms the Scylla snapshot directory exists and is non-empty.

It **skips cleanly** when a store is unreachable or its env vars are unset, and
`--help` runs with no live DBs. Run it against your latest backups before you
trust them:

```bash
scripts/backup_verify.sh --help          # usage; no DB needed
scripts/backup_verify.sh --all           # verify every store for which env is set
scripts/backup_verify.sh --postgres      # just the pg restore-into-scratch check
```

See the script's `--help` for the full env-var list.
