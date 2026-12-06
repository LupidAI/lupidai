# Cedar policy backup & restore (ADR-0009)

> Operator runbook. Applies to deployments running ADR-0009 Phase 4+
> (`policy_storage_backend = postgres`). For pre-migration deployments
> (`backend = fs`), the legacy `tar czf policies.tar.gz policies/`
> procedure is still valid — see "Legacy: backend=fs" below.

## TL;DR

Cedar policies live in the Postgres `cedar_policies` table. Back up
the table with the rest of the primary-state database; restore by
running the standard `pg_dump`/`pg_restore` round-trip and then
hitting `POST /policies/reload` on each API replica so the running
engines re-warm.

```bash
# Daily backup (pair with your existing PG backup cadence)
pg_dump --table=cedar_policies "$PGURL" > cedar_policies.$(date -u +%Y%m%dT%H%M%SZ).sql

# Restore (cluster cold start; primary DB rolled back to the snapshot)
psql "$PGURL" < cedar_policies.<timestamp>.sql

# After restore, force every API replica to refresh from DB.
for host in api-0 api-1 api-2; do
  curl -fsSL -XPOST -H "Authorization: Bearer $ADMIN_JWT" \
       "https://$host/api/v1/policies/reload"
done
```

## What changed at Phase 4 cutover

Before ADR-0009: every policy was a `.cedar` file under
`/var/agentum/policies/<tenant>/<agent>.cedar`. The backup was a
tarball of that directory plus a `meta.json` sidecar per policy.

After Phase 4 cutover (`policy_storage_backend = postgres`):

| Concern             | Pre-migration                     | Post-migration                                     |
| ------------------- | --------------------------------- | -------------------------------------------------- |
| Source of truth     | `policies/` directory             | `cedar_policies` table                             |
| Backup primitive    | `tar czf`                         | `pg_dump`                                          |
| RPO                 | depends on FS snapshot cadence    | inherits Postgres WAL retention                    |
| Restore primitive   | `tar xzf` + `POST /policies/reload` | `pg_restore` + `POST /policies/reload`           |
| Cross-replica fanout | manual per-host reload            | DB trigger fires `pg_notify` automatically (094)   |

The FS mirror is **off by default** under `backend=postgres`. If
your deployment has `AGENTUM_CEDAR_FS_MIRROR=force_on`, the
filesystem is a redundant copy — back it up if you want a second
restore lane, but treat the DB as canonical for RPO/RTO calculations.

## Backup procedure

### Online / live cluster

```bash
# Logical dump of just the cedar_policies table (compact, easy to diff).
pg_dump \
  --table=cedar_policies \
  --column-inserts \
  --no-owner --no-privileges \
  "$PGURL" \
  > cedar_policies.$(date -u +%Y%m%dT%H%M%SZ).sql
```

- `--column-inserts` makes the dump human-readable so you can grep
  for a tenant's row when triaging.
- The `cedar_policies` table is small (KB-MB scale, not GB). A daily
  full dump is cheap and orthogonal to the cluster-wide PG backup
  schedule.
- For Helm deployments, pair this with the existing
  `agentum-postgres-backup` CronJob (`docs/architecture/SYSTEM_MAP.md`
  → `postgres backup`).

### Air-gapped / signed-bundle workflow

Same `pg_dump` invocation; ship the resulting `.sql` file alongside
the configured Rekor bundle. The `agentum airgap bundle` command
(M08) automatically includes `cedar_policies` in its dump set.

## Restore procedure

### Full-cluster restore from PG backup

If you restored the entire Postgres cluster from a PITR snapshot,
`cedar_policies` is already there. Skip ahead to "Refresh running
replicas".

### Partial restore — just the cedar_policies table

```bash
# Drop the existing table (or rename it as a safety net first).
psql "$PGURL" -c 'BEGIN; DROP TABLE cedar_policies; COMMIT;'

# Load the dump.
psql "$PGURL" < cedar_policies.<timestamp>.sql
```

`pg_dump --table=cedar_policies` includes the migration 094 trigger
definition, so once the rows land the LISTEN/NOTIFY fan-out resumes
automatically.

### Refresh running replicas

The in-memory `PolicyEngine` caches the policy set per replica.
After a restore, it's still serving from the pre-restore state until
a reload trigger fires. Two ways to force a reload:

1. **HTTP** (recommended): hit `POST /api/v1/policies/reload` on
   every API replica. The endpoint is SuperAdmin-only and idempotent;
   it reloads via the store and bumps the generation counter so the
   decision cache invalidates.

2. **Restart**: rolling-restart the API deployment. The startup
   pre-warm path (`AppState::new` → `reload_all_from_store`) covers
   the same ground.

Path (1) is faster and doesn't drop in-flight requests.

### Single-tenant restore

If only one tenant's policies were corrupted (rare — typically
operator error):

```sql
-- Inspect the dump for that tenant only.
grep "INSERT INTO public.cedar_policies VALUES ('<tenant_uuid>'" \
  cedar_policies.<timestamp>.sql

-- Re-insert just that tenant.
psql "$PGURL" -c "
DELETE FROM cedar_policies WHERE tenant_id = '<tenant_uuid>';
\\i /tmp/<tenant-uuid>.sql
"
```

Then `POST /api/v1/policies/reload` (or wait up to 30s for the
gateway's poll backstop to converge — see policy_distribution.rs).

## Verification

After any restore, run:

```bash
# 1. Row count matches expectation.
psql "$PGURL" -c "SELECT count(*) FROM cedar_policies;"

# 2. The dual-write validator (running on every API replica when
#    backend=postgres) should report zero drift within the next
#    60-second tick. Scrape from Prometheus:
curl -sS "http://prometheus:9090/api/v1/query?query=agentum_cedar_policy_dual_write_drift_total"

# 3. Decision smoke test for at least one canary tenant.
agentum policy simulate \
  --agent-id <canary_agent_uuid> \
  --action tool:read \
  --resource api
```

Drift counters with non-zero `db_only` after restore are expected
under `AGENTUM_CEDAR_FS_MIRROR=force_on` until the FS mirror is
re-synced; the FS-mirror gate (Phase 6) keeps the DB authoritative
either way.

## Rollback / disaster recovery

The cluster-level RTO depends on your Postgres recovery target —
`cedar_policies` adds no incremental work to the standard PG
restore. The data is **always recoverable** because the
`policies_dir` mirror retention is a deployment knob, not a
correctness requirement; even if the FS mirror is irretrievably
lost, the DB is enough.

### Worst case: DB AND FS both lost

If you have neither a PG backup nor an FS mirror (don't let this
happen), policies must be reconstructed from:

1. **Bundle source** (GitOps): `agentum policy bundle sync
   --tenant-id <tenant>` re-applies the bundle from the source-of-
   truth repo into `cedar_policies`.
2. **Default-permit fallback**: agents registered without a policy
   get the `default_permit` policy written by `routes/sdk.rs`. This
   is OBSERVE-mode safe; enforce-mode deployments will deny until
   policies are restored.
3. **Audit log replay**: every `PolicyUpdated` audit event in
   ClickHouse carries the `policy_hash` and the source bytes
   (G-1 / G-7). Reconstructing from audit is slow but doable.

### Rollback to backend=fs mode

If a Phase 4 cutover has to be reverted:

1. Stop API replicas.
2. Set `policy_storage_backend = fs` in `agentum.yaml`.
3. Set `AGENTUM_CEDAR_FS_MIRROR=force_on` so the FS mirror was up to
   date through the soak. If it wasn't, run the backfill in reverse:

   ```bash
   # Export every row to .cedar files.
   psql "$PGURL" -t -A -F$'\t' -c "
     SELECT tenant_id, agent_id, cedar_source FROM cedar_policies
   " | while IFS=$'\t' read -r tenant agent source; do
     if [ "$tenant" = "00000000-0000-0000-0000-000000000001" ]; then
       dir=/var/agentum/policies
     else
       dir=/var/agentum/policies/$tenant
       mkdir -p "$dir"
     fi
     printf '%s' "$source" > "$dir/$agent.cedar"
   done
   ```

4. Start API replicas. The FS pre-warm path takes over.

## Legacy: backend=fs

For deployments still running `policy_storage_backend = fs`:

```bash
# Backup
tar czf agentum-policies-$(date -u +%Y%m%dT%H%M%SZ).tgz \
  /var/agentum/policies

# Restore
tar xzf agentum-policies-<timestamp>.tgz -C /
for host in api-0 api-1 api-2; do
  curl -fsSL -XPOST -H "Authorization: Bearer $ADMIN_JWT" \
       "https://$host/api/v1/policies/reload"
done
```

This path is preserved indefinitely — there's no forced cutover.
But all new operability work assumes `backend=postgres`.

## Related

- `docs/decisions/ADR-0009-cedar-policy-postgres-store.md` — design rationale
- `migrations/094_cedar_policies.sql` — schema + trigger
- `crates/agentum-api/src/cedar_policy_write.rs` — dual-write + validator + dispatch helpers
- `crates/agentum-api/src/routes/admin_policies.rs` — backfill endpoint
