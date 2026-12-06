# ADR-0009: Cedar policies move from filesystem to Postgres

| Status | Date | Authors |
|---|---|---|
| Accepted — Implemented (Phases 0–8 shipped; FS-mirror gate retired in Phase 7) | 2026-05-11 (drafted) / 2026-05-12 (final QA merged via PR #9, commit `aa0c6426`) | Engine team |

## Context

Cedar policies live on the local filesystem today:

```
policies_dir/                  # configurable, defaults to ./policies/cedar
├── <agent_uuid>.cedar         # system-tenant policies (flat layout)
├── <agent_uuid>.meta.json
└── <tenant_uuid>/
    ├── <agent_uuid>.cedar     # per-tenant policies
    └── <agent_uuid>.meta.json
```

This was chosen for v0 because Cedar's reference loader works against
disk and a single-replica deployment is correct by construction. As the
deployment topology has grown, three structural flaws have emerged:

### Flaw 1 — Multi-replica divergence

In a multi-replica deployment **without a shared filesystem mount**:

```
Replica A: PUT /policies/X
  ├─ writes <tenant>/X.cedar to A's local disk
  ├─ calls reload_tenant()  → A's engine has the new policy
  └─ emits NOTIFY agentum_policy_reload '<tenant>'  (Postgres)

Replica B: LISTEN agentum_policy_reload (gateway-side)
  ├─ receives the notification
  └─ calls reload_tenant(<tenant>)
        └─ reads from B's local disk
              └─ X.cedar does NOT exist on B    ← divergence
```

The system relies on a shared volume (NFS, EFS, EBS-PV) that **is not
documented as required** anywhere in `agentum.example.yaml`, the Helm
charts, or the deployment guides. Operators bringing up two replicas on
separate Kubernetes nodes silently diverge.

The 30-second poll backstop in `agentum-gateway::run_policy_sync`
(`crates/agentum-gateway/src/policy_sync.rs:94-131`) reads from the
gateway's own local disk too, so it doesn't repair the divergence.

### Flaw 2 — Non-atomic writes everywhere except `POST /policies/load`

Only `POST /policies/load` (`routes/policies.rs:591-593`) uses
`tmp + rename` for atomic writes. The four other write paths
(`PUT /policies/:agent_id`, `POST /policies/declarative/:agent_id`,
default-permit on `POST /sdk/register`, bundle apply) use bare
`std::fs::write`. A crash between write start and disk flush leaves a
partial `.cedar` file. `PolicySet::from_str` fails on the partial file;
the engine logs a warning and the agent gets deny-all until the next
write completes and a reload runs.

### Flaw 3 — PG NOTIFY is missing on three write paths

`POST /policies/load` (inline), `POST /sdk/register` default-permit, and
the bundle applier emit no `pg_notify(agentum_policy_reload, ...)`.
Other replicas drift until the 30-second poll backstop fires.

## Decision

Cedar policies move to a **`cedar_policies` Postgres table**. The
filesystem remains a transient mirror through Phases 3-5 of the
migration (see migration plan) and is removed entirely in Phase 7.

### Schema

```sql
CREATE TABLE cedar_policies (
    tenant_id      TEXT NOT NULL,
    agent_id       TEXT NOT NULL,
    cedar_source   TEXT NOT NULL,
    policy_hash    BYTEA NOT NULL CHECK (octet_length(policy_hash) = 32),
    author_mode    TEXT NOT NULL DEFAULT 'manual',
    source_version TEXT,
    advice         JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_editor    TEXT,
    PRIMARY KEY (tenant_id, agent_id)
);
```

A DB trigger on insert / update / delete fires
`pg_notify('agentum_policy_reload', tenant_id)`, replacing the
manual `emit_policy_reload_notify` calls in the route handlers and
eliminating Flaw 3 entirely.

A `PolicyStore` trait abstracts the storage layer so the in-memory
hot path (`evaluate()` → `ArcSwap<LoadedPolicy>`) is unchanged. The
trait has two implementations: `FsPolicyStore` (existing behaviour)
and `PgPolicyStore` (new). A `policy_storage_backend` config flag
defaults to `"fs"` so the change ships dark until operators flip it.

## Alternatives considered

### ScyllaDB

Considered because Scylla is already deployed for sessions/leases and
"point reads are fast." Rejected for two reasons:

1. **The hot path never reads the policy store.** `evaluate()` is
   43 ns cache-hit / 4.35 µs cache-miss (see `BENCHMARKS.md`), all
   in-memory off `ArcSwap<LoadedPolicy>` + papaya cache. Scylla's
   microsecond point-read advantage applies to a hot path that
   doesn't exist here. Read frequency on the store is **per reload,
   not per request** — dozens of times per day total.

2. **Policy edits need ACID semantics.** An update touches
   `(cedar_source, hash, advice, author_mode, source_version,
   last_editor, updated_at)` together. Postgres transactions are
   trivial; Scylla LWT is expensive, limited to a single partition,
   and constrains the query model. Policy data is naturally
   relational (agent ↔ policy, policy ↔ advice, policy ↔ audit
   trail), and SQL excels here.

ScyllaDB stays the right choice for the workloads it already serves
(session JWTs and credential leases — high-throughput point reads
on the auth hot path). Adding policies would add a new use case
without a corresponding access-pattern justification.

### In-memory only (no persistence)

Rejected. Cedar policies must survive container restart and replicate
across replicas. An in-memory-only store would require either a
distributed consensus layer (Raft / etcd) or a snapshot-to-disk
sidecar — neither of which simplifies anything.

### Object store (S3 / GCS) with PG NOTIFY for invalidation

Considered for very large policy sets (>100k per tenant). Rejected for
v1 because:
- Current dev/prod policy counts are in the hundreds, not millions
- Read latency would dominate boot time (network round-trip per blob)
- Per-row ACID semantics don't extend cleanly to object stores
- Backup/restore tooling is more complex than `pg_dump`

If a future tenant grows past ~10k policies, S3 can be added as a
tier-2 cold store with Postgres holding metadata + a content hash
pointer. Not in v1 scope.

### Keep filesystem + document shared-volume requirement

Considered. Rejected because:
- Operators routinely forget to provision shared volumes
- The divergence failure mode is silent — no error, just stale policy
- The existing PG NOTIFY broadcast assumes a shared write target;
  fixing only the documentation doesn't fix the actual bug

## Consequences

### Positive

- **Multi-replica correctness**: all replicas read from the same DB.
  PG NOTIFY now triggers a re-read of the *same* canonical state.
- **Atomic writes by default**: every UPDATE is a Postgres transaction.
- **Cross-replica propagation**: sub-second via PG LISTEN, vs up to
  30 seconds via the existing poll backstop.
- **Better audit story**: row-level triggers + `audit_events` rows
  on every write. Today the filesystem doesn't track who edited.
- **Easier backup/DR**: `pg_dump --table=cedar_policies` for the full
  state. Today: manual filesystem snapshot.
- **Tighter @advice / metadata handling**: advice is denormalized
  into a JSONB column so reload doesn't re-extract it.

### Negative

- **+1-2 ms reload latency** (50-100 µs → 1-2 ms). Not user-visible.
- **+2-5 ms write latency** on PUT (1-5 ms → 3-10 ms). Operators
  won't notice 5 ms of additional round-trip.
- **Operators using cedar-cli on disk files** must use the new
  `GET /admin/policies/export` endpoint to fetch a zip for offline
  tooling.
- **Postgres availability becomes load-bearing for policy edits**.
  In practice this is already the case (audit emission, tenant
  settings, agent registry all require Postgres), so it's not a
  new constraint.

### Risks

| Risk | Mitigation |
|---|---|
| Phase 1 schema bug | Migration is `CREATE TABLE` only — drop on revert |
| Multi-replica race during dual-write | Phase 3.5 validator detects drift; backfill repairs |
| Backfill misses policies | Idempotent, comparable, Prometheus-observable |
| Bundle apply non-atomic | Phase 5 wraps in single transaction |

All Phases 1-6 are reversible via the feature flag with zero data
loss. Phase 7 (FS code deletion) requires a 30-day soak before the
code is removed, after which the change is hard-reversible via git
revert.

## Hot-path invariants preserved

The `PolicyEngine::evaluate()` contract does not change:

- Cache hit: ≤100 ns (target ~43 ns, see `BENCHMARKS.md`)
- Cache miss: ≤10 µs (target ~4.35 µs)
- Generation counter atomic with `Acquire / Release` ordering
  (`policy.rs:222`, bumped at `:450` and `:521`)
- Decision cache keyed by 5-tuple, no schema dependency on the store
- Fail-CLOSED on context-parse error (ADR-0004) — unaffected

The migration only changes what feeds `reload_tenant()` (currently a
disk read; soon a DB read). The hot path is untouched.

## Related ADRs and modules

- [ADR-0001](./ADR-0001-clickhouse-audit-store.md) — audit store choice (precedent for "right DB per workload")
- [ADR-0003](./ADR-0003-default-permit-policy-on-register.md) — default permit policy on register (this writer becomes a DB INSERT instead of a file write)
- [ADR-0004](./ADR-0004-cedar-fail-closed-on-context-parse.md) — fail-CLOSED semantics (preserved unchanged)
- [ADR-0006](./ADR-0006-two-plane-parity.md) — SDK vs gateway action shapes (unaffected)
- [ADR-0007](./ADR-0007-default-deployment-posture.md) — default deployment posture (unaffected)

## Migration plan reference

The phased rollout (phases 1-6, including cross-replica reload via `NOTIFY agentum_policy_reload`) is complete.
