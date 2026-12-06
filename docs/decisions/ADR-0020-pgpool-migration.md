# ADR-0020: Migrate `AppState.pool` from `sqlx::AnyPool` to `sqlx::PgPool`

**Status:** Proposed
**Date:** 2026-05-21
**Deciders:** Backend team (A engineer + reviewers)
**Related ADRs:** ADR-0019 (`addon_version` increment protocol), ADR-0018 (workspace soft-delete project filter), ADR-0009 (Cedar policy Postgres store)

## Context

`crates/agentum-api/src/state.rs:142` declares `pub pool: sqlx::AnyPool` as the primary database handle threaded through every route handler (446 call sites across 35+ files). Production has always used Postgres (`migrations/*.sql` use `gen_random_uuid()`, `BOOLEAN`, `JSONB`, `TIMESTAMPTZ`, `TEXT[]` — all Postgres-native types). SQLite support exists only in the `lib.rs:1394-1609` test harness, which builds an in-memory-style fixture with reduced DDL (no BOOL, no JSONB, TEXT-cast workarounds).

The `AnyPool` abstraction was a generic-DB convenience that became architectural debt when the workspace/project/group/addon routes began touching Postgres-native types. Over the past week, **three production-blocking bugs** have surfaced from this single root cause:

1. **WS-11b (uuid type erasure):** `AnyPool` binds `Uuid` as text against `UUID` columns. Postgres rejects `text = uuid` operator dispatch. Fix: `~98` `$N::uuid` casts across 5 files.
2. **WS-11c (BOOL decode):** `AnyPool` cannot decode `BOOL` columns at all (`AnyDriverError("PgTypeInfo(Bool)")`). Fix: 4th sidecar `workspaces_pg_pool: PgPool` + migrate 9 BOOL-read sites.
3. **WS-11d (BOOL miss in `audit.rs:2328`):** Same as WS-11c but a different file the smoke guard missed.

Each fix added complexity. The current `AppState` has **5 pools** with combined `max_connections = 30` (per replica): the primary `AnyPool` (max=20 default) plus 4 sidecars (`pg_pool_for_anomaly`=2, `pg_pool_for_rules`=2, `addon_pg_pool`=2, `workspaces_pg_pool`=4). At 3 replicas: 90 connections vs Postgres docker `max_connections=100` — within 10 of the limit. The sidecar pattern is not sustainable.

### Additional AnyPool workarounds discovered during research

- **JSONB (15+ columns):** every read uses `CAST(col AS TEXT)` + `serde_json::from_str`; every write uses `CAST($N AS JSONB)`. ~30 sites. Blocks type-safe `Json<T>` `FromRow` deserialization.
- **TEXT[] (≥2 columns):** all queries use dynamic `IN (...)` placeholders instead of `ANY($1::text[])`. ~10 sites. Blocks compile-time-checked queries.
- **TIMESTAMPTZ:** all SELECTs use `CAST(col AS TEXT)` + dual-format `parse_db_timestamp()` in `middleware/auth.rs:168` (handles both RFC 3339 SQLite format and PG text format). Adds verbosity.
- **BYTEA:** `cedar_policies.policy_hash BYTEA` — unverified whether reads work via AnyPool. High risk.
- **Custom enums** (`scope_kind_t` in `role_grants`): read paths cast to TEXT.

### `query!` / `query_as!` macros are blocked

`sqlx::query_as!` provides compile-time-checked SQL via the `sqlx-cli` offline cache (`sqlx-data.json`). It does NOT work with `AnyPool` — the macros require a single concrete backend at compile time. Adopting `PgPool` unlocks compile-time query checking, which would have caught all three WS-11 bugs at compile time rather than runtime.

### Master design alignment

`WORKSPACES_PROJECTS_GROUPS.md:50` explicitly names "Postgres tables" for the workspace/project/group/role_grant surface. No master design document mentions `AnyPool`, multi-backend support, or SQLite as a production target. The `AnyPool` choice predates the master design and was an implementation decision never ratified architecturally.

## Decision

**Migrate `AppState.pool` from `sqlx::AnyPool` to `sqlx::PgPool` via a HYBRID INCREMENTAL approach:**

1. **Add a new field** `pub pg_pool: sqlx::PgPool` to `AppState`, constructed in `AppState::from_config` using the same `cfg.database_url` and `pool_env::max_connections()` as the existing `pool`. The new field exists alongside `pool` during transition.

2. **Migrate route files incrementally**, ordered by traffic and bug-density (hottest first):
   - **Phase 1** (WS-NN-1): hot routes already touching workspace types — `routes/workspaces.rs`, `routes/projects.rs`, `routes/groups.rs`, `routes/addons.rs`. These already require PgPool semantics; migration is mechanical (`&state.pool` → `&state.pg_pool`).
   - **Phase 2** (WS-NN-2): high-traffic routes with JSONB workarounds — `routes/agents.rs`, `routes/audit.rs`, `routes/sessions.rs`, `routes/tenant_settings.rs`. Migration removes ~30 `CAST(col AS TEXT)` JSONB workarounds.
   - **Phase 3** (WS-NN-3): remaining routes — `superadmin.rs`, `device.rs`, `compliance.rs`, `siem.rs`, `operators.rs`, `alert_rules.rs`, `admin_keys.rs`, `users.rs`, and ~15 smaller files.
   - **Phase 4** (WS-NN-4): test infrastructure — migrate `lib.rs:1394-1609` `test_app_with_state` helper from inline-DDL SQLite to real Postgres via `TEST_DATABASE_URL`. Gates on `TEST_DATABASE_URL` being set (already true for integration tests; extended to unit tests). Drop the SQLite branches in `middleware/auth.rs:168` (`parse_db_timestamp` dual-format parser) and clean up stale comments in `routes/siem.rs:302`, `compliance_scoring.rs:592`, `routes/users.rs:530`.
   - **Phase 5** (WS-NN-5): retire. Remove `state.pool: AnyPool` field. Remove the 4 sidecar pools (`pg_pool_for_anomaly`, `pg_pool_for_rules`, `addon_pg_pool`, `workspaces_pg_pool`) — `state.pg_pool` replaces all of them. Remove ~98 `::uuid` casts (redundant on PgPool). Remove ~30 JSONB text-casts. Replace dynamic `IN (...)` with `ANY($1::text[])`. Drop `sqlx::Any` from the crate's dependency tree.

3. **During the transition,** new code MUST use `state.pg_pool`. Add a `#[deprecated("use state.pg_pool")]` attribute on `AppState::pool` (or a doc comment if the deprecation lint is too noisy). Routes that have not yet migrated continue using `state.pool` and the existing sidecars; this is backward-compatible.

4. **Acceptance:** Phase 5 lands when `grep -rn '&state\.pool\b' crates/agentum-api/src/` returns zero hits.

## Alternatives considered

### Alternative 1: Big-bang single PR

Migrate all 446 call sites + the test harness in one PR.

**Rejected because:**
- ~2000 LoC diff in a single review surface — high review burden, high revert risk.
- The `lib.rs:1394-1609` test harness migration is itself a substantial change requiring CI/test-runner configuration updates. Bundling it with the route migrations compounds risk.
- A broken build mid-PR blocks the entire team.

### Alternative 2: Pure incremental (status quo continued)

Keep the AnyPool primary; add a new sidecar pool every time a new latent bug surfaces.

**Rejected because:**
- The sidecar count is already 5. Each addition consumes 2-4 connections per replica. Adding 2 more (e.g., `audit_pg_pool`, `sessions_pg_pool`) pushes 3-replica deployments past the Postgres `max_connections=100` ceiling.
- Tracking which routes go through which pool becomes cognitive load that compounds over time.
- The pattern does not converge — each new feature touching a Postgres-native type forces another sidecar or workaround.
- Six fixer-hours across WS-11a/b/c only addressed 2 of ~6 known AnyPool limitation classes (UUID, BOOL; JSONB, TEXT[], BYTEA, custom enums still outstanding).

### Alternative 3: Drop AnyPool, keep multi-backend support via traits

Define an `AgentumDb` trait abstracting Postgres + SQLite operations; implement separately for each backend.

**Rejected because:**
- The master design never required multi-backend support. `WORKSPACES_PROJECTS_GROUPS.md:50` is Postgres-explicit.
- No external consumer (CLI, SDK, customer on-prem deployment) depends on SQLite. The only SQLite usage is the `lib.rs` test harness — purely an internal convenience.
- The trait abstraction is significant new code with no business value. Dropping SQLite entirely is simpler.

### Alternative 4: Drop AnyPool by replacing it with `Box<dyn DatabaseExt>` or similar dynamic dispatch

Use sqlx's `Database` trait directly via trait objects.

**Rejected because:**
- sqlx's `Database` trait is not object-safe (associated types).
- Even if workable, this re-creates the AnyPool problem with extra steps.

## Consequences

### Positive

- **Eliminates an entire bug class** (AnyPool type-erasure failures). UUID, BOOL, JSONB, TEXT[], BYTEA, custom enum reads all work natively.
- **Unlocks `sqlx::query!` and `query_as!` macros** — compile-time SQL checking. The WS-11a/b/c bugs would have failed `cargo check`, not runtime requests.
- **Removes ~98 `::uuid` casts** (added by WS-11b) — they become redundant.
- **Removes ~30 JSONB text-cast workarounds** — code becomes simpler and type-safe.
- **Removes ~10 dynamic `IN (...)` builders** — replaced with `ANY($1::text[])`.
- **Removes 4 sidecar pools** — reduces `AppState` complexity and per-replica connection budget from 30 to ~20.
- **Aligns with master design** — Postgres-first is the documented intent.

### Negative

- **3-5 follow-on PRs** of ~500-800 LoC each. Total ~2500-4000 LoC change. Time: ~3-5 fixer-days.
- **`cargo test -p agentum-api --lib` will require `TEST_DATABASE_URL`** after Phase 4. Existing CI already sets this for integration tests; the unit-test side needs to be extended. Local development requires running `docker compose up postgres` (already required for any meaningful work).
- **Mid-transition state** (Phases 1-4) has two pools coexisting. Developers must know which one to use for new code (`state.pg_pool` always). The `#[deprecated]` attribute on `state.pool` enforces this via lint.
- **Sidecar pools live longer than expected** — `addon_pg_pool` (WS-11), `workspaces_pg_pool` (WS-11c), `pg_pool_for_anomaly`, `pg_pool_for_rules` all stay until Phase 5. Documented as a known transition cost.

### Neutral

- **SQLite support is dropped from `agentum-api`** at Phase 4. This was always test-only; no production deployment relied on it.
- **`agentum.example.yaml` `database_url` field remains a Postgres URL** — no operator-facing config change.

## Migration sequence

| Phase | Spec ID | Files | Estimated diff | Time |
|---|---|---|---|---|
| 1 | WS-NN-1 (hybrid bootstrap + hot routes) | `state.rs`, `workspaces.rs`, `projects.rs`, `groups.rs`, `addons.rs` | ~600 LoC | 1 day |
| 2 | WS-NN-2 (JSONB-heavy routes) | `agents.rs`, `audit.rs`, `sessions.rs`, `tenant_settings.rs` | ~800 LoC | 1.5 days |
| 3 | WS-NN-3 (remaining routes) | `superadmin.rs`, `device.rs`, `compliance.rs`, `siem.rs`, `operators.rs`, `alert_rules.rs`, `admin_keys.rs`, `users.rs`, ~15 smaller | ~600 LoC | 1.5 days |
| 4 | WS-NN-4 (test infrastructure) | `lib.rs:1394-1609`, `middleware/auth.rs:168`, `compliance_scoring.rs:592`, `siem.rs:302`, `users.rs:530` | ~400 LoC | 1 day |
| 5 | WS-NN-5 (retire) | Remove sidecars, casts, workarounds | ~500 LoC (mostly deletions) | 0.5 day |

**Total: ~2900 LoC across 5 PRs over 3-5 calendar days. Each PR independently shippable, fully tested via the existing harness pattern.**

Sequencing constraint: **Phase 1 ships first** (re-using the WS-11c workspaces_pg_pool pool would create temporary churn; better to introduce `state.pg_pool` directly). Phases 2 and 3 can ship in parallel by different engineers. Phase 4 may ship in parallel with Phase 2/3 but Phase 5 strictly requires all of 1-4 complete.

## Acceptance criteria

- `grep -rn '\.bind(\(workspace_id\|project_id\|group_id\|grant_id\)\.to_string())' crates/agentum-api/src/` returns zero hits (all UUIDs bound via typed `.bind(uuid)`).
- `grep -rn '$[0-9]*::uuid' crates/agentum-api/src/` returns zero hits (no UUID casts needed).
- `grep -rn 'CAST(.*AS TEXT)' crates/agentum-api/src/` returns zero hits for JSONB / BOOL workarounds.
- `grep -rn '&sqlx::AnyPool' crates/agentum-api/src/` returns zero hits.
- `state.rs::AppState` has only one DB pool field: `pub pg_pool: sqlx::PgPool`.
- The 4 sidecar pools (`pg_pool_for_anomaly`, `pg_pool_for_rules`, `addon_pg_pool`, `workspaces_pg_pool`) are removed.
- `cargo test -p agentum-api --lib` requires `TEST_DATABASE_URL` and passes against a live Postgres.
- The smoke guards `ws11b_uuid_cast_smoke_guard` and `ws11c_no_bool_decode_via_anypool` are removed (their invariants are now enforced by the type system).
- Total per-replica `max_connections` drops from ~30 to ~20 (single pool).

## Risk and mitigations

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Phase 4 test-harness migration breaks the unit-test suite | Medium | High | Phase 4 is the last source-touching phase. CI gates on Postgres availability (already true for integration tests). Local dev requires `docker compose up`. |
| A route file in Phase 2/3 has a semantic dependency on `AnyPool`'s behavior we missed | Low | Medium | Per-PR review + the existing test suite catches regressions. Each phase is reversible by reverting its own PR. |
| Sidecar pools stay too long in the codebase | Medium | Low | Phase 5 acceptance criteria explicitly require their removal. Track in the project board. |
| The connection-budget reduction (30 → 20) is too aggressive | Low | Medium | `pool_env::max_connections()` is env-tunable (`AGENTUM_DB_MAX_CONNECTIONS`); operators can bump if they hit acquire-timeout latency. |
| Phase 1 introduces a temporary `state.pg_pool` + sidecar duplication that confuses developers | Medium | Low | Documented in the AppState struct doc comment + the `#[deprecated]` attribute on `state.pool`. |
| External operator depends on SQLite URL in `database_url` | Very low | Medium | Audit confirmed no production deployment uses SQLite. `agentum.example.yaml` documents Postgres. |

## Open questions

1. **Should the `#[deprecated]` attribute fire `-D warnings`?** Probably yes during the transition — forces all new code to use `pg_pool`. Disable in Phase 5 after `state.pool` is removed.

2. **`agentum-cli/src/main.rs:325`** constructs the AnyPool and passes it to `AppState::from_config(cfg, pool)`. After Phase 1, the CLI should construct a `PgPool` and pass it (signature change). Alternative: `AppState::from_config` builds its own pool from `cfg.database_url`, and the CLI just calls `from_config(cfg)` with no pool argument. Recommended: the second option — simpler and removes pool-management from the CLI's concerns. Decision-needed; record in Phase 1 spec.

3. **Should `pool_env::*` helpers remain backend-agnostic?** They currently return `u32` for `max_connections`, etc. — usable by both AnyPool and PgPool. Keep as-is.

4. **Should `sqlx::query!` / `query_as!` adoption be opportunistic or mandated?** Mandate for new code; opportunistic for migrated code (a separate cleanup pass after Phase 5). Don't conflate migration with macro adoption.

## References

- `crates/agentum-api/src/state.rs:142,150,1212-1283` — current pool fields
- `crates/agentum-api/src/lib.rs:1394-1609` — SQLite test harness to migrate
- `crates/agentum-api/src/middleware/auth.rs:168` — `parse_db_timestamp` dual-format parser
- ADR-0019 — `addon_version` increment protocol (similar "implementation correction" ADR pattern)
