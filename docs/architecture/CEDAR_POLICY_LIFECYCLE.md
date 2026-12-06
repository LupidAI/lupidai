# Cedar Policy Lifecycle

## What this is

How a Cedar policy moves from a write (PUT API or bundle pull) into the in-memory `PolicyEngine`, gets evaluated against an `AuthzRequest`, and how the decision cache is invalidated when policies change. There is one engine per process; every API replica and the gateway each hold their own. Cross-replica coordination is via Postgres `NOTIFY agentum_policy_reload` (ADR-0009 Phases 5+6).

## End-to-end flow

The path from a policy write to a cached, evaluated decision.

1. PUT `/policies/{tenant_id}/{policy_id}` arrives at `crates/agentum-api/src/routes/policies.rs`. The body is `.cedar` text plus optional `@advice(...)` annotations.
2. The handler validates syntax via `PolicyEngine::validate_policy_syntax()` (`policy.rs:1182`, a `cedar-policy` parser pass). On error, it returns 400 — nothing is written.
3. On success, the handler calls `PolicyStore::put_policy(PolicyPutRequest { tenant_id, agent_id, cedar_source, author_mode, source_version, last_editor })`. The production backend is `PgPolicyStore`, which upserts the row into the Postgres `cedar_policies` table (migration `094_cedar_policies.sql`). The store recomputes `policy_hash` from `cedar_source` (callers cannot influence the stored hash) and extracts the `@advice` list at write time.
4. A Postgres trigger on `cedar_policies` (or the handler itself, depending on the write path) fires `pg_notify('agentum_policy_reload', '<payload>')`. The channel constant is `crates/agentum-authz/src/policy.rs:241`.
5. The handler calls `state.policy.reload_tenant(tenant_id)` (`policy.rs:991`) on its local engine. `reload_tenant` calls `self.store.list_tenant_policies(tenant_id)` (Postgres query), builds a fresh Cedar `PolicySet` from the returned rows via `build_policy_set_from_sources()`, and atomically swaps the per-tenant entry in the `DashMap<TenantId, ArcSwap<LoadedPolicy>>`.
6. After the swap, `reload_tenant` increments `generation: AtomicU64` (declared at `policy.rs:537`) with `Release` ordering via `fetch_add(1)` (`policy.rs:1055`; `reload()` does the same at `:1207`). Every cached decision stamped with the old generation will silently miss on next read.
7. **Cross-replica fan-out.** Other API replicas and the gateway run a Postgres `LISTEN agentum_policy_reload` task. On NOTIFY receipt, each calls `reload_tenant` on its own engine. The fan-out is best-effort over the LISTEN connection; if a replica's LISTEN connection drops, it re-establishes and re-pulls. Code paths that mutate `cedar_policies` *without* firing the NOTIFY (raw SQL, batch tools) leave peers stale until the next direct trigger.
8. Later, a request arrives. `PolicyEngine::evaluate` (`policy.rs:865`) constructs the cache key (`DecisionKey` at `:349`) — a 5-tuple of `u64` hashes for `(tenant_id, agent_id, action, resource, context_canonical_json)`.
9. Cache hit: `check_cached` (`:1465`) compares the stored entry's generation against the live `AtomicU64`. If equal, the cached `AuthzDecision` is returned. Otherwise, the entry is treated as a miss and re-evaluated.
10. Cache miss: `run_cedar()` (`policy.rs:1625`) constructs a Cedar `Request` (principal entity, action UID, resource entity, context JSON).
11. **Context-parse fail-CLOSED:** if `context_json` fails to parse, `run_cedar` returns `Outcome::Deny { reason: "invalid context: ..." }` — see [`ADR-0004`](../decisions/ADR-0004-cedar-fail-closed-on-context-parse.md). Anchor: `policy.rs:1652-1666` in `run_cedar`; the parallel branch in `evaluate_inline` is at `:1260-1271`.
12. **`Request::new` fail-CLOSED:** if Cedar rejects the principal/action/resource UIDs, the engine denies with reason. Anchor: `policy.rs:1671` (`run_cedar`); `:1276` (`evaluate_inline`).
13. `Authorizer::is_authorized()` runs the PolicySet against the request, returning `Decision::Allow` or `Decision::Deny`. `collect_advice()` (`policy.rs:1746`) reads `@advice(...)` annotations from the matching policies and `parse_require_hitl()` (`:1823`) extracts HITL requirements. As of B3 (commit `ad76517`), malformed advice fails at LOAD via `validate_advice_annotations` (`:1906`), not silently at EVAL.
14. The decision is written into the cache as `(AuthzDecision, current_generation)` **only if** a generation re-check (`:957-958`) confirms no concurrent reload fired between the original load and the insert. Otherwise the insert is dropped and the next request re-evaluates against fresh policies.

## Per-tenant scoping

Principal/resource entity UIDs are tenant-namespaced (e.g., `Agentum::Agent::"<uuid>"` whose namespace resolution is keyed on `tenant_id`). Cedar enforces no isolation by itself — `evaluate` selects the per-tenant `PolicySet` via the `DashMap` keyed on `req.tenant_id`, so a rule written for tenant A's agent cannot match in tenant B's set. A cross-tenant request boundary check runs *before* the engine sees the request: `verify_agent_in_tenant` at `routes/sdk.rs:96`. Never construct a request that mixes tenants.

## Reload state

- Every API replica and the gateway reload independently on local `reload_tenant` calls.
- Postgres `NOTIFY agentum_policy_reload` propagates per-tenant reloads across replicas (channel constant at `policy.rs:241`).
- The legacy filesystem watcher and `.cedar`-on-disk write path were retired in ADR-0009 Phase 7 (tombstone at `policy.rs:1989`). Disk is no longer the source of truth — Postgres `cedar_policies` is.
- The `POST /policies/reload` route remains for diagnostics / a forced refresh knob.

## Key design choices

- **Postgres-canonical storage** — [`ADR-0009`](../decisions/ADR-0009-cedar-policy-postgres-store.md). Cedar policies live in `cedar_policies` (Phases 0–8 shipped). The FS-mirror gate was retired in Phase 7.
- **Fail-CLOSED on context-parse failure** — [`ADR-0004`](../decisions/ADR-0004-cedar-fail-closed-on-context-parse.md). Malformed context indicates a caller bug; the engine denies rather than evaluating with partial input.
- **Decision cache with generation guard.** The cache is per-process, keyed on a 5-tuple. The `AtomicU64` generation makes invalidation O(1) — no key sweep, no per-key TTL. The insert-time generation re-check at `:957-958` prevents stale decisions from being cached after a concurrent reload.
- **Permit-all default policy on register** — [`ADR-0003`](../decisions/ADR-0003-default-permit-policy-on-register.md). New agents get a `permit(principal, action, resource);` seed row in `cedar_policies` written by `apply_default_policy` (`routes/sdk.rs:472`), so they are not blocked before the operator authors policy.
- **`@advice` annotations carry HITL semantics.** This keeps the Cedar grammar untouched while letting the enforcement layer parse out approval requirements. B3 hardened the parser to reject malformed advice at LOAD.
- **R10/R11/R12 audit columns:** every decision-touching audit event now carries `policy_hash` (SHA-256 of the Cedar PolicySet that produced it), `advice` (comma-joined `@advice` values), and `decision_source` (`central_evaluated` / `central_cache_hit` / `local_pdp_evaluated` / `local_pdp_cache_hit`). See [`AUDIT_EVENT_LIFECYCLE.md`](AUDIT_EVENT_LIFECYCLE.md).

## Common mistakes

- **Hand-editing a `.cedar` file and expecting it to take effect.** Disk is not the source of truth. Mutate via `PolicyStore::put_policy` (or the API routes that call it).
- **Mixing tenants in one `Request`.** Never pass a tenant-A principal with a tenant-B resource. Cedar will happily evaluate, but the result is meaningless and may leak access. The `verify_agent_in_tenant` guard at `routes/sdk.rs:96` short-circuits this at the route boundary.
- **Calling `evaluate_inline` from the hot path.** `evaluate_inline` (`policy.rs:1231`) compiles a policy string per-call — it's for ad-hoc validation, not request enforcement.
- **Adding a new advice key without extending `validate_advice_annotations`.** B3 closed the silent-drop trap for `require_hitl`, but the same trap reopens for any new directive added at the parser level only. Always extend `validate_advice_annotations` (`:1906`) and `AdviceParseError` first.
- **Writing directly to `cedar_policies` and forgetting `pg_notify`.** Peers will drift. Always go through `PolicyStore::put_policy` (which the API routes do).
- **Assuming a sibling replica saw your reload synchronously.** NOTIFY is best-effort over the LISTEN connection. If correctness depends on cross-replica consistency, re-check via the store, not via timing.

## See also

- [`ADR-0003`](../decisions/ADR-0003-default-permit-policy-on-register.md), [`ADR-0004`](../decisions/ADR-0004-cedar-fail-closed-on-context-parse.md), [`ADR-0009`](../decisions/ADR-0009-cedar-policy-postgres-store.md)
- [`SDK_ENFORCEMENT_MODEL.md`](SDK_ENFORCEMENT_MODEL.md) — how the SDK calls into the engine
- [`AUDIT_EVENT_LIFECYCLE.md`](AUDIT_EVENT_LIFECYCLE.md) — audit-event schema including the R10/R11/R12 columns
