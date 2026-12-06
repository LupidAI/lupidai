# ADR-0012: Agent-scoped API keys as a first-class option of agent registration

**Status:** accepted
**Date:** 2026-05-10
**Deciders:** Agentum core team
**Tags:** `auth`, `api-keys`, `sdk`, `lifecycle`

## Context

Before L07 the supported way to onboard an SDK process was a two-call dance:

1. `POST /api/v1/agents` to create the agent row,
2. `POST /api/v1/admin/api-keys` to mint a credential the SDK can use.

`POST /admin/api-keys` defaults `agent_scope = None` — the resulting key is **tenant-wide**. The path of least resistance therefore ships the SDK a credential whose blast radius is every agent in the tenant, not just the one being onboarded. Operators who knew about `agent_scope` could opt in, but the second call almost always copy-pasted the first call's defaults.

L07 (also: PDP architecture memo §1.2) closes this by making agent-scoped key minting a first-class, **opt-in** option of `POST /agents` itself. The flow becomes one call: create the agent and get back both `session_jwt` (per-session, short-lived) and `api_key.plaintext_key` (long-lived, scoped to this agent). The plaintext is exposed exactly once in the response and never persisted in plaintext form.

### Threat model

- **Operator footgun avoided.** The flag defaults to `Some(false)` / omitted → no mint. Operators who script `POST /agents` for orchestration do not start accumulating plaintext in stdout / CI logs unless they ask for it.
- **Privilege escalation via inherited role.** Closed by hard-clamping the minted role to `OperatorRole::Operator` regardless of the caller's role. The SDK runtime never needs Admin / Owner / SuperAdmin powers; a leaked Owner-minted scoped key would otherwise carry tenant-owner privileges. Verified against the SDK route allowlist (`crates/agentum-api/src/routes/sdk.rs::sdk_role_allowed`) which admits Operator and above.
- **Quota race / orphan agent.** Closed by quota-first ordering: when `mint_scoped_key == Some(true)`, `enforce_numeric_quota("max_api_keys", ...)` runs **before** the agent insert. An over-quota tenant gets a clean 422 with no orphan agent.
- **Ghost credentials on agent decommission.** Closed by a sibling helper `revoke_scoped_keys_for_agent` wired into `kill_agent` and `quarantine_agent`. The same key cannot continue to authenticate against any plane that doesn't share the SDK route's status check.
- **Suspended agent retains scoped key.** Out of scope here; closed at the SDK route layer by L07e's `require_sdk_agent` extractor (commit `a9ca3e41`). Suspend is reversible and the api-key is a long-lived bootstrap credential — revoking on Suspend would turn every Suspend → Activate cycle into a re-mint + redistribute incident.
- **Audit double-emit on the mint helper.** `mint_api_key_row` emits exactly one `ApiKeyMinted` event; neither caller (`create_api_key`, `register_agent`) also emits. Asserted by the integration test `mint_emits_exactly_one_api_key_minted_event_per_call`.

## Decision

1. Add two optional fields to `RegisterAgentRequest`:
   - `mint_scoped_key: Option<bool>` (default `None` ≡ no mint).
   - `scoped_key_expires_at: Option<String>` (RFC 3339, ignored unless `mint_scoped_key == Some(true)`; default `None` ≡ long-lived).
2. Extract the existing key-mint logic from `create_api_key` into a crate-private `mint_api_key_row` helper. `create_api_key` becomes a thin wrapper. The helper does NOT enforce caller-role-vs-minted-role; clamping is the caller's responsibility.
3. In `register_agent`, when `mint_scoped_key == Some(true)`:
   - Validate the optional TTL up front (RFC 3339, must be in the future).
   - Run the `max_api_keys` quota gate **before** the agent insert (quota-first; closes the orphan path).
   - After the agent commits, call `mint_api_key_row` with `OperatorRole::Operator` (hard-clamped) and `agent_scope = Some(agent.agent_id.to_string())`.
   - Embed the result in the response as a sibling `api_key: { id, plaintext_key, scope, agent_id, role, expires_at, warning }` object. The `plaintext_key` field name mirrors `create_api_key`'s shape so secret-scanning regexes that hit it keep working.
4. Add `revoke_scoped_keys_for_agent(pool, tenant_id, agent_id)` as a sibling helper in `admin_keys.rs`. Wire it into `kill_agent` and `quarantine_agent` (after the existing JWT-revocation steps). Suspend is **deliberately not** a revocation site (Q6/Q9 Option C).
5. Backward-compatible response shape: when `mint_scoped_key` is omitted / `Some(false)`, the response is byte-identical to pre-L07. Existing CI scripts and SDK clients see no change.
6. Do not introduce a new role (e.g. `SdkAgent`) or a new key prefix (e.g. `agk_`). The `ak_` prefix is preserved so existing secret-scanning rules continue to match.

## Alternatives considered

- **Default-on `mint_scoped_key`.** Rejected. Most existing operator/CI scripts call `POST /agents` for orchestration purposes (registry hygiene, listing) and would suddenly start receiving plaintext keys. The opt-in default is consistent with Stripe RAK creation and AWS STS AssumeRole — the caller asks for the credential.
- **Inherit caller role on the minted scoped key.** Rejected. An Owner-minted scoped key would carry tenant-owner privileges into the SDK runtime. Hard-clamp to `Operator` keeps the credential at the SDK floor regardless of who minted it.
- **Sibling endpoint `POST /agents/:id/keys` (GCP-style).** Deferred. Industry research on inline-mint vs sibling-endpoint shows inline-mint is dominant (Stripe RAK, AWS STS, OpenAI projects, every IdP "client secret on creation"). A sibling endpoint may be added later if a customer needs the GCP-style "create-resource-without-secret-in-response" semantics.
- **Revoke on Suspend in addition to Kill / Quarantine.** Rejected. Suspend is a reversible operational pause; api-keys are long-lived bootstrap credentials with no auto-reissue path on Activate. Revoking on Suspend turns every Suspend → Activate cycle into a re-mint + redistribute incident. The defense-in-depth gap (suspended agent retains a valid scoped key) is closed at the SDK route layer by L07e's `require_sdk_agent` extractor.
- **Default 90-day TTL on scoped keys.** Deferred. Hard-coding `None` denies operators the same long-lived control they already have on `POST /admin/api-keys`. Default 90d would be an outage bomb if D11 (auto-rotation) slips. D11 lands rotation; until then, `None` is the only safe default.
- **New `agk_` prefix to distinguish agent-scoped keys.** Rejected for v1. Existing secret-scanning ecosystems already match `ak_` ; introducing a new prefix breaks them with no security benefit.

## Consequences

- Operators get a one-call onboarding path: `POST /agents` returns both the session JWT (per-session, short-lived) and the scoped api-key (long-lived, single-agent). Mirrors GitHub installation tokens + JWT and AWS access-keys + session-tokens.
- Backward-compatible: existing callers who omit `mint_scoped_key` see no change in shape or behaviour.
- Kill / Quarantine now revoke the agent's scoped api-keys in addition to JWTs. Operators who previously relied on api-keys outliving the agent's lifecycle (none observed in-tree) must re-mint after Activate.
- Suspend behaviour unchanged for api-keys (intentionally). The B2 follow-up to reconcile Suspend's JWT-revocation behaviour against `state_machine.rs`'s "soft pause" comment is unaffected.
- Audit feed gains one `ApiKeyMinted` event per `mint_scoped_key=true` registration, identical in shape to the existing `POST /admin/api-keys` emission. No event-type proliferation.
- The `mint_api_key_row` helper is now the canonical mint primitive. Future mint sites (D11 rotation, M03 metering) call it instead of duplicating the Argon2 / fingerprint / two-path INSERT logic.
- Hard prerequisite: L07a (commit `03774ff1`) closed the `require_agent_scope_match` gap on five lifecycle handlers. Without L07a, a scoped key could call `kill_agent` / `quarantine_agent` against a foreign agent in the same tenant. Both are in main; L07's mint flow assumes their presence.
- The `KillSwitch` primitive in `agentum-lifecycle` is **not** modified. `agentum-lifecycle` does not depend on `agentum-api` and `KillSwitch::new` discards its `_pool` parameter; api-key revocation lives where the route handler already has `state.pool` access.

## References

- `crates/agentum-core/src/models/agent.rs` — `RegisterAgentRequest::{mint_scoped_key, scoped_key_expires_at}`
- `crates/agentum-api/src/routes/admin_keys.rs` — `mint_api_key_row`, `revoke_scoped_keys_for_agent`, `parse_optional_expires_at`
- `crates/agentum-api/src/routes/agents.rs` — `register_agent` (mint path), `kill_agent`, `quarantine_agent` (revoke wires)
- `crates/agentum-integration-tests/tests/l07_scoped_keys.rs` — 7 integration tests covering mint, no-mint, clamp, kill / quarantine revoke, suspend non-revoke, audit double-emit guard
- L07a (commit `03774ff1`) — hard prerequisite (`require_agent_scope_match` on lifecycle handlers)
- L07e (commit `a9ca3e41`) — SDK-plane status-check via `require_sdk_agent` (closes the suspended-agent-with-valid-key gap at the SDK route layer)
- ADR-0007 — default deployment posture (related: safe-by-default defaults across the platform)
