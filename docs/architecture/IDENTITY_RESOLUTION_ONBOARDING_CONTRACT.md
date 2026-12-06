# Identity-Resolution Onboarding Contract (R22 / PDP)

**Status:** current ground truth (2026-07-04). Companion to [`AGENTUM_ENGINE.md`](AGENTUM_ENGINE.md). Written up as finding **PE-2** from the policy-enforcement E2E audit — this is **working-as-designed, agnostic behaviour**, documented here because it is an onboarding footgun that silently fails closed.

## TL;DR (the contract)

When an agent is governed on the zero-code **R22 plane** (LLM reverse-proxy `:7081`) with a tenant identity schema that declares **derived** and/or **`when_missing: reject`** dimensions, the caller **MUST supply the source dimensions those rules depend on** (typically a resolvable `user_email`). If it doesn't:

- a **`when_missing: reject`** dimension (e.g. `customer_id`) → the turn is **rejected** (fail-closed) before it reaches the LLM;
- a **derived** dimension with a `default` (e.g. `user_tier` = `…| default "free"`) → resolves to the **default**, and if a Cedar policy **forbids** that default value (e.g. `forbid(… when user_tier in ["free","non_logged"])`) then **every `llm:chat.completion` is blocked**.

Net effect: an agent onboarded without a resolvable identity looks "completely blocked for no reason." It is not a bug — the engine is enforcing the tenant's declared schema + policy. Provide the identity, or relax the schema/policy.

## Why the engine ignores client-sent values for derived dimensions (anti-spoof)

R22 runs the schema `resolve_dimensions` pass (AGN-2d) **before** masking and policy evaluation. For a **derived** dimension, the engine **computes** the value from its template and **ignores any client-sent header** for it. This is deliberate and is the anti-spoofing guarantee:

- Proven: `eve@acme.com` sending a spoofed `x-agentum-user-tier: free` → the engine derives `enterprise` from the email domain → the request is governed as **enterprise**, not free. The client cannot downgrade/upgrade its own tier.

So `x-agentum-user-tier` (or any header for a derived dim) is **not** an input — the source dimensions (e.g. `user_email`) are. This is what makes the tiering framework-agnostic: the same schema governs LobeChat, LibreChat, Dify, or a raw SDK caller identically, keyed only off the verified source identity.

## Resolution order (where this happens)

Following the identity schema's resolution order at event emit, and mirrored on R22 by `resolve_dimensions` (`crates/agentum-identity-schema/src/resolve.rs`):

1. context dimensions (`withAgentumContext` / ALS)
2. header dimensions (Express/adapter, R22 `X-Agentum-Dimensions` / `X-Agentum-*`)
3. **derived** dimensions — template substitution referencing **earlier-resolved** dimensions only (e.g. `user_tier` from `user_email`)
4. enrichment webhook
5. **required-dimension check** — `when_missing: reject` throws; `null` ships null; `default` substitutes

A derived dim can only reference dimensions resolved in steps 1–2. So `user_tier` derived from `user_email` requires `user_email` to arrive via context or header.

## What a caller must send (the practical checklist)

For an agent whose live schema declares derived tiering + a `when_missing: reject` customer dimension (the common B2B2B shape):

1. **A resolvable `user_email`** (or whatever the derived templates reference) — via `X-Agentum-User-Id`/`X-Agentum-Dimensions` on R22, or `withAgentumContext({ dimensions: { user_email, … } })` in-SDK. The domain must map (e.g. `@acme.com → enterprise`) or hit the template `default`.
2. **Any `when_missing: reject` dimension's source** (e.g. `customer_id` or the email it's derived from) — else the turn is rejected.
3. Do **not** rely on sending `user_tier`/derived values directly — they are ignored (anti-spoof).

## Operator guidance

- If an onboarded agent is "blocked on everything," check the live schema for derived / `when_missing: reject` dimensions and confirm the caller sends the sources. The project **Audit** shows the deny reason (`decision_source: proxy`, a tier/required-dim forbid/reject).
- To make an agent permissive for a demo without a real identity: either relax the schema (`when_missing: null|default`, or no derived tier-forbid), or push a Cedar policy that permits the default tier — **through the revision module** so central and the engine stay in sync.
- The default tier value and the forbid list are **schema + policy** choices, not hardcoded — tune them per tenant.

## Optional hardening (not yet implemented)

A clearer diagnostic when a turn is blocked *because a derived dimension fell back to its default* (vs. an explicitly-asserted value) would shorten onboarding debugging. Today the deny surfaces as a normal tier-forbid; a `reason` annotation like `user_tier defaulted (no resolvable user_email)` would make the footgun self-explaining. Tracked as a follow-up, not a correctness bug.
