# HITL Plane Coverage — what `@advice("require_hitl")` actually does on each plane

**Status:** current as of the 2026-06-14 HITL rework (specs HITL-1…HITL-11). Supersedes the pre-rework assumption that HITL was uniformly enforced.

This document is the **honest, no-overclaim** statement of runtime tool-call HITL reach. It covers **runtime `@advice("require_hitl")`** only — the per-invocation human-approval gate. The separate **revision-approval SoD** system (`lupid revision approve`, approval keys) is change-management, not runtime HITL, and is out of scope here.

## The contract

A Cedar rule annotated `@advice("require_hitl[:approvals=N,timeout=S]")` that contributes to a **deny** decision causes the engine to set an additive, non-droppable signal — `AuthzResult.hitl_pending = true` (HITL-1, `crates/agentum-pdp/src/engine.rs`). Every consumer that sees a decision can read this flag (or re-parse `advice`); it is **impossible to silently ignore by omission** because it is a first-class field, not a side-channel.

How that signal is honored depends on what each plane can physically do. The hard constraint: **a streaming LLM completion cannot be un-generated.** Only a *synchronous decision point* — before any upstream byte is sent — can hold a request and wait for a human.

## Per-plane matrix

| Plane | Behavior on `require_hitl` deny | Mechanism | Spec |
|---|---|---|---|
| **SDK — Express / Fastify guard** | **ENFORCE** (pause, await human, then proceed) | `session.requestApproval()` polls the central HITL queue; on approve the call proceeds, grant cached | pre-existing + HITL-1 |
| **SDK — NestJS guard** | **ENFORCE** | same, via a long-lived approval session + a **live** `hitlAddonEnabled()` getter (re-read each `canActivate`) | HITL-6 |
| **R22 reverse proxy (:7081)** | **ENFORCE at the pre-flight gate** (synchronous hold) | the proxy registers a oneshot waiter, creates an approval request on central via the service endpoint, and **holds the HTTP request** (`tokio::timeout`, semaphore-capped 64) until the SSE-delivered grant fires the waiter → forwards; timeout/deny → 403 | HITL-4 |
| **Cloud gateway (MITM)** | **ADVISORY** (detect → create request → 403 + header) | creates the approval request via the service endpoint, returns **403 with `X-Agentum-Hitl-Request-Id`**; it does NOT block (MITM-stateless, no resume loop) | HITL-5 |
| **Endpoint (shield-proxy)** | **ADVISORY — Phase 1** (deny + audit) | on `hitl_pending` the sync Cedar gate denies and emits a `hitl_required` audit event; a prior approval still short-circuits via the bundle grant cache. Full tunnel-hold is Phase 2 | HITL-9 |
| **SDK — autopatch / NextJS middleware** | **ADVISORY** (warn once + fail-closed deny) | no per-request session to suspend; emits a one-time `console.warn` and lets the deny stand — never hangs, never re-invokes the LLM (a re-invoke would change `args_hash` and miss any grant) | HITL-8 |

**ENFORCE** = the action is paused and only proceeds on human approval. **ADVISORY** = the action is **blocked (fail-closed)** and an approval request may be created/audited, but there is no built-in resume loop on that plane — a human can approve, but the original blocked request does not itself resume (the agent must retry, and on the SDK/R22 planes a retry then short-circuits on the cached grant).

## The streaming boundary (stated plainly)

There are two Cedar checkpoints in the R22 proxy:

1. **Pre-flight admission gate** — runs *before* the upstream LLM is contacted, including for `stream: true` requests. This can hold the whole request. **This is where R22 HITL enforces.**
2. **Per-tool streaming closure** — runs as tool calls arrive *inside* an already-open response stream. It is a synchronous `bool` and **cannot pause** — the model has already emitted the call. It denies (strips/notices the tool result) but cannot wait for a human.

Honest claim: *"A tool call discovered mid-stream can have its result blocked at delivery, but cannot be un-generated. Pre-flight admission holds the request fully."*

## Why the gateway returns 403, not 503

For zero-code agents (e.g. LobeChat) a 503 is fail-silent and frameworks auto-retry it into a storm. **403 is the correct fail-closed HTTP semantic** and is exactly what these agents already see on a plain deny. SDK-wired agents additionally read `X-Agentum-Hitl-Request-Id` and can poll. The gateway **awaits** the create-request and never fire-and-forgets; on a create failure it returns 403 + `X-Agentum-Deny-Reason: require_hitl_create_failed` + a WARN (operator-visible, not silent).

## Durability & cross-replica

- Grants persist to Postgres (`hitl_grants`, migration 173) **before** the SSE emit — no zombie-approved TOCTOU. Grant TTL derives from `require_hitl:timeout=` (clamped 10–3600s), not a hardcoded 300s.
- Grants reach PDPs via SSE (`UrgentEvent::HitlGrant`, tenant-scoped) with `pg_notify` cross-replica fan-out and a `?bundle=true` catch-up that includes live `hitl_grants` rows — no approved grant is lost across an SSE reconnect.
- Cross-replica SSE latency caveat: a grant approved on replica A reaches replica B's PDPs within one SSE hop (or the next bundle poll); a held R22 request resolves as soon as the grant lands.

## Auth surface (non-SDK planes)

Non-SDK planes create approval requests via `POST /api/v1/hitl/service/requests` (HITL-2), authenticated by the existing `X-Agentum-Operator` HMAC, requiring **Operator** role, with a **cross-tenant guard** (the body's `agent_id` must belong to the caller's tenant), **idempotency** (a duplicate `(agent, tool, args_hash, window)` returns the existing `request_id`), and a 60/min/agent rate limit. Deployment note: front this route with an ingress `deny from 0.0.0.0/0` (same posture as `/api/v1/bundle`) — the HMAC is time+agent-bounded, not source-IP-bounded. **Deployments wiring R22/gateway HITL must set the PDP/gateway operator role to `operator`** (the PDP default is `viewer`, which the service endpoint rejects).

## Console honesty

The per-agent HITL badge is currently **2-state** (`hitl-capability-available` / `hitl-capability-not-enforcing`), driven by the live `addon.policy.hitl` flag, with the plane nuance in the tooltip. It deliberately does **not** claim `proxy-enforced` vs `sdk-enforced` vs `advisory-only` per agent, because that distinction is a deployment fact not yet on the agent record (tracked: `HITL-FOLLOWUP-agent-plane-signal`).

## Known follow-ups

- `HITL-FOLLOWUP-agent-plane-signal` — backend `hitl_enforcement` field → full 3-state badge.
- `HITL-FOLLOWUP-operator-hmac-neutral-crate` — consolidate the 3 operator-HMAC implementations (pdp/gateway/api) to kill drift risk.
- Endpoint Phase-2 — HTTP/2 head-of-line analysis for a real shield-proxy tunnel hold.
- HITL audit-event vocabulary is not fully unified across planes (R22 `llm_hitl_hold`/`llm_tool_call_blocked`; endpoint/gateway `hitl_required`) — consider unifying.
