# ADR-0004: Cedar evaluation is fail-CLOSED on context-parse failure

**Status:** accepted
**Date:** 2026-05-03
**Deciders:** Agentum core team
**Tags:** `policy`, `cedar`, `security`

## Context

`PolicyEngine::evaluate` takes a JSON `context` blob and feeds it to Cedar. The blob is constructed by callers (API handlers, gateway enforcer, SDK evaluator). A malformed or unparseable context can occur from: a caller bug, a request body shape change, a corrupted serialization, or — in the worst case — an attacker probing for evaluation crashes.

Cedar itself, given a malformed context, would surface a parse error. The engine has to do *something* with that error before returning to the caller. The two viable choices:

1. **Fail-OPEN**: log the error, evaluate with an empty context, return whatever Cedar says.
2. **Fail-CLOSED**: short-circuit to `Outcome::Deny { reason: "invalid context: ..." }`, do not evaluate.

The wider engine has analogous decisions at other layers: transport timeouts in the SDK's HTTP client (fail-CLOSED), revocation cache on Redis outage (fail-OPEN — see jwt_cache.rs:45), JWKS rotation lag (graceful refresh). This ADR is specifically about context-parse failure.

## Decision

`run_cedar()` short-circuits to `Outcome::Deny { reason: "invalid context: <error>" }` on context-parse failure. No Cedar evaluation runs. The denial reason is propagated to the caller and emitted as an audit event.

## Alternatives considered

- **Fail-OPEN with empty context.** Rejected: an attacker who can induce a parse error can effectively bypass any policy that depends on context fields (most do). The bypass would be silent at the policy layer and look like an "allow" in audit logs.
- **Fail-OPEN with a logged warning.** Rejected for the same reason; the audit log entry doesn't help if the request was already allowed.
- **Per-tenant config.** Rejected: introduces a knob whose only safe setting is fail-CLOSED. Knobs that have one safe setting should be hardcoded.

## Consequences

- Caller bugs (malformed context) surface as policy denials, not as 500s. Surface symptom is a "denied: invalid context" entry in the audit log; root cause is upstream.
- Compliance-friendly: there is no path through the engine that allows a request when context is broken.
- Customer-visible failure mode: a deploy that ships a broken context shape causes a wave of denials. Mitigation: the audit event includes the parse error message, so root cause is one query away.
- Symmetric with the SDK's transport-timeout fail-CLOSED in `cedar-client.ts` — both layers err on the side of denial when the input is uninterpretable.

## References

- `crates/agentum-authz/src/policy.rs:933-945` — the `if let Err(e) = serde_json::from_str(...)` short-circuit
- `crates/agentum-authz/src/policy.rs:305` — `pub async fn evaluate` (entry point)
- `crates/agentum-authz/src/policy.rs:551` — `evaluate_inline` (same fail-CLOSED contract for ad-hoc validation)
- `sdk/typescript/src/evaluation/cedar-client.ts:45` — symmetric fail-CLOSED on transport timeout
- `docs/architecture/CEDAR_POLICY_LIFECYCLE.md` — full evaluate flow
