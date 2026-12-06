# ADR-0003: Default per-agent policy on first register is permit-all

**Status:** accepted
**Date:** 2026-05-03
**Deciders:** Agentum core team
**Tags:** `policy`, `onboarding`, `cedar`

## Context

When a new agent registers via `/sdk/register`, the API needs a Cedar policy on disk for that agent so the engine has something to evaluate. Two choices:

1. **Deny-all default**: write `forbid(principal, action, resource);` (or write nothing — Cedar's empty PolicySet denies). Operators must author and PUT a policy before the agent can call any tool.
2. **Permit-all default**: write `permit(principal, action, resource);`. The agent can call anything immediately; operators progressively narrow as they observe real tool_calls.

This is **distinct** from the gateway-wide deployment posture (see [`ADR-0007`](ADR-0007-default-deployment-posture.md)) — that ADR covers `gateway_mode` and DLP defaults; this ADR covers the per-agent register-time policy.

## Decision

On first agent registration with no existing policy, the API writes a permit-all policy: `permit(principal, action, resource);` (constant `DEFAULT_PERMIT_POLICY` at `crates/agentum-api/src/routes/sdk.rs:52`, written to disk at `:367`). Operators are expected to narrow the policy as they observe their agent's actual tool-call patterns.

This is **not** changed by issue D4. D4 flips the gateway deployment posture (observe → enforce); the per-agent register-time policy default is orthogonal and remains permit-all.

## Alternatives considered

- **Deny-all default.** Rejected: agent registration would silently break — the agent registers successfully but every subsequent call denies, with no obvious signal pointing at the missing policy. Onboarding bugs would dominate support load.
- **Require explicit policy in the register call body.** Rejected: forces operators to author a Cedar policy before they have any data about which actions matter. Friction cost is high for early-stage tenants who haven't decided their policy taxonomy yet.
- **Permit-all but only for N hours / N calls.** Rejected for v1: implementation complexity (policy expiry isn't a Cedar concept; we'd add app-layer state). Revisit if observed-but-never-narrowed agents become a real problem.

## Consequences

- New agents have unrestricted tool access until an operator narrows their policy. **The onus is on the operator.**
- Audit visibility is the mitigation: every tool-call is recorded, so an unwary operator can audit retroactively and narrow.
- The Cedar engine itself remains fail-CLOSED — empty PolicySet still denies; we are choosing to write `permit` deliberately, not relying on engine defaults.
- Onboarding paths — UI tutorials, CLI bootstrap, getting-started docs — should call out the progressive-narrowing model so operators understand the default is *not* a security claim.
- This default does not bypass other layers: device-scoped declared_tools filtering, DLP gates, and HITL advice still run on top.

## References

- `crates/agentum-api/src/routes/sdk.rs:52` — `const DEFAULT_PERMIT_POLICY: &str = "permit(principal, action, resource);\n";`
- `crates/agentum-api/src/routes/sdk.rs:367` — the write site that materializes the default policy on first register
- `docs/architecture/CEDAR_POLICY_LIFECYCLE.md` — full reload + evaluate flow
- Related: [`ADR-0007`](ADR-0007-default-deployment-posture.md) (deployment posture is a *different* decision)
