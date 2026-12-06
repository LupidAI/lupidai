# ADR-0007: Default deployment posture is enforce-mode + DLP-block at high/critical (D4 flipped, observe-mode preserved as opt-in)

**Status:** accepted — defaults flipped in commit (this PR / D4)
**Date:** 2026-05-03 (flip landed 2026-05-05)
**Deciders:** Agentum core team
**Tags:** `defaults`, `deployment`, `compliance`

## Context

A new operator deploys Agentum and points production traffic at it. Two failure modes:

1. **Defaults too strict** → first-day deploy breaks customer traffic. The operator hasn't authored policies yet; suddenly-enforced denials cause an outage. They turn Agentum off and never come back.
2. **Defaults too permissive** → the deployment claim "Agentum enforces X" comes with a footnote: "in default config, observe-mode is non-blocking; flip these knobs to enforce." Compliance reviewers correctly flag that an out-of-the-box install does not enforce anything by default.

The shipping defaults — `agentum.example.yaml:8` is `gateway_mode: "observe"`, `.env.example` does not set `AGENTUM_DLP_ACTION_HIGH=block` — were chosen for failure mode (1) at v0/early-v1. Issue D4 covers the flip toward failure mode (2)'s side.

## Decision

- **v1 ships with the historical defaults**: `gateway_mode: "observe"` (non-blocking), DLP severity actions = warn-all. Rationale: don't break customer traffic on first deploy. Onboarding flow has explicit "flip to enforce" call-to-action.
- **Issue D4 will flip the shipped defaults** to `gateway_mode: "enforce"` and `AGENTUM_DLP_ACTION_HIGH=block`. The flip happens in `agentum.example.yaml` and `.env.example`.
- **Observe-mode is preserved as a documented opt-in.** Some operators (compliance-first deployments where data must be observed but not blocked, audit-only deployments, regression-comparison rollouts) need observe-mode. After D4 lands, observe-mode remains a tested and supported configuration; only the *default* changes.

This ADR documents both rationales: why the original defaults were permissive, and why the D4 flip is correct. Both decisions stand together so future readers don't unwind the flip looking at only one half.

## Alternatives considered

- **Ship enforce-mode from day 1.** Rejected at v0: would have caused first-deploy outages for early customers with no policies authored. Reasonable now (pre-D4 → post-D4) because the onboarding flow now writes a permit-all default policy ([`ADR-0003`](ADR-0003-default-permit-policy-on-register.md)) so enforce-mode doesn't immediately deny everything.
- **Drop observe-mode entirely after D4.** Rejected: removes a legitimate use case (audit-only deployments) and makes regression-comparison rollouts harder. Observe-mode is a tool, not a default.
- **Tier-gate enforce-mode (free-tier observe, paid enforce).** Rejected: muddles defaults across plans; creates two test matrices.

## Consequences

- **Pre-D4**: every external claim "Agentum enforces X" must footnote that defaults are permissive and operators must flip them.
- **Post-D4**: defaults align with the enforce claim. Customers upgrading from pre-D4 receive a release-note-level callout; the operator must consciously *opt back into* observe-mode if they need it.
- Both modes get test coverage. Observe-mode tests assert non-blocking + audit emission; enforce-mode tests assert deny semantics.
- Documentation must state both defaults clearly (current and post-D4) until D4 is shipped, then collapse to the single post-D4 default with observe-mode listed as an option.
- Deployment templates (Helm chart, Docker compose, Terraform) must update in lock-step with D4.

## References

- `agentum.example.yaml:8` — `gateway_mode: "enforce"` (post-D4 default; was `observe` pre-flip)
- `.env.example` — `AGENTUM_DLP_ACTION_HIGH=block`, `AGENTUM_DLP_ACTION_CRITICAL=block` (post-D4 default; absent pre-flip)
- `crates/agentum-mitm-core/src/body_filter.rs` — in-code `Lazy::new(...)` defaults flipped to `Block` at high/critical so operators with no env set still get safe defaults; `warn_all()` retained as a named constructor for tests/legacy
- Related: [`ADR-0003`](ADR-0003-default-permit-policy-on-register.md) — per-agent register-time policy default (orthogonal; not changed by D4)
- Related: [`ADR-0005`](ADR-0005-body-cap-and-tls-splice.md) — body cap + splice (pre-existing limits unaffected by D4)
