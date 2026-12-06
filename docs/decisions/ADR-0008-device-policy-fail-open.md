# ADR-0008: Device-policy fail-open for unregistered devices

**Status:** accepted
**Date:** 2026-05-03
**Deciders:** Agentum core team
**Tags:** `gateway`, `device`, `enforcement`

## Context

The gateway's declared-tools filter is *device-scoped*, not agent-scoped. A device (a host running an Agentum-instrumented agent) has a registry entry that lists which tools its agents are permitted to declare. When traffic arrives from a device that has no registry entry, the filter must decide: allow declared_tools through (fail-OPEN) or block them (fail-CLOSED)?

This is **load-bearing across the policy-source layer**. The gateway is not the only consumer of this decision: `device_policy_loader.rs` falls back to `default_allow_all("gateway")` if no `device_tool_policies` row exists, matching "the fail-open posture of every other policy source on boot." Changing the gateway path without changing the loader (or vice versa) would create a silent inconsistency.

### Threat model

- **Customer surface this enables.** Gradual rollout. A customer deploys the gateway *before* registering every device, then progressively onboards devices over hours or days. Without fail-open, every unregistered device is blocked from the moment the gateway comes up — making "deploy gateway, then onboard" impossible. Operators who want strict enforcement opt-in by registering the device.
- **Accepted risk.** Until a device is registered, its declared_tools list is treated as "allow all." Concretely, the *declared-tools* gate (Gate 2 in [`MITM_PIPELINE.md`](../architecture/MITM_PIPELINE.md)) does not constrain what tools that device's agents can call. Other layers still apply: Cedar policy evaluation (Gate 2 above declared_tools), DLP scanning (Gate 3), HITL advice — none of those are bypassed. "Unfiltered" here means *declared-tools-unfiltered*, not *unevaluated*.
- **Mitigation.** Honestly: nothing in the current implementation surfaces unregistered devices proactively. There is no metric, no warn-level audit event on first-call from an unregistered device, no admin-dashboard "unregistered devices" panel. The mitigation reduces to operator vigilance + the audit log (every tool-call records the device identifier; an operator can query for devices that aren't in the registry). A future revision should add a default warn-level audit event on first-call-from-unregistered-device. Until then, this ADR explicitly states the gap rather than fabricating reassurance.

## Decision

When the gateway's declared-tools filter looks up a device that isn't in the agent registry, it returns an empty `Vec` of declared_tools — which the downstream filter interprets as "allow all". The same fail-open posture is mirrored by every other policy source on boot.

This is a deliberate choice, validated by an investigation on 2026-05-03: five independent intent signals in code (a docstring naming "historical fail-open", a debug log, a named test, a test rationale comment, and a cross-cutting pattern in the device-policy loader), zero counter-signals, no TODO markers indicating the choice is unsettled.

## Alternatives considered

- **Fail-CLOSED for unregistered devices.** Rejected: makes "deploy gateway, then progressively onboard devices" impossible. Operators would have to register every device before any traffic, blocking the most common deployment topology.
- **Require pre-registration enforced at the gateway.** Rejected: same operational issue, plus it shifts work to a registration step that has no good UX before traffic is observed.
- **Fail-CLOSED with a per-tenant config knob.** Rejected for v1: the knob has one safe setting (CLOSED) for high-compliance tenants and one usable setting (OPEN) for everyone else; the right answer is per-tenant policy, not per-deployment config. Cedar policies can already encode "deny if device.registered = false" for tenants who want strict mode.
- **Add the missing mitigation now (warn-level audit + admin panel).** Deferred, not rejected. The ADR documents the gap so the follow-up has a clear hook.

## Consequences

- Unregistered devices have unrestricted *declared-tools* access until registered. Cedar policy and DLP still apply; this is not "no enforcement" — it is "no declared-tools enforcement" specifically.
- Operators who need strict-mode enforcement must either pre-register every device or author a Cedar policy that denies unregistered-device principals.
- The fail-open posture is consistent across policy sources (gateway lookup, device_policy_loader, the test contract). Any change must update all three.
- Compliance language must qualify "device-level enforcement" claims accordingly.
- A follow-up should add a default warn-level audit event on first-call-from-unregistered-device, so the gap surfaces operationally rather than only on retroactive query.

## References

- `crates/agentum-gateway/src/enforcer.rs:740-743` — docstring: *"preserving the historical fail-open for genuinely un-managed devices"*
- `crates/agentum-gateway/src/enforcer.rs:780` — debug log message: `"LocalDevice: no registered agent for device — declared_tools fail-open"`
- `crates/agentum-gateway/src/enforcer.rs:1115-1119` — test rationale comment: *"un-registered device must fail-open … operators who want strict enforcement opt in by registering the device"*
- `crates/agentum-gateway/src/enforcer.rs:1120` — `helper_returns_empty_for_unregistered_device` test (asserts the contract)
- `crates/agentum-gateway/src/device_policy_loader.rs:18-26` — cross-cutting pattern: *"matches the fail-open posture of every other policy source on boot"*
- `docs/architecture/MITM_PIPELINE.md` — Gate 2 (declared-tools filter) + "Where MITM is not universal"
