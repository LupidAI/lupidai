# Architecture Documentation

**TL;DR** - The docs in this directory describe Agentum as a *system*: subsystems, their contracts, and the design pressures that shaped them. Read them when onboarding, when designing a subsystem that will intersect with an existing one, or when you need the rationale behind a design decision. Individual decisions are recorded as ADRs in [`../decisions/`](../decisions/).

## Reading order

1. **[SYSTEM_MAP.md](SYSTEM_MAP.md)** - single-page map of the repository: crates, SDKs, frontend, where things live.
2. **[AGENTUM_ENGINE.md](AGENTUM_ENGINE.md)** - the agent-side engine: the local PDP, the LLM reverse proxy and the three enforcement planes.
3. **[SHIELD.md](SHIELD.md)** - the kernel-level endpoint enforcement subsystem (eBPF, netfilter, systemd).
4. **[LLM_INTERCEPTION.md](LLM_INTERCEPTION.md)** - MITM-at-proxy interception, domain detection and the three-gate decision model. Sits on top of Shield.
5. **[POLICY_DISTRIBUTION.md](POLICY_DISTRIBUTION.md)** - how endpoints learn which policy to enforce.
6. **[OBSERVABILITY.md](OBSERVABILITY.md)** - the endpoint -> central audit pipeline.

## Index

- [SYSTEM_MAP.md](SYSTEM_MAP.md) - repository map
- [AGENTUM_ENGINE.md](AGENTUM_ENGINE.md) - agent-side engine and planes
- [SHIELD.md](SHIELD.md) - endpoint enforcement (eBPF + netfilter + systemd)
- [LLM_INTERCEPTION.md](LLM_INTERCEPTION.md) - TLS MITM + three decision gates
- [MITM_PIPELINE.md](MITM_PIPELINE.md) - gateway MITM pipeline
- [SDK_ENFORCEMENT_MODEL.md](SDK_ENFORCEMENT_MODEL.md) - SDK autopatch enforcement
- [CEDAR_POLICY_LIFECYCLE.md](CEDAR_POLICY_LIFECYCLE.md) - Cedar engine and policy reload
- [POLICY_DISTRIBUTION.md](POLICY_DISTRIBUTION.md) - local PDP + manifest + signed bundles
- [AUDIT_EVENT_LIFECYCLE.md](AUDIT_EVENT_LIFECYCLE.md) - audit events end to end
- [OBSERVABILITY.md](OBSERVABILITY.md) - endpoint -> central audit pipeline
- [HITL_PLANE_COVERAGE.md](HITL_PLANE_COVERAGE.md) - what human-in-the-loop does on each plane
- [IDENTITY_RESOLUTION_ONBOARDING_CONTRACT.md](IDENTITY_RESOLUTION_ONBOARDING_CONTRACT.md) - identity resolution on the R22 plane
- [PDP_LATENCY_BASELINE.md](PDP_LATENCY_BASELINE.md) - measured PDP latency

Lower-level reference (predates the three-plane model, kept for reference): `overview.md`, `data-flow.md`, `database-schema.md`, `multi-tenancy.md`.

## Conventions for these docs

- Every doc opens with a short TL;DR.
- Every decision documents the rejected alternative(s): "we chose X" without "over Y because Z" is incomplete.
- Diagrams (mermaid or ASCII) appear wherever data flow is non-obvious.
