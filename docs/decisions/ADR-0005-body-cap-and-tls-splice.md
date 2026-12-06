# ADR-0005: 4 MiB body cap on shield-proxy; non-LLM hosts are TLS-spliced

**Status:** accepted
**Date:** 2026-05-03
**Deciders:** Agentum core team
**Tags:** `gateway`, `mitm`, `performance`

## Context

The MITM proxy (gateway and shield-proxy alike) must buffer request and response bodies to perform DLP scanning and policy evaluation. There are two cost dimensions:

1. **Memory.** A multi-GB upload would buffer entirely in memory before any inspection — a single such request can OOM the proxy.
2. **CPU and latency.** Deep inspection of every TLS connection through the proxy includes hosts that are not LLM providers (S3, Stripe API, internal services). Inspecting all of them buys nothing for v1's scope (AI traffic) and costs latency on every connection.

The choice is what to do with bodies that exceed an inspectable size, and what to do with non-LLM hosts.

## Decision

- **Body cap: 4 MiB.** Bodies exceeding the cap are forwarded **without** policy/DLP inspection. The request is not blocked — it passes through. (Cap is enforced at `crates/agentum-mitm-core/src/body_filter.rs`.)
- **Non-LLM TLS splice.** Hosts not classified as LLM providers by `agentum-llm-domains` are TLS-spliced: the proxy passes raw bytes through without decryption. SNI is observed (so we still get connection-level audit events), but request/response content is never seen.

Both behaviors are documented as "Where MITM is not universal" in [`MITM_PIPELINE.md`](../architecture/MITM_PIPELINE.md).

## Alternatives considered

- **No body cap; chunked streaming inspection.** Rejected for v1: streaming DLP requires per-classifier streaming state machines (regex on chunked input is hard); not all classifiers can run in streaming mode without losing accuracy. Revisit when the DLP classifier set is stable.
- **Body cap with hard block on overflow.** Rejected: a determined customer (or a misconfigured client) hitting a legitimate large upload would see their request fail with no clear remedy. Better to forward and emit a `BodyCapExceeded` audit event so operators can see the gap.
- **Inspect all hosts.** Rejected: latency cost on every TLS connection (including S3 multi-MB uploads) is unacceptable, and inspection of non-LLM SaaS egress is a v1.1+ scope.
- **Per-host configurable cap.** Rejected for v1: configuration surface area without a clear customer ask. The 4 MiB number covers realistic LLM prompt/response sizes (current frontier models are ~32K–200K tokens, well under 4 MiB JSON).

## Consequences

- Bodies > 4 MiB pass through unfiltered. **DLP cannot catch exfiltration via a single oversized LLM request.** State this in any "we enforce X" external claim.
- Non-LLM hosts are visible only at the SNI layer. Compliance and DLP for non-LLM SaaS egress are not in v1 scope.
- Compounded with audit findings A1 (Cohere/Gemini observed-but-not-enforced) and C1 (H1/H2 parity gap), this is the audit's "compound risk A". The "Where MITM is not universal" subsection of [`MITM_PIPELINE.md`](../architecture/MITM_PIPELINE.md) gathers all caveats in one place.
- Operators who want true universal interception need a different deployment topology (full-fidelity MITM with no splice, no cap) — out of v1 scope.

## References

- `crates/agentum-mitm-core/src/body_filter.rs` — body-cap enforcement (`body_cap` config)
- `crates/agentum-shield-proxy/src/passthrough.rs` — TLS splice path for non-LLM hosts
- `crates/agentum-llm-domains/src/lib.rs` — LLM host classifier (the splice predicate)
- `docs/architecture/MITM_PIPELINE.md` — full pipeline + "Where MITM is not universal"
- Audit finding C1 (H1/H2 parity), A1 (Cohere/Gemini gap) — together with this ADR they constitute compound risk A
