# ADR-0023: Service Catalog Vision — "Agentum as AWS for AI Agents"

**Status:** accepted  
**Date:** 2026-05-10 (renumbered 2026-05-31 from ADR-0013 to resolve a collision with ADR-0013 Custom Alert Rules Engine; renumbered again 2026-06-18 from ADR-0022 to ADR-0023 to resolve a collision with ADR-0022 Feature-Scope Placement — the authoritative ADR-0022)  
**Deciders:** Agentum core team  
**Tags:** `product-strategy`, `tiering`, `monetization`, `framework`

## Context

Agentum started as a governance layer (authz, audit, session management) with a single flat tier. As the product surface grows — User Analytics, Compliance, Observability, Advanced AuthZ — we need a coherent philosophy for how capabilities are introduced, gated, and monetized. Without this, every new feature reinvents its own tier-check, upsell surface, and retention policy.

The framing that has emerged from product discussions is **"Agentum as AWS for AI agents"**: a service catalog where core capabilities are free (or low-cost) and advanced capabilities are tiered opt-in services. This ADR records that philosophy so future spec rounds don't re-litigate it.

## Decision

### 1. Core vs. Service distinction

| Category | Definition | Examples | Tiering |
|----------|-----------|----------|---------|
| **Core** | Required for Agentum to function as a governance platform. Every tenant needs this. | Session management, Cedar authz, audit logging, operator management | Free tier includes generous limits |
| **Service** | Adds operational value but is not required for basic agent governance. Operators opt in per-agent or per-tenant. | User Analytics, Compliance Profiles, SIEM Export, Advanced Observability, Policy Bundles | Tiered; higher tiers unlock deeper features |

### 2. Three gating primitives

When a service is introduced, it uses **one or more** of these primitives:

1. **`TierLimits` boolean flag** — `allow_<service>` in `TierLimits`. Backend routes call `enforce_boolean_feature()`. Returns 403 in strict mode, warning header in advisory mode.
2. **`TierLimits` numeric quota** — `max_<resource>` in `TierLimits`. Backend routes call `enforce_numeric_quota()`. Returns 429 in strict mode.
3. **Query-time retention / depth filter** — Analytics queries filter by date range or feature depth based on tier. This is softer than a boolean gate; it lets free-tier customers see *some* data (discoverability) while limiting historical depth or advanced dimensions.

### 3. Opt-in conventions for services

- Services are **enabled by default** at the tier level (the `TierLimits` flag defaults to `true` for all tiers).
- Operators **disable** via `tenant_settings.feature_overrides` if they have compliance or privacy reasons.
- Per-agent toggles are used when the service has agent-scoped configuration (e.g., `agents.external_org_field` for org extraction). NULL / omitted = feature disabled for that agent.
- Free tier gets **write-everywhere, gate-on-read**: data is collected for all tiers so upgrades show instant history. Limits are enforced by retention window, query depth, or feature availability — not by dropping data.

### 4. Frontend discoverability over hiding

- Nav items render for everyone (discoverability). Clicking a service routes to the feature if entitled, or to an upsell page if not.
- The `<FeatureGate>` component (to be built when a second service needs it) supports `mode="hide"` and `mode="upsell"`. It is **YAGNI until N≥2 services**.
- Until then, backend 403s with a clear message are acceptable.

### 5. Framework deferred until second consumer

The reusable "Service Catalog Framework" (`N03`) — comprising `<FeatureGate>`, `useTenantLimits()`, a tenant-facing limits endpoint, and standardized upsell pages — is **explicitly deferred**. It will be drafted and built when a second service (e.g., Compliance Profiles v2, Advanced Observability) needs the same primitives. Building it for one consumer (User Analytics) is premature abstraction.

## Alternatives considered

- **Build N03 framework now, before any service needs it.** Rejected. Premature abstraction. The framework's shape will be better informed by the second consumer's actual requirements.
- **Hide nav items for unentitled tiers.** Rejected. Discoverability is a product signal. Hiding features reduces upgrade conversion and makes operators unaware of capabilities.
- **Paywall data collection (free tier doesn't write).** Rejected. Free-to-Pro upgrades would show empty history, creating a "data penalty" that discourages upgrades.
- **Per-tenant feature flags instead of tier-based flags.** Rejected for v1. Tier-based flags are simpler and match the existing `TierLimits` + `feature_overrides` pattern. Per-tenant a-la-carte flags may be added later for enterprise sales.

## Consequences

- User Analytics (U01b/U01a) ships **without** tier gating. It is enabled for all tenants who have the backend. No `<FeatureGate>`, no upsell page, no `allow_user_analytics` flag.
- The next service to ship (post-U01b) will drive the creation of `N03` and the tenant-facing limits endpoint. At that point, User Analytics may be retrofitted with the `<FeatureGate>` and upsell surface if product decides to tier it.
- `audit_retention_days` enforcement gap (M-series ticket) is acknowledged as a separate operability bug, not a U01b prerequisite.
- B2B2B / multi-org awareness (`external_org_id`, org claim extraction) is deferred until a real customer requires it. The current `agent_users` schema is sufficient for single-org-per-user analytics.

## References

- `crates/agentum-core/src/tier_limits.rs` — existing gating primitives
- `crates/agentum-api/src/routes/quota.rs` — `enforce_boolean_feature`, `enforce_numeric_quota`
