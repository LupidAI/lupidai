/**
 * Pure-logic helper that maps a card's inputs (catalog row + effective
 * state + archetype + dismissal + tenant tier) to one of its visual states.
 *
 * Priority order (most restrictive first); kind-mismatch wins over
 * everything because the addon cannot be legally enabled at the current
 * project's governance mode:
 *   0. kind-mismatch      — addon.allowed_kinds excludes project.kind
 *   1. mandatory          — catalog says default_state == "mandatory"
 *   2. not-applicable     — backend applicability == "not_applicable"
 *                           (declared-absent / wrong plane; non-toggleable,
 *                           carries the reason). Mandatory still wins above it.
 *   3. tier-locked        — tenant tier below addon.tier_required
 *   4. dependency-unmet   — at least one `requires` entry not enabled
 *   5. inherited          — enabled but the winning source is a higher scope
 *   6. enabled-here       — enabled and the winning source matches scope
 *   7. dormant            — backend applicability == "unknown" (not yet
 *                           observed); toggle still allowed, dormant hint.
 *   8. recommended        — archetype-matched and not dismissed
 *   9. available          — default
 *
 * Applicability (INTEG-A2) is honest, shape-driven state from the backend:
 *   - `not_applicable` is a hard, non-interactive state — it beats the
 *     enable/dependency/recommended states but NOT mandatory (audit.core
 *     stays locked-on regardless of shape).
 *   - `unknown` (dormant / "not yet observed") is the agnostic proxy-only
 *     agent case: declared intent still counts, so the operator may still
 *     toggle it on. It only changes how the NOT-yet-enabled card reads — an
 *     already-enabled/inherited addon keeps its existing state.
 *
 * `loading` is reserved for the parent component to surface itself
 * (effective query in flight); it never comes out of this function.
 */

import type { AddonCatalogEntry, Archetype, ProjectKind } from "@/lib/types"
import type { ScopeKind } from "@/lib/actions"

/** Shape-driven applicability tri-state from the backend (INTEG-A1/A2). */
export type Applicability = "applicable" | "not_applicable" | "unknown"

export type CardState =
  | { kind: "mandatory" }
  | {
      kind: "enabled-here"
      source: "project" | "workspace" | "tenant" | "catalog"
    }
  | {
      kind: "inherited"
      inheritedFrom: "workspace" | "tenant" | "catalog"
      hasOverride: boolean
    }
  | { kind: "recommended" }
  | { kind: "available" }
  | { kind: "tier-locked"; requiredTier: string }
  | { kind: "dependency-unmet"; missingDependency: string }
  | { kind: "kind-mismatch"; projectKind: ProjectKind }
  // INTEG-A2: honest applicability states.
  // `not-applicable` is non-interactive and carries the backend reason.
  | { kind: "not-applicable"; reason: string }
  // `dormant` ("not yet observed") keeps the toggle available; `reason`
  // is the backend hint, surfaced as a subtle "activates when observed".
  | { kind: "dormant"; reason: string }
  | { kind: "loading" }

export interface EffectiveAddonValue {
  enabled: boolean
  source: "project" | "workspace" | "tenant" | "catalog"
  config: Record<string, unknown>
  inherited_config?: Record<string, unknown> | null
  override_config?: Record<string, unknown> | null
  dismissed_recommendation?: boolean
  /** INTEG-A1/A2: shape-driven applicability (snake_case wire value). */
  applicability?: Applicability
  /** Human-readable reason for the applicability state. */
  applicability_reason?: string
  /**
   * INTEG-C1: honest enforcement posture, mirrored onto the effective wire
   * (`EffectiveAddOnStateBody`, `routes/addons.rs`) so per-scope effective
   * reads carry the same posture as the catalog. The card prefers the
   * catalog entry's value but falls back to this when the catalog entry's
   * posture is absent at runtime (stale cache / partial payload). See
   * `AddonCatalogEntry.enforcement_status` for value semantics.
   */
  enforcement_status?: "enforced" | "plane_level" | "planned"
}

const TIER_ORDER = ["free", "starter", "pro", "enterprise"] as const
type Tier = (typeof TIER_ORDER)[number]

function tierAtLeast(current: string, required: string): boolean {
  const ci = TIER_ORDER.indexOf(current as Tier)
  const ri = TIER_ORDER.indexOf(required as Tier)
  if (ci === -1 || ri === -1) {
    // Unknown tier — fail open ("treat as sufficient"); tier-locked is
    // advisory in v1 and an unknown current tier should not silently
    // block the catalog browsing UX.
    return true
  }
  return ci >= ri
}

/**
 * Whether the `requires` chain dependency `dep` is enabled in the
 * effective-state map for the scope we're currently viewing.
 *
 * `effective` here is the full per-scope EffectiveAddonsResponse map
 * (keyed by addon id), NOT a single entry.
 */
function isDependencyMet(
  dep: string,
  effectiveMap: Record<string, EffectiveAddonValue> | undefined,
): boolean {
  const e = effectiveMap?.[dep]
  return !!e?.enabled
}

export function computeCardState(
  addon: AddonCatalogEntry,
  effective: EffectiveAddonValue | undefined,
  effectiveMap: Record<string, EffectiveAddonValue> | undefined,
  archetype: Archetype | undefined,
  tenantTier: string,
  scopeKind: ScopeKind,
  // Optional for backward compat with workspace/tenant-scope callers,
  // where "the project's kind" doesn't apply. When provided and the
  // addon's `allowed_kinds` list excludes the project's kind, return
  // `kind-mismatch` as the most-restrictive state (beats mandatory).
  projectKind?: ProjectKind,
): CardState {
  // 0. Kind mismatch — beats everything. The addon cannot be enabled at
  // the current project's governance mode at all (typed sentinel). Empty
  // / undefined `allowed_kinds` means "universal" and does NOT trigger
  // this state.
  if (
    projectKind !== undefined &&
    addon.allowed_kinds !== undefined &&
    addon.allowed_kinds.length > 0 &&
    !addon.allowed_kinds.includes(projectKind)
  ) {
    return { kind: "kind-mismatch", projectKind }
  }

  // 1. Mandatory beats everything else for v1 — audit.core stays locked-on
  // regardless of computed shape, so this short-circuits before any
  // applicability handling.
  if (addon.default_state === "mandatory") return { kind: "mandatory" }

  // 2. Not-applicable (INTEG-A2). The backend computed this add-on doesn't
  // apply to the project's agent shape (wrong plane, or a declared-absent
  // facet). It is non-interactive and carries the reason; it beats the
  // enable / dependency / recommended states but NOT mandatory above.
  if (effective?.applicability === "not_applicable") {
    return {
      kind: "not-applicable",
      reason:
        effective.applicability_reason ??
        "Not applicable to this project’s agent.",
    }
  }

  // 4. Tier-locked.
  if (addon.tier_required && !tierAtLeast(tenantTier, addon.tier_required)) {
    return { kind: "tier-locked", requiredTier: addon.tier_required }
  }

  // 5. Dependency unmet. Only relevant when the user might want to
  // enable this addon at the current scope — i.e. not already enabled
  // somewhere. (Showing "Requires X" on an already-enabled addon would
  // confuse operators.)
  if (!effective?.enabled) {
    const missing = addon.requires.find(
      (req) => !isDependencyMet(req, effectiveMap),
    )
    if (missing) {
      return { kind: "dependency-unmet", missingDependency: missing }
    }
  }

  // 6. Inherited — enabled but the winning source is a higher scope
  // than the one we're viewing.
  if (effective?.enabled && effective.source !== scopeKind) {
    // Filter the source down to the legal "higher" set (workspace,
    // tenant, catalog) when viewing project; only (tenant, catalog)
    // when viewing workspace.
    const inheritedFrom = effective.source as
      | "workspace"
      | "tenant"
      | "catalog"
    const hasOverride =
      effective.override_config !== null &&
      effective.override_config !== undefined
    return { kind: "inherited", inheritedFrom, hasOverride }
  }

  // 7. Enabled at this scope.
  if (effective?.enabled && effective.source === scopeKind) {
    return { kind: "enabled-here", source: effective.source }
  }

  // 8. Dormant ("not yet observed", INTEG-A2). The backend couldn't confirm
  // the shape facet this add-on needs (e.g. a manifest-less / proxy-only
  // agent that hasn't sent identity headers or MCP calls yet). This is the
  // agnostic case — declared intent counts, so the toggle stays available;
  // the card just signals the feature is dormant until the shape
  // materializes. Reached only when the add-on is NOT already enabled
  // (enabled-here / inherited returned above) — an enabled add-on keeps its
  // real state. NOT a "fix your manifest" CTA.
  if (effective?.applicability === "unknown") {
    return {
      kind: "dormant",
      reason:
        effective.applicability_reason ??
        "Not yet observed — activates when this agent declares or sends the relevant signal.",
    }
  }

  // 9. Recommended — archetype-matched and not dismissed.
  const dismissed = effective?.dismissed_recommendation === true
  if (
    archetype &&
    addon.recommended_for_archetypes.includes(archetype) &&
    !dismissed
  ) {
    return { kind: "recommended" }
  }

  // 10. Available default.
  return { kind: "available" }
}
