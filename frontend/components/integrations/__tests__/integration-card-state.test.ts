/**
 * computeCardState — unit tests (INTEG-A2 honest applicability states).
 *
 * Asserts the shape-driven applicability folds into the card state machine:
 *   - `applicability: "not_applicable"` → a non-interactive `not-applicable`
 *     state carrying the backend reason.
 *   - `applicability: "unknown"` → a `dormant` state (toggle still allowed).
 *   - `applicability: "applicable"` + enabled/disabled → existing states.
 *   - mandatory wins over applicability (audit.core stays locked-on).
 *   - an enabled add-on keeps its real state even when applicability is
 *     "unknown" (dormant only changes the NOT-yet-enabled framing).
 */
import { describe, expect, it } from "vitest"

import {
  computeCardState,
  type EffectiveAddonValue,
} from "@/components/integrations/integration-card-state"
import type { AddonCatalogEntry } from "@/lib/types"

function makeAddon(
  overrides: Partial<AddonCatalogEntry> = {},
): AddonCatalogEntry {
  return {
    id: "addon.identity.schema",
    name: "Identity Schema",
    description: "Per-customer scoped governance.",
    kind: "policy_augmentation",
    allowed_scopes: ["project"],
    default_state: "default_off",
    requires: [],
    recommended_for_archetypes: [],
    category: "identity",
    tagline: "Scope governance to customers.",
    icon_name: "Fingerprint",
    tier_required: null,
    documentation_url: null,
    vendor: "Lupid",
    ...overrides,
  }
}

function makeEffective(
  overrides: Partial<EffectiveAddonValue> = {},
): EffectiveAddonValue {
  return {
    enabled: false,
    source: "catalog",
    config: {},
    ...overrides,
  }
}

describe("computeCardState — applicability (INTEG-A2)", () => {
  it("not_applicable → non-interactive state carrying the reason", () => {
    const state = computeCardState(
      makeAddon(),
      makeEffective({
        applicability: "not_applicable",
        applicability_reason:
          "No identity dimension declared in this agent's manifest.",
      }),
      undefined,
      undefined,
      "pro",
      "project",
      "agent",
    )
    expect(state.kind).toBe("not-applicable")
    if (state.kind === "not-applicable") {
      expect(state.reason).toBe(
        "No identity dimension declared in this agent's manifest.",
      )
    }
  })

  it("not_applicable falls back to a default reason when none provided", () => {
    const state = computeCardState(
      makeAddon(),
      makeEffective({ applicability: "not_applicable" }),
      undefined,
      undefined,
      "pro",
      "project",
      "agent",
    )
    expect(state.kind).toBe("not-applicable")
    if (state.kind === "not-applicable") {
      expect(state.reason.length).toBeGreaterThan(0)
    }
  })

  it("unknown → dormant state (toggle still allowed), carrying the hint", () => {
    const state = computeCardState(
      makeAddon(),
      makeEffective({
        applicability: "unknown",
        applicability_reason:
          "Not yet observed — activates when this agent sends identity headers.",
      }),
      undefined,
      undefined,
      "pro",
      "project",
      "agent",
    )
    expect(state.kind).toBe("dormant")
    if (state.kind === "dormant") {
      expect(state.reason).toContain("Not yet observed")
    }
  })

  it("dormant does NOT read as a manifest CTA (default hint stays agnostic)", () => {
    const state = computeCardState(
      makeAddon(),
      makeEffective({ applicability: "unknown" }),
      undefined,
      undefined,
      "pro",
      "project",
      "agent",
    )
    expect(state.kind).toBe("dormant")
    if (state.kind === "dormant") {
      expect(state.reason.toLowerCase()).not.toContain("fix your manifest")
      expect(state.reason.toLowerCase()).not.toContain("add to your manifest")
    }
  })

  it("applicable + enabled-here → enabled-here (existing state preserved)", () => {
    const state = computeCardState(
      makeAddon(),
      makeEffective({
        enabled: true,
        source: "project",
        applicability: "applicable",
      }),
      undefined,
      undefined,
      "pro",
      "project",
      "agent",
    )
    expect(state.kind).toBe("enabled-here")
  })

  it("applicable + not enabled → available (existing toggle state)", () => {
    const state = computeCardState(
      makeAddon(),
      makeEffective({ applicability: "applicable" }),
      undefined,
      undefined,
      "pro",
      "project",
      "agent",
    )
    expect(state.kind).toBe("available")
  })

  it("mandatory wins over applicability (audit.core stays locked-on)", () => {
    const state = computeCardState(
      makeAddon({
        id: "addon.audit.core",
        default_state: "mandatory",
      }),
      makeEffective({
        enabled: true,
        source: "tenant",
        // Even a not_applicable signal must not unseat mandatory.
        applicability: "not_applicable",
        applicability_reason: "irrelevant",
      }),
      undefined,
      undefined,
      "pro",
      "project",
      "agent",
    )
    expect(state.kind).toBe("mandatory")
  })

  it("an enabled add-on keeps its real state even when applicability is unknown", () => {
    const state = computeCardState(
      makeAddon(),
      makeEffective({
        enabled: true,
        source: "project",
        applicability: "unknown",
      }),
      undefined,
      undefined,
      "pro",
      "project",
      "agent",
    )
    // enabled-here is resolved before the dormant check, so a live-enabled
    // add-on never reads as dormant.
    expect(state.kind).toBe("enabled-here")
  })

  it("undefined applicability preserves the legacy state machine", () => {
    const state = computeCardState(
      makeAddon(),
      makeEffective(),
      undefined,
      undefined,
      "pro",
      "project",
      "agent",
    )
    expect(state.kind).toBe("available")
  })
})
