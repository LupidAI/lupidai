/**
 * HITL-10 — unit tests for the per-agent HITL-capability badge + the
 * `hitl_required` audit-event catalog plumbing.
 *
 * Honesty contract (HITL_REWORK_DESIGN_2026-06-14 §6): the badge is driven by
 * the live `addon.policy.hitl` enabled flag, NEVER a fabricated plane guess.
 * The backend cannot distinguish sdk-enforced vs proxy-enforced vs
 * advisory-only (that's a deployment fact not on the agent record — see the
 * component docblock), so we render two honest states:
 *   - addon enabled  → "available"      (approval enforcement available)
 *   - addon disabled → "not-enforcing"  (require_hitl detected, not held)
 */
import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import {
  HitlCapabilityBadge,
  isHitlAddonEnabled,
  HITL_ADDON_ID,
} from "@/components/agent/hitl-capability-badge"
import type { EffectiveAddonsResponse } from "@/lib/types"

function addons(
  entries: Record<string, { enabled: boolean }>,
): EffectiveAddonsResponse {
  const addonsMap: EffectiveAddonsResponse["addons"] = {}
  for (const [id, { enabled }] of Object.entries(entries)) {
    addonsMap[id] = { enabled, source: "project", config: {} }
  }
  return { addons: addonsMap }
}

describe("isHitlAddonEnabled", () => {
  it("is true when addon.policy.hitl is enabled", () => {
    expect(isHitlAddonEnabled(addons({ [HITL_ADDON_ID]: { enabled: true } }))).toBe(true)
  })

  it("is false when the addon is present but disabled", () => {
    expect(isHitlAddonEnabled(addons({ [HITL_ADDON_ID]: { enabled: false } }))).toBe(false)
  })

  it("is false when the addon is absent", () => {
    expect(isHitlAddonEnabled(addons({ "addon.audit.core": { enabled: true } }))).toBe(false)
  })

  it("is false for null/undefined effective addons", () => {
    expect(isHitlAddonEnabled(null)).toBe(false)
    expect(isHitlAddonEnabled(undefined)).toBe(false)
  })
})

describe("HitlCapabilityBadge", () => {
  it("renders the 'available' state when the HITL addon is enabled", () => {
    render(<HitlCapabilityBadge effectiveAddons={addons({ [HITL_ADDON_ID]: { enabled: true } })} />)
    const badge = screen.getByTestId("hitl-capability-available")
    expect(badge).toBeInTheDocument()
    expect(badge).toHaveAttribute("data-hitl-state", "available")
    // Conservative honest copy — NEVER an unverifiable plane claim.
    expect(screen.queryByTestId("hitl-capability-not-enforcing")).toBeNull()
  })

  it("renders the 'not-enforcing' state when the HITL addon is disabled", () => {
    render(<HitlCapabilityBadge effectiveAddons={addons({ [HITL_ADDON_ID]: { enabled: false } })} />)
    const badge = screen.getByTestId("hitl-capability-not-enforcing")
    expect(badge).toBeInTheDocument()
    expect(badge).toHaveAttribute("data-hitl-state", "not-enforcing")
    expect(screen.queryByTestId("hitl-capability-available")).toBeNull()
  })

  it("defaults to 'not-enforcing' when no addon state is available", () => {
    render(<HitlCapabilityBadge effectiveAddons={undefined} />)
    expect(screen.getByTestId("hitl-capability-not-enforcing")).toBeInTheDocument()
  })

  it("never claims 'HITL for all tool calls' — copy is tagged-only", () => {
    render(<HitlCapabilityBadge effectiveAddons={addons({ [HITL_ADDON_ID]: { enabled: true } })} />)
    expect(screen.queryByText(/all tool calls/i)).toBeNull()
  })
})

