/**
 * D-1 — the device page shows the policy the device actually enforces (its
 * device agent's live Cedar revision, policy hash and whether the device
 * fetched it), not the legacy "allowed tools *" tool-policy card.
 */
import { render, screen, within } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"

vi.mock("next/link", () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

import { DevicePolicyCard } from "@/components/devices/device-policy-card"
import type { DeviceEnforcement } from "@/lib/types"

const LIVE_HASH = "a".repeat(64)

function enforcement(over: Partial<DeviceEnforcement> = {}): DeviceEnforcement {
  return {
    agent_id: "21a252e1-0000-0000-0000-000000000001",
    agent_name: "device:lupid-local-agent",
    governance_posture: "enforce",
    has_policy: true,
    policy_hash: LIVE_HASH,
    bundle_fetched_at: new Date(Date.now() - 2 * 60_000).toISOString(),
    bundle_policy_hash: LIVE_HASH,
    fetched_current: true,
    live_revision: {
      revision_id: "rev-9",
      seq: 9,
      state_changed_at: "2026-10-09T10:00:00Z",
    },
    ...over,
  }
}

function renderCard(e: DeviceEnforcement | null | undefined) {
  render(<DevicePolicyCard enforcement={e} workspaceId="ws-1" projectId="p-1" />)
  return screen.getByTestId("device-policy-card")
}

describe("DevicePolicyCard (D-1)", () => {
  it("shows the live revision, posture, policy hash and a confirmed fetch", () => {
    const card = renderCard(enforcement())
    expect(card).toHaveTextContent("Policy on this device")
    const rev = within(card).getByTestId("device-policy-live-revision")
    expect(rev).toHaveTextContent("#9")
    expect(within(rev).getByRole("link")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1/revisions/rev-9",
    )
    expect(within(card).getByTestId("device-policy-posture")).toHaveTextContent("Enforce")
    expect(within(card).getByTestId("device-policy-hash")).toHaveTextContent(LIVE_HASH.slice(0, 12))
    const fetch = within(card).getByTestId("device-policy-fetch")
    expect(fetch).toHaveAttribute("data-fetch-state", "current")
    expect(fetch).toHaveTextContent(/fetched the live policy/i)
    expect(within(card).getByTestId("device-policy-open-policies")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1/policies?agent=21a252e1-0000-0000-0000-000000000001",
    )
    // None of the legacy tool-policy surface.
    expect(card.textContent).not.toMatch(/Allowed tools|Save policy|vv0/)
    expect(screen.queryByRole("button", { name: /save/i })).toBeNull()
  })

  it("a current fetch is informational — neutral, never green", () => {
    const fetch = within(renderCard(enforcement())).getByTestId("device-policy-fetch")
    expect(fetch.className).not.toMatch(/emerald|status-ok|status-warn/)
    expect(fetch.className).toMatch(/text-fg-secondary/)
  })

  it("says plainly (in warn tone) when the device has not fetched the live policy yet", () => {
    const card = renderCard(enforcement({ fetched_current: false, bundle_policy_hash: "b".repeat(64) }))
    const fetch = within(card).getByTestId("device-policy-fetch")
    expect(fetch).toHaveAttribute("data-fetch-state", "behind")
    expect(fetch).toHaveTextContent(/not the live policy yet/i)
    // §2.3: colour means status — a stale fetch is a warning, not a fact.
    expect(fetch.className).toMatch(/text-status-warn-fg/)
    expect(fetch.querySelector("svg")).not.toBeNull()
  })

  it("says (in warn tone) when no fetch was ever recorded", () => {
    const card = renderCard(enforcement({ fetched_current: false, bundle_fetched_at: null, bundle_policy_hash: null }))
    const fetch = within(card).getByTestId("device-policy-fetch")
    expect(fetch).toHaveAttribute("data-fetch-state", "never")
    expect(fetch).toHaveTextContent(/No policy fetch recorded/i)
    expect(fetch.className).toMatch(/text-status-warn-fg/)
  })

  it("explains the default posture and a missing policy", () => {
    const card = renderCard(
      enforcement({ governance_posture: null, has_policy: false, policy_hash: null, live_revision: null }),
    )
    expect(within(card).getByTestId("device-policy-posture")).toHaveTextContent("Enforce (default)")
    expect(within(card).getByTestId("device-policy-hash")).toHaveTextContent(/no policy/i)
    expect(within(card).getByTestId("device-policy-live-revision")).toHaveTextContent(/none yet/i)
  })

  it("shows 'unavailable' rather than guessing when the server has no answer", () => {
    const card = renderCard(null)
    expect(within(card).getByTestId("device-policy-unavailable")).toBeInTheDocument()
    expect(card.textContent).not.toMatch(/fetched the live policy/i)
  })
})
