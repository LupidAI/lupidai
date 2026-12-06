/**
 * Task H — Governance page: the low-risk shell self-approval switch reflects
 * server state, carries the "seeded by deployment / needs a second approver"
 * note, and flipping it sends ONLY that critical field (queued, not
 * optimistically flipped). The catalog overrides panel is mounted.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const getMock = vi.fn()
const upsertGovernedMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    tenantSettings: {
      get: (...a: unknown[]) => getMock(...a),
      upsertGoverned: (...a: unknown[]) => upsertGovernedMock(...a),
    },
    shellCatalog: { listOverridesSafe: vi.fn(async () => ({ catalog_version: "v", overrides: [], restricted: false })) },
  },
}))
vi.mock("@/hooks/use-auth", () => ({ useAuth: () => ({ user: { tenant_id: "t1" }, isAdmin: true }) }))

import GovernanceControlsPage from "../page"

function wrap(node: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return <QueryClientProvider client={qc}>{node}</QueryClientProvider>
}

beforeEach(() => {
  getMock.mockReset().mockResolvedValue({ require_two_person: true, allow_self_approve_low_risk_shell: true })
  upsertGovernedMock.mockReset()
})

describe("self-approval switch", () => {
  it("reflects server state and explains it is seeded + two-person", async () => {
    render(wrap(<GovernanceControlsPage />))
    const sw = await screen.findByTestId("governance-switch-allow_self_approve_low_risk_shell-control")
    await waitFor(() => expect(sw).toHaveAttribute("aria-checked", "true"))
    expect(screen.getByTestId("governance-switch-allow_self_approve_low_risk_shell-note")).toHaveTextContent(/second approver/)
    expect(await screen.findByTestId("catalog-overrides-panel")).toBeInTheDocument()
  })

  it("queues the change without flipping", async () => {
    upsertGovernedMock.mockResolvedValue({ tenant_id: "t1", outcome: "queued_awaiting_approval", revision_id: "abcd1234ef567890" })
    render(wrap(<GovernanceControlsPage />))
    const sw = await screen.findByTestId("governance-switch-allow_self_approve_low_risk_shell-control")
    await waitFor(() => expect(sw).toHaveAttribute("aria-checked", "true"))
    fireEvent.click(sw)
    // W4-T7: the switch never flips on its own — the confirm dialog owns the write.
    expect(upsertGovernedMock).not.toHaveBeenCalled()
    const dlg = "governance-switch-allow_self_approve_low_risk_shell-confirm"
    fireEvent.change(await screen.findByTestId(`${dlg}-reason`), { target: { value: "trial over" } })
    fireEvent.click(screen.getByTestId(`${dlg}-confirm`))
    await waitFor(() => expect(upsertGovernedMock).toHaveBeenCalledWith("t1", { allow_self_approve_low_risk_shell: false }))
    expect(await screen.findByTestId("queued-for-approval-banner")).toBeInTheDocument()
    expect(sw).toHaveAttribute("aria-checked", "true")
  })

  it.each([
    ["deployment_seed", "Set at install (seeded by deployment) — you can change it with approval"],
    ["operator", "Changed by an operator"],
    ["default", "Default (off)"],
  ])("shows the setting source %s, never 'pinned'", async (source, text) => {
    getMock.mockResolvedValue({ allow_self_approve_low_risk_shell: source !== "default", allow_self_approve_low_risk_shell_source: source })
    render(wrap(<GovernanceControlsPage />))
    const note = await screen.findByTestId("governance-switch-allow_self_approve_low_risk_shell-note")
    await waitFor(() => expect(note).toHaveTextContent(text))
    expect(note.textContent ?? "").not.toMatch(/pinned/i)
  })
})
