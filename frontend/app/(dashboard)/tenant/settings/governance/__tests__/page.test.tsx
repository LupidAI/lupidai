/**
 * Governance controls page (UX-46 / UX-13 / UX-17, plan W4-T7).
 *
 * Asserts the master switches reflect server state with an On/Off word,
 * that NO switch flips without the ConfirmActionDialog (the write only fires
 * after a reason + confirm), that a queued outcome shows the two-person
 * QueuedForApprovalBanner (NOT a success) without optimistically flipping,
 * that an applied-live outcome shows no banner + refetches, that `applies`
 * follows the server's requires_approval flag (not require_two_person), that
 * a still-loading auth shows a skeleton
 * (never the admin-only state), and that non-admins are blocked.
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
    shellCatalog: {
      listOverridesSafe: vi.fn(async () => ({
        catalog_version: "v",
        overrides: [],
        restricted: true,
      })),
    },
  },
}))

const useAuthMock = vi.fn()
vi.mock("@/hooks/use-auth", () => ({ useAuth: () => useAuthMock() }))

import GovernanceControlsPage from "../page"

function wrap(node: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 } },
  })
  return <QueryClientProvider client={qc}>{node}</QueryClientProvider>
}

const dialog = (field: string) => `governance-switch-${field}-confirm`

/** Opens the dialog for `field`, types a reason and confirms. */
async function flipThroughDialog(field: string, reason = "ticket OPS-1") {
  fireEvent.click(screen.getByTestId(`governance-switch-${field}-control`))
  const reasonBox = await screen.findByTestId(`${dialog(field)}-reason`)
  fireEvent.change(reasonBox, { target: { value: reason } })
  fireEvent.click(screen.getByTestId(`${dialog(field)}-confirm`))
}

beforeEach(() => {
  getMock.mockReset()
  upsertGovernedMock.mockReset()
  useAuthMock.mockReset()
  useAuthMock.mockReturnValue({
    user: { tenant_id: "t1" },
    isAdmin: true,
    isLoading: false,
  })
  getMock.mockResolvedValue({
    require_two_person: false,
    effective_mcp_fence_enabled: true,
  })
})

describe("GovernanceControlsPage", () => {
  it("reflects current server state on the switches, with an On/Off word", async () => {
    render(wrap(<GovernanceControlsPage />))
    const sod = await screen.findByTestId("governance-switch-require_two_person-control")
    const mcp = screen.getByTestId("governance-switch-mcp_fence_enabled-control")
    expect(sod).toHaveAttribute("aria-checked", "false")
    expect(mcp).toHaveAttribute("aria-checked", "true")
    expect(screen.getByTestId("governance-switch-require_two_person-state")).toHaveTextContent("Off")
    expect(screen.getByTestId("governance-switch-mcp_fence_enabled-state")).toHaveTextContent("On")
  })

  it("uses the shared page header with a sentence-case title", async () => {
    render(wrap(<GovernanceControlsPage />))
    expect(await screen.findByTestId("governance-header")).toBeInTheDocument()
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Governance controls")
  })

  it("never flips a switch without the confirm dialog", async () => {
    render(wrap(<GovernanceControlsPage />))
    const sod = await screen.findByTestId("governance-switch-require_two_person-control")

    fireEvent.click(sod)

    // The dialog opened with before → after and the consequence; nothing was sent.
    const dlg = await screen.findByTestId(dialog("require_two_person"))
    expect(dlg).toBeInTheDocument()
    expect(screen.getByTestId(`${dialog("require_two_person")}-consequence`)).toHaveTextContent(
      /Off\s*→\s*On/,
    )
    expect(screen.getByTestId(`${dialog("require_two_person")}-consequence`)).toHaveTextContent(
      /second operator/,
    )
    expect(upsertGovernedMock).not.toHaveBeenCalled()
    expect(sod).toHaveAttribute("aria-checked", "false")

    // Confirm is disabled until a reason is given.
    expect(screen.getByTestId(`${dialog("require_two_person")}-confirm`)).toBeDisabled()

    // Cancelling sends nothing.
    fireEvent.click(screen.getByTestId(`${dialog("require_two_person")}-cancel`))
    await waitFor(() =>
      expect(screen.queryByTestId(dialog("require_two_person"))).not.toBeInTheDocument(),
    )
    expect(upsertGovernedMock).not.toHaveBeenCalled()
  })

  it("queues a two-person change after confirm and does NOT optimistically flip", async () => {
    upsertGovernedMock.mockResolvedValue({
      tenant_id: "t1",
      outcome: "queued_awaiting_approval",
      revision_id: "abcd1234ef567890",
      require_two_person: false,
    })
    render(wrap(<GovernanceControlsPage />))
    await screen.findByTestId("governance-switch-require_two_person-control")

    await flipThroughDialog("require_two_person")

    // Banner appears (not a Saved toast).
    await waitFor(() =>
      expect(screen.getByTestId("queued-for-approval-banner")).toBeInTheDocument(),
    )
    // Sent ONLY require_two_person: true.
    expect(upsertGovernedMock).toHaveBeenCalledWith("t1", { require_two_person: true })
    // Switch stayed at the server value — not optimistically flipped.
    expect(
      screen.getByTestId("governance-switch-require_two_person-control"),
    ).toHaveAttribute("aria-checked", "false")
    // The dialog closed on success.
    await waitFor(() =>
      expect(screen.queryByTestId(dialog("require_two_person"))).not.toBeInTheDocument(),
    )
  })

  it("applied-live outcome shows no banner and refetches state", async () => {
    upsertGovernedMock.mockResolvedValue({ tenant_id: "t1", outcome: "applied_live" })
    render(wrap(<GovernanceControlsPage />))
    await screen.findByTestId("governance-switch-mcp_fence_enabled-control")

    await flipThroughDialog("mcp_fence_enabled")

    await waitFor(() => expect(upsertGovernedMock).toHaveBeenCalledWith("t1", { mcp_fence_enabled: false }))
    expect(screen.queryByTestId("queued-for-approval-banner")).not.toBeInTheDocument()
    // Invalidation re-ran the settings query.
    await waitFor(() => expect(getMock.mock.calls.length).toBeGreaterThan(1))
  })

  it("drives applies-now/queued from the server's requires_approval flag, not require_two_person", async () => {
    // Server says the change does NOT need approval → applies now, even
    // though two-person approval is off either way.
    getMock.mockResolvedValue({
      require_two_person: false,
      effective_mcp_fence_enabled: true,
      allow_self_approve_low_risk_shell_change_requires_approval: false,
    })
    const first = render(wrap(<GovernanceControlsPage />))
    fireEvent.click(await screen.findByTestId("governance-switch-mcp_fence_enabled-control"))
    expect(await screen.findByTestId(`${dialog("mcp_fence_enabled")}-applies`)).toHaveAttribute(
      "data-applies",
      "now",
    )
    expect(screen.getByTestId("governance-header")).toHaveTextContent(/apply as soon as you confirm/)
    first.unmount()

    // Server says it needs approval while two-person approval is OFF (the
    // live tenant case: every enforcement-critical setting queues for any
    // tenant with an agent) → queued, header says so.
    getMock.mockResolvedValue({
      require_two_person: false,
      effective_mcp_fence_enabled: true,
      allow_self_approve_low_risk_shell_change_requires_approval: true,
    })
    const second = render(wrap(<GovernanceControlsPage />))
    fireEvent.click(await screen.findByTestId("governance-switch-mcp_fence_enabled-control"))
    expect(await screen.findByTestId(`${dialog("mcp_fence_enabled")}-applies`)).toHaveAttribute(
      "data-applies",
      "queued",
    )
    expect(screen.getByTestId("governance-header")).toHaveTextContent(/second operator/)
    expect(screen.getByTestId("governance-header")).not.toHaveTextContent(/apply as soon as you confirm/)
    second.unmount()

    // Flag missing from the record → fail closed: queued.
    getMock.mockResolvedValue({ require_two_person: false, effective_mcp_fence_enabled: true })
    render(wrap(<GovernanceControlsPage />))
    fireEvent.click(await screen.findByTestId("governance-switch-mcp_fence_enabled-control"))
    expect(await screen.findByTestId(`${dialog("mcp_fence_enabled")}-applies`)).toHaveAttribute(
      "data-applies",
      "queued",
    )
    expect(screen.getByTestId("governance-header")).toHaveTextContent(/second operator/)
  })

  it("does not promise anyone will see the reason, and states what turning two-person off really does", async () => {
    const first = render(wrap(<GovernanceControlsPage />))
    fireEvent.click(await screen.findByTestId("governance-switch-mcp_fence_enabled-control"))
    const reasonBox = await screen.findByTestId(`${dialog("mcp_fence_enabled")}-reason`)
    expect(reasonBox.getAttribute("placeholder")).toBe("Why are you changing this?")
    expect(reasonBox.getAttribute("placeholder")).not.toMatch(/will see/)
    first.unmount()

    // Two-person approval is ON; turning it OFF must not claim "no second
    // reviewer is required" — always-queued classes still need one.
    getMock.mockResolvedValue({ require_two_person: true, effective_mcp_fence_enabled: true })
    render(wrap(<GovernanceControlsPage />))
    const sod = await screen.findByTestId("governance-switch-require_two_person-control")
    await waitFor(() => expect(sod).toHaveAttribute("aria-checked", "true"))
    fireEvent.click(sod)
    const consequence = await screen.findByTestId(`${dialog("require_two_person")}-consequence`)
    expect(consequence).toHaveTextContent(/still need a second approver/)
    expect(consequence).not.toHaveTextContent(/No second reviewer is required/)
  })

  it("keeps the dialog open with the error when the write fails", async () => {
    upsertGovernedMock.mockRejectedValue(new Error("backend said no"))
    render(wrap(<GovernanceControlsPage />))
    await screen.findByTestId("governance-switch-mcp_fence_enabled-control")

    await flipThroughDialog("mcp_fence_enabled")

    expect(await screen.findByTestId(`${dialog("mcp_fence_enabled")}-error`)).toHaveTextContent(
      "backend said no",
    )
    expect(screen.getByTestId(dialog("mcp_fence_enabled"))).toBeInTheDocument()
  })

  it("G-3: every switch has an accessible name wired to its card title", async () => {
    render(wrap(<GovernanceControlsPage />))
    const sod = await screen.findByTestId("governance-switch-require_two_person-control")
    const mcp = screen.getByTestId("governance-switch-mcp_fence_enabled-control")

    for (const control of [sod, mcp]) {
      const labelledBy = control.getAttribute("aria-labelledby")
      expect(labelledBy).toBeTruthy()
      // The referenced id must exist and carry real label text (axe
      // aria-toggle-field-name requires both — a dangling id still fails).
      const titleEl = document.getElementById(labelledBy as string)
      expect(titleEl).not.toBeNull()
      expect(titleEl?.textContent?.trim()).not.toBe("")
    }
    expect(sod.getAttribute("aria-labelledby")).not.toBe(mcp.getAttribute("aria-labelledby"))
  })

  it("shows a skeleton while auth is loading — never the admin-only state (UX-17)", async () => {
    useAuthMock.mockReturnValue({ user: null, isAdmin: false, isLoading: true })
    const { rerender } = render(wrap(<GovernanceControlsPage />))
    expect(screen.getByTestId("governance-loading")).toBeInTheDocument()
    expect(screen.queryByTestId("governance-admin-only")).not.toBeInTheDocument()
    expect(getMock).not.toHaveBeenCalled()

    // Auth resolves to an admin: the switches appear with no denied flash.
    useAuthMock.mockReturnValue({ user: { tenant_id: "t1" }, isAdmin: true, isLoading: false })
    rerender(wrap(<GovernanceControlsPage />))
    expect(await screen.findByTestId("governance-switch-require_two_person-control")).toBeInTheDocument()
    expect(screen.queryByTestId("governance-admin-only")).not.toBeInTheDocument()
  })

  it("blocks non-admins", async () => {
    useAuthMock.mockReturnValue({ user: { tenant_id: "t1" }, isAdmin: false, isLoading: false })
    render(wrap(<GovernanceControlsPage />))
    expect(screen.getByTestId("governance-admin-only")).toBeInTheDocument()
    expect(screen.getByTestId("governance-admin-only")).toHaveTextContent(/Ask a tenant owner/)
    expect(
      screen.queryByTestId("governance-switch-require_two_person-control"),
    ).not.toBeInTheDocument()
    expect(getMock).not.toHaveBeenCalled()
  })
})
