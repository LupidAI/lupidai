/**
 * W6-T3 (UX-59 profile / UX-13 / UX-35) — the compliance-profile editor.
 *
 *   * Profile cards say what each profile sets (retention, masking, required
 *     fields, required alerts); the active card uses the tenant's effective
 *     values.
 *   * "Request change" opens a ConfirmActionDialog with a required reason and
 *     sends the governed write with ONLY `compliance_profile`.
 *   * `applies` comes from the server's critical-setting approval flag
 *     (missing ⇒ queued, fail closed); a queued outcome shows the banner and
 *     does not refetch.
 *   * Auth is awaited before any "Admin access required" state.
 *   * FR-T6: an applied-live change also invalidates the retention status
 *     (`["retention","status"]`), so Plan & usage / Retention show the new
 *     profile's windows instead of the cached ones.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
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
  },
}))

const useAuthMock = vi.fn()
vi.mock("@/hooks/use-auth", () => ({ useAuth: () => useAuthMock() }))

import TenantSettingsCompliancePage from "../page"

const ADMIN = { user: { tenant_id: "t1" }, role: "admin", isAdmin: true, isLoading: false }

const SETTINGS = {
  tenant_id: "t1",
  compliance_profile: null,
  effective_compliance_profile: "standard",
  effective_compliance_framework: "SOC 2 Type II",
  effective_retention_hot_days: 400,
  effective_retention_cold_days: 2555,
  effective_required_audit_fields: ["user_email", "user_id", "user_trust"],
  effective_required_alerts: ["anomaly_auth_spike", "anomaly_new_geo"],
  allow_self_approve_low_risk_shell_change_requires_approval: true,
}

function renderPage(
  node: ReactNode = <TenantSettingsCompliancePage />,
  qc: QueryClient = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } }),
) {
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>)
}

beforeEach(() => {
  getMock.mockReset().mockResolvedValue(SETTINGS)
  upsertGovernedMock.mockReset().mockResolvedValue({
    ...SETTINGS,
    outcome: "queued_awaiting_approval",
    revision_id: "rev-123",
  })
  useAuthMock.mockReset().mockReturnValue(ADMIN)
})

describe("Compliance profile editor", () => {
  it("renders a card per profile with what it sets; the active card uses effective values", async () => {
    renderPage()
    const standard = await screen.findByTestId("compliance-profile-card-standard")
    expect(standard).toHaveAttribute("data-active", "true")
    expect(within(standard).getByText("Current profile")).toBeInTheDocument()
    const facts = within(standard).getByTestId("compliance-profile-card-standard-facts")
    expect(facts).toHaveTextContent("Searchable 400 days, then archived 7 years")
    expect(facts).toHaveTextContent("Unusual sign-in spike, Sign-in from a new location")
    expect(facts).toHaveTextContent("User email, User ID, Trust level")
    // The current profile can't be "requested".
    expect(screen.queryByTestId("compliance-profile-request-standard")).not.toBeInTheDocument()

    for (const id of ["hipaa", "pci_dss", "gdpr", "fedramp", "minimal"]) {
      const card = screen.getByTestId(`compliance-profile-card-${id}`)
      expect(card).not.toHaveAttribute("data-active")
      for (const label of ["Retention", "Masking", "Required fields", "Required alerts"]) {
        expect(within(card).getByText(label)).toBeInTheDocument()
      }
      expect(screen.getByTestId(`compliance-profile-request-${id}`)).toBeInTheDocument()
    }
    expect(screen.getByTestId("compliance-profile-card-hipaa-facts")).toHaveTextContent(
      "Searchable 365 days, then archived 5 years",
    )
    // No raw keys or API paths in the copy.
    const page = screen.getByTestId("tenant-settings-compliance")
    expect(page.textContent).not.toMatch(/anomaly_|user_email|\/admin\/|POST |pci_dss/)
  })

  it("Request change confirms with a reason, then sends only compliance_profile and shows the queued banner", async () => {
    renderPage()
    fireEvent.click(await screen.findByTestId("compliance-profile-request-hipaa"))

    const dialog = await screen.findByTestId("compliance-profile-confirm")
    expect(dialog).toHaveTextContent("Switch to HIPAA?")
    expect(screen.getByTestId("compliance-profile-confirm-consequence")).toHaveTextContent(
      "Standard → HIPAA",
    )
    expect(screen.getByTestId("compliance-profile-confirm-applies")).toHaveAttribute(
      "data-applies",
      "queued",
    )
    const confirm = screen.getByTestId("compliance-profile-confirm-confirm")
    expect(confirm).toBeDisabled()
    expect(upsertGovernedMock).not.toHaveBeenCalled()

    fireEvent.change(screen.getByTestId("compliance-profile-confirm-reason"), {
      target: { value: "We now process health data" },
    })
    expect(confirm).toBeEnabled()
    fireEvent.click(confirm)

    await waitFor(() =>
      expect(upsertGovernedMock).toHaveBeenCalledWith("t1", { compliance_profile: "hipaa" }),
    )
    await waitFor(() =>
      expect(screen.queryByTestId("compliance-profile-confirm")).not.toBeInTheDocument(),
    )
    expect(await screen.findByTestId("queued-for-approval-banner")).toBeInTheDocument()
    expect(screen.getByTestId("queued-for-approval-revision")).toHaveTextContent("rev-123")
    // Queued: the settings are not refetched (the profile hasn't changed yet).
    expect(getMock).toHaveBeenCalledTimes(1)
  })

  it("says the change applies now when the server reports no approval is needed, and refetches", async () => {
    getMock.mockResolvedValue({
      ...SETTINGS,
      allow_self_approve_low_risk_shell_change_requires_approval: false,
    })
    upsertGovernedMock.mockResolvedValue({ ...SETTINGS, outcome: "applied_live" })
    renderPage()
    expect(await screen.findByTestId("compliance-settings-approval-note")).toHaveTextContent(
      "apply as soon as you confirm",
    )
    fireEvent.click(screen.getByTestId("compliance-profile-request-gdpr"))
    expect(await screen.findByTestId("compliance-profile-confirm-applies")).toHaveAttribute(
      "data-applies",
      "now",
    )
    fireEvent.change(screen.getByTestId("compliance-profile-confirm-reason"), {
      target: { value: "EU customers" },
    })
    fireEvent.click(screen.getByTestId("compliance-profile-confirm-confirm"))
    await waitFor(() => expect(getMock).toHaveBeenCalledTimes(2))
  })

  it("an applied-live change invalidates the cached retention status; a queued one does not", async () => {
    const RETENTION_KEY = ["retention", "status"]
    const makeQc = () => {
      const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
      // Plan & usage / Retention filled this <60s ago with the old windows.
      qc.setQueryData(RETENTION_KEY, { effective_hot_days: 400, effective_cold_days: 2555 })
      return qc
    }
    const requestGdpr = async (reason: string) => {
      fireEvent.click(await screen.findByTestId("compliance-profile-request-gdpr"))
      fireEvent.change(await screen.findByTestId("compliance-profile-confirm-reason"), {
        target: { value: reason },
      })
      fireEvent.click(screen.getByTestId("compliance-profile-confirm-confirm"))
      await waitFor(() => expect(upsertGovernedMock).toHaveBeenCalled())
      await waitFor(() =>
        expect(screen.queryByTestId("compliance-profile-confirm")).not.toBeInTheDocument(),
      )
    }

    // Queued: nothing changed yet, so the retention cache stays fresh.
    const queuedQc = makeQc()
    const { unmount } = renderPage(<TenantSettingsCompliancePage />, queuedQc)
    await requestGdpr("EU customers")
    expect(await screen.findByTestId("queued-for-approval-banner")).toBeInTheDocument()
    expect(queuedQc.getQueryState(RETENTION_KEY)?.isInvalidated).toBe(false)
    unmount()

    // Applied live: the retention windows changed server-side.
    upsertGovernedMock.mockReset().mockResolvedValue({ ...SETTINGS, outcome: "applied_live" })
    getMock.mockResolvedValue({
      ...SETTINGS,
      allow_self_approve_low_risk_shell_change_requires_approval: false,
    })
    const liveQc = makeQc()
    renderPage(<TenantSettingsCompliancePage />, liveQc)
    await requestGdpr("EU customers")
    await waitFor(() =>
      expect(liveQc.getQueryState(RETENTION_KEY)?.isInvalidated).toBe(true),
    )
  })

  it("fails closed to 'queued' when the server omits the approval flag", async () => {
    const { allow_self_approve_low_risk_shell_change_requires_approval: _omit, ...rest } = SETTINGS
    void _omit
    getMock.mockResolvedValue(rest)
    renderPage()
    fireEvent.click(await screen.findByTestId("compliance-profile-request-minimal"))
    expect(await screen.findByTestId("compliance-profile-confirm-applies")).toHaveAttribute(
      "data-applies",
      "queued",
    )
    expect(screen.getByTestId("compliance-profile-confirm-consequence")).toHaveTextContent(
      "Not for production",
    )
  })

  it("warns in plain words, as danger, when the new profile keeps data for less time", async () => {
    getMock.mockResolvedValue({
      ...SETTINGS,
      effective_retention_hot_days: 365,
      effective_retention_cold_days: 2555,
    })
    renderPage()
    fireEvent.click(await screen.findByTestId("compliance-profile-request-minimal"))
    const consequence = await screen.findByTestId("compliance-profile-confirm-consequence")
    expect(consequence).toHaveTextContent(
      "Shorter retention: at the next retention run, events older than 90 days move to the archive and stop being searchable, and archive files older than 90 days are permanently deleted. This can't be undone.",
    )
    expect(screen.getByTestId("compliance-profile-confirm")).toHaveAttribute("data-tone", "danger")
  })

  it("does not warn about deletion when the new profile keeps data at least as long", async () => {
    getMock.mockResolvedValue({
      ...SETTINGS,
      effective_compliance_profile: "hipaa",
      effective_compliance_framework: "HIPAA Security Rule (45 CFR §164.312)",
      effective_retention_hot_days: 365,
      effective_retention_cold_days: 365 * 5,
    })
    renderPage()
    fireEvent.click(await screen.findByTestId("compliance-profile-request-standard"))
    const consequence = await screen.findByTestId("compliance-profile-confirm-consequence")
    expect(consequence).toHaveTextContent("HIPAA → Standard")
    expect(consequence).not.toHaveTextContent(/Shorter retention|permanently deleted/)
    expect(screen.queryByTestId("compliance-profile-confirm-purge")).not.toBeInTheDocument()
    expect(screen.getByTestId("compliance-profile-confirm")).toHaveAttribute("data-tone", "warning")
  })

  it("gives each Request change button a name that says which profile it targets", async () => {
    renderPage()
    await screen.findByTestId("compliance-profile-card-standard")
    for (const name of ["HIPAA", "PCI DSS", "GDPR", "FedRAMP Moderate", "Minimal"]) {
      const btn = screen.getByRole("button", { name: `Request change to ${name}` })
      expect(btn).toHaveTextContent("Request change")
    }
  })

  it("keeps an error inline in the dialog so the user can retry", async () => {
    upsertGovernedMock.mockRejectedValue(new Error("Compliance profiles need the Business plan"))
    renderPage()
    fireEvent.click(await screen.findByTestId("compliance-profile-request-pci_dss"))
    fireEvent.change(await screen.findByTestId("compliance-profile-confirm-reason"), {
      target: { value: "Card data" },
    })
    fireEvent.click(screen.getByTestId("compliance-profile-confirm-confirm"))
    expect(await screen.findByTestId("compliance-profile-confirm-error")).toHaveTextContent(
      "Business plan",
    )
    expect(screen.getByTestId("compliance-profile-confirm")).toBeInTheDocument()
  })

  it("waits for auth before deciding access (no false 'Admin access required' flash)", async () => {
    useAuthMock.mockReturnValue({ user: null, role: null, isAdmin: false, isLoading: true })
    const { rerender } = renderPage()
    expect(screen.queryByTestId("compliance-settings-admin-only")).not.toBeInTheDocument()
    expect(screen.getByTestId("compliance-profile-cards-loading")).toBeInTheDocument()
    expect(getMock).not.toHaveBeenCalled()

    useAuthMock.mockReturnValue(ADMIN)
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
    rerender(
      <QueryClientProvider client={qc}>
        <TenantSettingsCompliancePage />
      </QueryClientProvider>,
    )
    expect(await screen.findByTestId("compliance-profile-card-standard")).toBeInTheDocument()
    expect(screen.queryByTestId("compliance-settings-admin-only")).not.toBeInTheDocument()
  })

  it("shows a locked state to non-admins and keeps the dashboard link", async () => {
    useAuthMock.mockReturnValue({ ...ADMIN, role: "viewer", isAdmin: false })
    renderPage()
    expect(await screen.findByTestId("compliance-settings-admin-only")).toBeInTheDocument()
    expect(screen.queryByTestId("compliance-profile-cards")).not.toBeInTheDocument()
    expect(getMock).not.toHaveBeenCalled()
    expect(screen.getByTestId("tenant-settings-compliance-open")).toHaveAttribute(
      "href",
      "/tenant/compliance",
    )
  })
})
