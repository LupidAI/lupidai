/**
 * W4-T4 (UX-43) — revisions list: segmented tabs with "Needs approval (n)"
 * first, an exact-state Select that never shows a raw enum, the
 * "Change policy" / "Push from CI" entry points, the empty state copy, and
 * the Approval-rules card with conditional second-approver copy.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn() }) }))
vi.mock("@/hooks/use-tz", () => ({ useTz: () => ({ mode: "local", toggle: vi.fn() }) }))
vi.mock("@/components/action-gate", () => ({
  ActionGate: ({ children }: { children: ReactNode }) => <>{children}</>,
}))
vi.mock("@/components/revisions/propose-revision-dialog", () => ({
  ProposeRevisionDialog: ({ open }: { open: boolean }) =>
    open ? <div data-testid="revisions-propose-dialog-stub" /> : null,
}))
vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({ project }),
}))

const { auth, project, rev, agentsList, revisionsList, tenantSettingsGet, pushPrincipalsList } = vi.hoisted(() => {
  // Mutable so a test can flip the project kind (reset in beforeEach).
  const project = {
    project_id: "p1",
    workspace_id: "w1",
    name: "SRE",
    agent_id: "a1",
    kind: "agent",
    approval_threshold_role: "Admin",
  }
  const auth = {
    user: { email: "admin@example.com", tenant_id: "t" },
    role: "admin",
    isAdmin: true,
    isLoading: false,
  }
  function rev(id: string, seq: number, extra: Record<string, unknown> = {}) {
    return {
      revision_id: id, parent_revision_id: null, tenant_id: "t", agent_id: "a1", state: "live",
      manifest_hash_hex: "", printer_version: 1, binding_mode: "orchestrator",
      submitted_by: "8e478c00-0000-0000-0000-000000000000", submitted_at: "2026-10-09T17:00:00Z",
      state_changed_at: "2026-10-09T17:00:00Z", is_live: true, governing_revision_id: null,
      source_system: null, source_commit_sha: null, proposed_via: "console", seq, title: `Revision ${id}`,
      quorum: { have: 0, need: 0, met: true, approval_path: "fast_path" }, approvers: [],
      changes: { widened: 0, narrowed: 1, neutral: 0 }, access_change: null, posture_change: null,
      ...extra,
    }
  }
  return {
    auth,
    project,
    rev,
    agentsList: vi.fn(),
    revisionsList: vi.fn(),
    tenantSettingsGet: vi.fn(),
    pushPrincipalsList: vi.fn(),
  }
})

vi.mock("@/hooks/use-auth", () => ({ useAuth: () => auth }))
vi.mock("@/lib/api", () => ({
  api: {
    agents: { list: (...a: unknown[]) => agentsList(...a) },
    revisions: {
      list: (...a: unknown[]) => revisionsList(...a),
      pushPrincipals: { list: (...a: unknown[]) => pushPrincipalsList(...a) },
    },
    tenantSettings: { get: (...a: unknown[]) => tenantSettingsGet(...a) },
  },
}))

import RevisionsListPage, { defaultRevisionTab } from "../page"
import { revisionTab } from "@/components/revisions/state-legend"

function wrap(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>)
}

const PENDING = {
  state: "awaiting_approval",
  is_live: false,
  quorum: { have: 0, need: 1, met: false, approval_path: "pending" },
}

beforeEach(() => {
  agentsList.mockReset()
  revisionsList.mockReset()
  tenantSettingsGet.mockReset()
  pushPrincipalsList.mockReset()
  auth.isAdmin = true
  project.kind = "agent"
  agentsList.mockResolvedValue({ agents: [{ agent_id: "a1", name: "billing-bot", framework: "sdk" }], total: 1 })
  tenantSettingsGet.mockResolvedValue({ require_two_person: true, allow_self_approve_low_risk_shell: false })
  pushPrincipalsList.mockResolvedValue({
    principals: [
      { revoked_at: null, oidc_iss: "https://ci", oidc_sub_pattern: "repo:*" },
      { revoked_at: "2026-01-01T00:00:00Z", oidc_iss: "https://ci", oidc_sub_pattern: "old:*" },
    ],
  })
})

describe("revisions list — W4-T4 tabs", () => {
  it("groups states into the four tabs, History absorbing superseded/expired/cancelled", () => {
    expect(revisionTab("awaiting_approval")).toBe("needs_approval")
    expect(revisionTab("proposed")).toBe("in_progress")
    expect(revisionTab("rolling_out")).toBe("in_progress")
    expect(revisionTab("live", true)).toBe("live")
    expect(revisionTab("live", false)).toBe("history")
    for (const s of ["superseded", "expired", "cancelled", "rejected", "rolled_back"]) {
      expect(revisionTab(s)).toBe("history")
    }
    expect(defaultRevisionTab({ needs_approval: 0, in_progress: 0, live: 3, history: 1 })).toBe("live")
    expect(defaultRevisionTab({ needs_approval: 2, in_progress: 1, live: 3, history: 1 })).toBe("needs_approval")
  })

  it("puts Needs approval first with a count, and the legend dots are gone", async () => {
    revisionsList.mockResolvedValue([
      rev("p1", 1, PENDING),
      rev("p2", 2, PENDING),
      rev("l3", 3),
      rev("h4", 4, { state: "superseded", is_live: false }),
    ])
    wrap(<RevisionsListPage />)
    await screen.findByTestId("revision-row-p1")
    const tabs = within(screen.getByTestId("revisions-state-tabs")).getAllByRole("tab")
    expect(tabs.map((t) => t.textContent?.replace(/\d+$/, "").trim())).toEqual([
      "Needs approval",
      "In progress",
      "Live",
      "History",
    ])
    expect(screen.getByTestId("revisions-tab-needs-approval-count")).toHaveTextContent("2")
    expect(screen.getByTestId("revisions-tab-needs_approval")).toHaveAttribute("aria-selected", "true")
    expect(screen.queryByTestId("revision-row-l3")).not.toBeInTheDocument()
    expect(screen.queryByText("Validating")).not.toBeInTheDocument()

    fireEvent.click(screen.getByTestId("revisions-tab-history"))
    expect(await screen.findByTestId("revision-row-h4")).toBeInTheDocument()
    expect(within(screen.getByTestId("revision-row-h4")).getByTestId("state-chip-superseded")).toBeInTheDocument()
    expect(screen.getByTestId("revisions-result-count")).toHaveTextContent("1 of 4 revisions")
  })

  it("shows a success empty state on Needs approval when nothing is pending, defaulting to Live", async () => {
    revisionsList.mockResolvedValue([rev("l1", 1)])
    wrap(<RevisionsListPage />)
    await screen.findByTestId("revision-row-l1")
    expect(screen.getByTestId("revisions-tab-live")).toHaveAttribute("aria-selected", "true")
    expect(screen.getByTestId("revisions-tab-needs-approval-count")).toHaveTextContent("0")
    fireEvent.click(screen.getByTestId("revisions-tab-needs_approval"))
    expect(await screen.findByTestId("revisions-empty-filtered")).toHaveTextContent("Nothing needs approval")
  })

  it("renders the exact-state filter with a human label — never a raw 'all' or enum", async () => {
    revisionsList.mockResolvedValue([rev("x1", 1, { state: "proposed", is_live: false })])
    wrap(<RevisionsListPage />)
    await screen.findByTestId("revision-row-x1")
    expect(screen.getByTestId("revisions-tab-in_progress")).toHaveAttribute("aria-selected", "true")
    const trigger = screen.getByTestId("revisions-state-filter")
    expect(trigger).toHaveTextContent("Any in progress state")
    expect(trigger.textContent).not.toMatch(/^all$/i)
    expect(trigger.textContent).not.toMatch(/awaiting_approval|rolling_out/)
    // State column uses the registry label, not the enum.
    expect(within(screen.getByTestId("revision-row-x1")).getByTestId("state-chip-proposed")).toHaveTextContent("Proposed")
  })
})

describe("revisions list — W4-T4 entry points and empty state", () => {
  it("has 'Change policy' as the primary CTA (→ Policies) and 'Push from CI' opening the dialog", async () => {
    revisionsList.mockResolvedValue([rev("l1", 1)])
    wrap(<RevisionsListPage />)
    await screen.findByTestId("revision-row-l1")
    expect(screen.getByTestId("revisions-change-policy-cta")).toHaveAttribute("href", "/workspaces/w1/projects/p1/policies")
    const push = screen.getByTestId("revisions-propose-cta")
    expect(push).toHaveTextContent("Push from CI")
    expect(screen.queryByText(/Propose revision/)).not.toBeInTheDocument()
    fireEvent.click(push)
    expect(await screen.findByTestId("revisions-propose-dialog-stub")).toBeInTheDocument()
  })

  it("explains where revisions come from when the list is empty, with both buttons", async () => {
    revisionsList.mockResolvedValue([])
    wrap(<RevisionsListPage />)
    const empty = await screen.findByTestId("revisions-empty")
    expect(empty).toHaveTextContent("Revisions appear when you save a policy or setting, or push from CI")
    expect(within(empty).getByTestId("revisions-empty-change-policy")).toHaveAttribute("href", "/workspaces/w1/projects/p1/policies")
    fireEvent.click(within(empty).getByTestId("revisions-empty-push-from-ci"))
    expect(await screen.findByTestId("revisions-propose-dialog-stub")).toBeInTheDocument()
  })

  // W4P-T4: the Table primitive's cells are `whitespace-nowrap`, which clipped
  // the empty-state description mid-word ("…or push from C"). The empty,
  // filtered-empty and error cells must opt back into wrapping.
  it("lets the empty-state, filtered-empty and error cells wrap instead of clipping", async () => {
    revisionsList.mockResolvedValue([])
    const { unmount } = wrap(<RevisionsListPage />)
    const emptyCell = (await screen.findByTestId("revisions-empty")).closest("td")
    expect(emptyCell).toHaveClass("whitespace-normal")
    expect(emptyCell).not.toHaveClass("whitespace-nowrap")
    unmount()

    revisionsList.mockResolvedValue([rev("l1", 1)])
    const second = wrap(<RevisionsListPage />)
    await screen.findByTestId("revision-row-l1")
    fireEvent.click(screen.getByTestId("revisions-tab-needs_approval"))
    const filteredCell = (await screen.findByTestId("revisions-empty-filtered")).closest("td")
    expect(filteredCell).toHaveClass("whitespace-normal")
    expect(filteredCell).not.toHaveClass("whitespace-nowrap")
    second.unmount()

    revisionsList.mockRejectedValue(new Error("boom"))
    wrap(<RevisionsListPage />)
    const errorCell = (await screen.findByText(/Couldn.t load revisions\. boom/)).closest("td")
    expect(errorCell).toHaveClass("whitespace-normal")
    expect(errorCell).not.toHaveClass("whitespace-nowrap")
  })
})

describe("revisions list — W4-T4 Approval rules card", () => {
  it("reads tenant governance, the project approver role and the push-principal count, each with an edit link", async () => {
    revisionsList.mockResolvedValue([rev("l1", 1)])
    wrap(<RevisionsListPage />)
    await screen.findByTestId("revision-row-l1")
    const card = screen.getByTestId("revisions-approval-rules")
    await waitFor(() => expect(within(card).getByTestId("revisions-approval-rule-two-person-value")).toHaveTextContent("On"))
    expect(within(card).getByTestId("revisions-approval-rule-self-approve-value")).toHaveTextContent("Off")
    expect(within(card).getByTestId("revisions-approval-rule-two-person-edit")).toHaveAttribute("href", "/tenant/settings/governance")
    expect(within(card).getByTestId("revisions-approval-rule-threshold-value")).toHaveTextContent("Admin")
    expect(within(card).getByTestId("revisions-approval-rule-threshold-edit")).toHaveAttribute("href", "/workspaces/w1/projects/p1/settings")
    await waitFor(() => expect(within(card).getByTestId("revisions-approval-rule-push-principals-value")).toHaveTextContent("1 active"))
    expect(within(card).getByTestId("revisions-approval-rule-push-principals-edit")).toHaveAttribute("href", "/workspaces/w1/projects/p1/settings/push-principals")
    // Two-person is on → the second-approver sentence shows in the header.
    expect(screen.getByTestId("revisions-page-header")).toHaveTextContent("need a second approver")
  })

  it("drops the second-approver copy when two-person approval is off", async () => {
    tenantSettingsGet.mockResolvedValue({ require_two_person: false, allow_self_approve_low_risk_shell: true })
    revisionsList.mockResolvedValue([rev("l1", 1)])
    wrap(<RevisionsListPage />)
    await screen.findByTestId("revision-row-l1")
    const card = screen.getByTestId("revisions-approval-rules")
    await waitFor(() => expect(within(card).getByTestId("revisions-approval-rule-two-person-value")).toHaveTextContent("Off"))
    expect(within(card).getByTestId("revisions-approval-rule-self-approve-value")).toHaveTextContent("On")
    expect(screen.getByTestId("revisions-page-header")).not.toHaveTextContent("second approver")
    expect(card).not.toHaveTextContent("need a second approver before they go live")
  })

  it("keeps the card useful for non-admins instead of failing the page", async () => {
    auth.isAdmin = false
    revisionsList.mockResolvedValue([rev("l1", 1)])
    wrap(<RevisionsListPage />)
    await screen.findByTestId("revision-row-l1")
    const card = screen.getByTestId("revisions-approval-rules")
    expect(within(card).getByTestId("revisions-approval-rules-denied")).toBeInTheDocument()
    expect(tenantSettingsGet).not.toHaveBeenCalled()
    expect(within(card).getByTestId("revisions-approval-rule-threshold-value")).toHaveTextContent("Admin")
    // The setting is unknown to a non-admin, so the description must not
    // claim two-person approval is on or off.
    const description = card.querySelector('[data-slot="card-description"]')
    expect(description).toHaveTextContent("Who must sign off depends on tenant governance and the approver role below.")
    expect(description).not.toHaveTextContent(/second approver/i)
    expect(description).not.toHaveTextContent(/turn on two-person/i)
    expect(description).not.toHaveTextContent(/apply once validated/i)
    expect(screen.getByTestId("revisions-page-header")).not.toHaveTextContent("second approver")
  })

  it("stays neutral when the tenant switches fail to load", async () => {
    tenantSettingsGet.mockRejectedValue(new Error("boom"))
    revisionsList.mockResolvedValue([rev("l1", 1)])
    wrap(<RevisionsListPage />)
    await screen.findByTestId("revision-row-l1")
    const card = screen.getByTestId("revisions-approval-rules")
    await waitFor(() => expect(within(card).getByTestId("revisions-approval-rules-error")).toBeInTheDocument())
    const description = card.querySelector('[data-slot="card-description"]')
    expect(description).toHaveTextContent("Who must sign off depends on tenant governance")
    expect(description).not.toHaveTextContent(/turn on two-person/i)
    expect(description).not.toHaveTextContent(/apply once validated/i)
  })

  it("counts push principals on the project's principal agent — the one the edit page manages", async () => {
    // Endpoint project: the first revision agent is a DEVICE agent, not the principal.
    project.kind = "endpoint"
    agentsList.mockResolvedValue({
      agents: [
        { agent_id: "dev-1", name: "laptop-1", framework: "device" },
        { agent_id: "a1", name: "principal", framework: "sdk" },
      ],
    })
    revisionsList.mockResolvedValue([rev("l1", 1)])
    wrap(<RevisionsListPage />)
    await screen.findByTestId("revision-row-l1")
    const card = screen.getByTestId("revisions-approval-rules")
    await waitFor(() => expect(within(card).getByTestId("revisions-approval-rule-push-principals-value")).toHaveTextContent("1 active"))
    expect(pushPrincipalsList).toHaveBeenCalledWith("a1")
    expect(pushPrincipalsList).not.toHaveBeenCalledWith("dev-1")
    expect(within(card).getByTestId("revisions-approval-rule-push-principals")).toHaveTextContent("principal agent")
  })
})
