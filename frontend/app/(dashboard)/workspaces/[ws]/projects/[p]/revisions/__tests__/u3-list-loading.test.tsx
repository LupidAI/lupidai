/**
 * U3 (R-2 / R-1 / R-6) — revisions list: no false "0 of 0 revisions" while
 * the first fetch is in flight, the quorum cell names the approval flow
 * (a live tightening change is never "pending"), and authors show by email.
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
vi.mock("@/components/revisions/propose-revision-dialog", () => ({ ProposeRevisionDialog: () => null }))
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({
    user: { email: "admin@example.com", tenant_id: "t" },
    role: "admin",
    isAdmin: true,
    isLoading: false,
  }),
}))
vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({
    project: { project_id: "p1", workspace_id: "w1", name: "SRE", agent_id: "decl", kind: "endpoint" },
  }),
}))

const { DEV, rev, agentsList, revisionsList } = vi.hoisted(() => {
  const DEV = "21a252e1-0000-0000-0000-000000000000"
  function rev(id: string, seq: number, extra: Record<string, unknown> = {}) {
    return {
      revision_id: id, parent_revision_id: null, tenant_id: "t", agent_id: DEV, state: "live",
      manifest_hash_hex: "", printer_version: 1, binding_mode: "orchestrator",
      submitted_by: "8e478c00-0000-0000-0000-000000000000", submitted_at: "2026-10-09T17:00:00Z",
      state_changed_at: "2026-10-09T17:00:00Z", is_live: true, governing_revision_id: null,
      source_system: null, source_commit_sha: null, proposed_via: "console", seq, title: `Revision ${id}`,
      quorum: { have: 0, need: 0, met: true, approval_path: "fast_path" }, approvers: [],
      changes: { widened: 0, narrowed: 1, neutral: 0 },
      access_change: null,
      posture_change: { to: "enforce", classification: "narrows", summary: "Switches to Enforce" },
      ...extra,
    }
  }
  return { DEV, rev, agentsList: vi.fn(), revisionsList: vi.fn() }
})

vi.mock("@/lib/api", () => ({
  api: {
    agents: { list: (...a: unknown[]) => agentsList(...a) },
    revisions: {
      list: (...a: unknown[]) => revisionsList(...a),
      pushPrincipals: { list: vi.fn().mockResolvedValue({ principals: [] }) },
    },
    tenantSettings: { get: vi.fn().mockResolvedValue({ require_two_person: true }) },
  },
}))

import RevisionsListPage from "../page"

function wrap(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>)
}

beforeEach(() => {
  agentsList.mockReset()
  revisionsList.mockReset()
  agentsList.mockResolvedValue({
    agents: [{ agent_id: DEV, name: "device:lupid-local-agent", framework: "device" }],
    total: 1,
  })
})

describe("revisions list — U3", () => {
  it("shows a loading state, never '0 of 0 revisions', until the first fetch resolves", async () => {
    revisionsList.mockReturnValue(new Promise(() => {}))
    wrap(<RevisionsListPage />)
    await waitFor(() => expect(revisionsList).toHaveBeenCalled())
    expect(screen.getByTestId("revisions-result-count")).toHaveTextContent(/Loading/i)
    expect(screen.queryByText(/0 of 0 revisions/)).not.toBeInTheDocument()
    expect(screen.queryByTestId("revisions-empty")).not.toBeInTheDocument()
  })

  it("does not claim zero revisions while the agents lookup is still in flight", () => {
    agentsList.mockReturnValue(new Promise(() => {}))
    revisionsList.mockResolvedValue([])
    wrap(<RevisionsListPage />)
    expect(screen.getByTestId("revisions-result-count")).toHaveTextContent(/Loading/i)
    expect(screen.queryByText(/0 of 0/)).not.toBeInTheDocument()
  })

  it("labels the approval flow in the quorum cell and shows author emails", async () => {
    revisionsList.mockResolvedValue([
      rev("live9", 9, { submitted_by_display: "nikhil@example.com" }),
      rev("pend10", 10, {
        state: "awaiting_approval", is_live: false,
        quorum: { have: 0, need: 1, met: false, approval_path: "pending" },
      }),
    ])
    wrap(<RevisionsListPage />)
    // W4-T4: the pending revision lands on the default "Needs approval" tab.
    const pend = await screen.findByTestId("revision-row-pend10")
    expect(within(pend).getByTestId("revision-quorum-cell")).toHaveTextContent("0/1")
    expect(within(pend).getByTestId("revision-row-author")).toHaveTextContent("op-8e478c00")
    expect(screen.getByTestId("revisions-result-count")).toHaveTextContent("1 of 2 revisions")
    fireEvent.click(screen.getByTestId("revisions-tab-live"))
    const live = await screen.findByTestId("revision-row-live9")
    expect(within(live).getByTestId("revision-quorum-cell")).toHaveTextContent("Tightening")
    expect(within(live).getByTestId("revision-quorum-cell")).not.toHaveTextContent(/0\/1/)
    expect(within(live).getByTestId("revision-row-author")).toHaveTextContent("nikhil@example.com")
    expect(screen.getByTestId("revisions-result-count")).toHaveTextContent("1 of 2 revisions")
  })

  it("shows the semantic summary of a Cedar change per row, with the full text in a tooltip", async () => {
    revisionsList.mockResolvedValue([
      rev("cedar6", 6, {
        posture_change: null,
        access_change: "widens",
        quorum: { have: 1, need: 1, met: true, approval_path: "two_person" },
        semantic: {
          added_permits: [{
            principal: "p", principal_agent_id: DEV, conditional: false, resource_constrained: false, modifies_existing: false,
            actions: [{ action: "tool:bash:journalctl", tier: "low", tier_source: "catalog", hard_floor: false, all_commands: false }],
          }],
          removed_permits: [], added_forbids: [], removed_forbids: [], changed_other: 0,
          widens: true, narrows: false, classification: "widens", label: "widens access", parse_error: null,
        },
      }),
    ])
    wrap(<RevisionsListPage />)
    const line = await screen.findByTestId("revision-row-summary-cedar6")
    expect(line).toHaveTextContent("Adds 1 command for device:lupid-local-agent: journalctl (Low)")
    expect(line).toHaveAttribute("title", "Adds 1 command for device:lupid-local-agent: journalctl (Low)")
  })
})
