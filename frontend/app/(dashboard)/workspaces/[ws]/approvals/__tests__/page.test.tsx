/**
 * GOV-1 + W3-T6 — workspace Approvals inbox. Asserts it fans in pending tool
 * calls + change reviews behind segmented tabs, filters revisions to the
 * active workspace, approves a tool call inline (after confirmation), deep-
 * links revisions to the signing ceremony, and shows the honest empty state.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const hitlListMock = vi.fn()
const listPendingMock = vi.fn()
const decideMock = vi.fn()
const projectsListMock = vi.fn()
const agentsListMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    workspaces: {
      hitl: { list: (...a: unknown[]) => hitlListMock(...a) },
      agents: { list: (...a: unknown[]) => agentsListMock(...a) },
    },
    projects: { list: (...a: unknown[]) => projectsListMock(...a) },
    revisions: { listPending: (...a: unknown[]) => listPendingMock(...a) },
    hitl: { decide: (...a: unknown[]) => decideMock(...a) },
  },
}))

vi.mock("@/hooks/use-active-scope", () => ({
  useActiveScope: () => ({ workspaceId: "ws1" }),
}))

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import WorkspaceApprovalsPage from "../page"

function wrap(node: ReactNode): ReactNode {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return <QueryClientProvider client={qc}>{node}</QueryClientProvider>
}

const HITL = {
  requests: [
    {
      request_id: "h1",
      agent_id: "aaaaaaaa-1111",
      tenant_id: "t1",
      project_id: "p1",
      action: "tool.call",
      resource: "mcp/github/create_pr",
      context: {},
      created_at: new Date().toISOString(),
      status: "pending",
      required_approvals: 1,
    },
  ],
}
const REVS = [
  { revision_id: "r1", agent_id: "bbbb-2222", tenant_id: "t1", workspace_id: "ws1", project_id: "p1", state: "awaiting_approval", submitted_by: "op-x", submitted_at: "2026-07-10T00:00:00Z", title: "Tighten DLP", seq: 4, quorum: { have: 0, need: 1, met: false } },
  // Different workspace — must be filtered OUT.
  { revision_id: "r2", agent_id: "cccc-3333", tenant_id: "t1", workspace_id: "ws2", project_id: "p9", state: "awaiting_approval", submitted_by: "op-y", submitted_at: "2026-07-10T00:00:00Z", title: "Other ws", seq: 1, quorum: { have: 0, need: 1, met: false } },
]

beforeEach(() => {
  hitlListMock.mockReset()
  listPendingMock.mockReset()
  decideMock.mockReset()
  projectsListMock.mockReset()
  agentsListMock.mockReset()
  hitlListMock.mockResolvedValue(HITL)
  listPendingMock.mockResolvedValue(REVS)
  decideMock.mockResolvedValue({})
  projectsListMock.mockResolvedValue({ projects: [{ project_id: "p1", name: "Payments" }] })
  agentsListMock.mockResolvedValue({ agents: [{ agent_id: "aaaaaaaa-1111", name: "release-bot" }], total: 1, offset: 0, limit: 200 })
})

describe("WorkspaceApprovalsPage", () => {
  it("fans in tool calls + change reviews behind tabs and filters revisions to the active workspace", async () => {
    render(wrap(<WorkspaceApprovalsPage />))
    const card = await screen.findByTestId("approvals-hitl-h1")
    expect(screen.getByTestId("approvals-tab-tool-calls")).toHaveTextContent("Tool calls (1)")
    expect(screen.getByTestId("approvals-tab-change-reviews")).toHaveTextContent("Change reviews (1)")
    // Name-led, with the project it belongs to.
    await waitFor(() => expect(card).toHaveTextContent("release-bot"))
    expect(card).toHaveTextContent("Payments")

    fireEvent.click(screen.getByTestId("approvals-tab-change-reviews"))
    // r1 is in ws1 → shown; r2 is in ws2 → filtered out.
    expect(await screen.findByTestId("approvals-revision-r1")).toBeInTheDocument()
    expect(screen.queryByTestId("approvals-revision-r2")).not.toBeInTheDocument()
    // Revision deep-links to the project-scoped signing ceremony.
    const link = screen.getByTestId("approvals-revision-review-r1")
    expect(link).toHaveAttribute("href", "/workspaces/ws1/projects/p1/revisions/r1/approve")
  })

  it("approves a tool call inline via the project-scoped decide, after confirmation", async () => {
    render(wrap(<WorkspaceApprovalsPage />))
    fireEvent.click(await screen.findByTestId("approvals-hitl-approve-h1"))
    expect(decideMock).not.toHaveBeenCalled()
    fireEvent.click(await screen.findByTestId("approvals-hitl-approve-dialog-h1-confirm"))
    await waitFor(() =>
      expect(decideMock).toHaveBeenCalledWith("ws1", "p1", "h1", true),
    )
  })

  it("shows a neutral (not green) empty state and badge when nothing is pending", async () => {
    hitlListMock.mockResolvedValue({ requests: [] })
    listPendingMock.mockResolvedValue([])
    render(wrap(<WorkspaceApprovalsPage />))
    const empty = await screen.findByTestId("approvals-empty")
    expect(empty).toHaveAttribute("data-branch", "clear")
    // The inbox spans projects and can't vouch for their setup: never a
    // success tone or a green "Queue clear" here (UX-23 / UX-39).
    expect(empty).toHaveAttribute("data-configured", "false")
    expect(empty.querySelector('[data-tone="success"]')).toBeNull()
    // No per-project setup is known here, so no setup copy or actions
    // that could contradict a project's real state (W3P-T5).
    expect(empty).not.toHaveAttribute("data-setup-case")
    expect(screen.queryByTestId("approvals-empty-add-rule")).not.toBeInTheDocument()
    expect(screen.queryByTestId("approvals-empty-enable-addon")).not.toBeInTheDocument()
    expect(screen.queryByText("Approvals add-on is off")).not.toBeInTheDocument()
    const status = screen.getByTestId("workspace-approvals-header-status")
    expect(status).toHaveTextContent("Nothing waiting")
    expect(status).not.toHaveTextContent("Queue clear")
    expect(screen.getByTestId("approvals-tab-tool-calls")).toHaveTextContent("Tool calls (0)")
    fireEvent.click(screen.getByTestId("approvals-tab-change-reviews"))
    expect(await screen.findByTestId("approvals-revisions-empty")).toBeInTheDocument()
  })

  it("drops the status badge and the tab count when the tool-call query fails", async () => {
    hitlListMock.mockRejectedValue(new Error("boom"))
    listPendingMock.mockResolvedValue([])
    render(wrap(<WorkspaceApprovalsPage />))
    expect(await screen.findByText("Couldn't load tool-call approvals")).toBeInTheDocument()
    expect(screen.queryByTestId("workspace-approvals-header-status")).not.toBeInTheDocument()
    expect(screen.getByTestId("approvals-tab-tool-calls")).toHaveTextContent(/^Tool calls$/)
    expect(screen.getByTestId("approvals-tab-change-reviews")).toHaveTextContent("Change reviews (0)")
  })
})
