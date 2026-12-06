/**
 * GOV-4 — workspace cross-agent drift-review board (aggregate + bulk-promote).
 *
 * Asserts:
 *  - the board renders from the ONE aggregate call
 *    (`api.workspaces.declaredToolsDriftSummary`) — no per-agent N+1 fan-out;
 *  - only agents WITH drift candidates render as rows;
 *  - selecting candidates + confirming calls `bulkPromoteDeclaredTools` with the
 *    right `items` shape;
 *  - a `queued_awaiting_approval` result renders as "awaiting approval" (NOT
 *    applied), and a `promoted` result renders as applied — distinctly;
 *  - the empty state shows when there is no drift.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const driftSummaryMock = vi.fn()
const bulkPromoteMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    workspaces: {
      declaredToolsDriftSummary: (...a: unknown[]) => driftSummaryMock(...a),
      bulkPromoteDeclaredTools: (...a: unknown[]) => bulkPromoteMock(...a),
    },
  },
}))

// outcomeToken reads CSS custom props; stub to plain sentinels so the board's
// module-level token constants resolve deterministically in jsdom.
vi.mock("@/lib/audit-outcome", () => ({
  outcomeToken: (o: string) => `var(--audit-outcome-${o})`,
}))

// sonner writes to a portal we don't assert on; stub to no-op spies.
const toastSuccess = vi.fn()
const toastError = vi.fn()
vi.mock("sonner", () => ({
  toast: {
    success: (...a: unknown[]) => toastSuccess(...a),
    error: (...a: unknown[]) => toastError(...a),
  },
}))

import { DriftReviewBoard } from "../drift-review-board"

function wrap(node: ReactNode): ReactNode {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return <QueryClientProvider client={qc}>{node}</QueryClientProvider>
}

const candidate = (tool: string, over: Partial<{ event_count: number; denied_count: number }> = {}) => ({
  tool,
  event_count: over.event_count ?? 5,
  denied_count: over.denied_count ?? 0,
  distinct_sessions: 1,
  last_seen_at: "2026-07-10T00:00:00Z",
  already_declared: false,
  drift: true,
})

const SUMMARY = {
  workspace_id: "ws1",
  agents: [
    {
      agent_id: "agent-1111-2222",
      project_id: "p1",
      agent_name: "Support Bot",
      candidate_count: 2,
      candidates: [candidate("web.search"), candidate("db.query", { denied_count: 3 })],
    },
    // Clean agent — no candidates. Must NOT render as a row.
    {
      agent_id: "agent-3333-4444",
      project_id: "p2",
      agent_name: "Clean Agent",
      candidate_count: 0,
      candidates: [],
    },
  ],
  total_candidates: 2,
  total_agents_with_drift: 1,
}

beforeEach(() => {
  driftSummaryMock.mockReset()
  bulkPromoteMock.mockReset()
  toastSuccess.mockReset()
  toastError.mockReset()
})

describe("DriftReviewBoard", () => {
  it("renders the board from the ONE aggregate call (no per-agent N+1)", async () => {
    driftSummaryMock.mockResolvedValue(SUMMARY)

    render(wrap(<DriftReviewBoard wsId="ws1" />))

    // Only the drifting agent is a row; the clean agent is filtered out.
    expect(await screen.findByTestId("drift-review-row-agent-1111-2222")).toBeInTheDocument()
    expect(screen.queryByTestId("drift-review-row-agent-3333-4444")).not.toBeInTheDocument()

    // Exactly one aggregate call — no fan-out.
    expect(driftSummaryMock).toHaveBeenCalledTimes(1)
    expect(driftSummaryMock).toHaveBeenCalledWith("ws1")

    // The drift candidates render + the review link points at the per-agent surface.
    expect(screen.getByText("web.search")).toBeInTheDocument()
    expect(screen.getByText("db.query")).toBeInTheDocument()
    expect(screen.getByTestId("drift-review-link-agent-1111-2222")).toHaveAttribute(
      "href",
      "/workspaces/ws1/projects/p1/agent",
    )
  })

  it("selecting candidates + confirm calls bulkPromoteDeclaredTools with the right items", async () => {
    driftSummaryMock.mockResolvedValue(SUMMARY)
    bulkPromoteMock.mockResolvedValue({
      results: [{ agent_id: "agent-1111-2222", outcome: "promoted" }],
      promoted: 1,
      queued: 0,
      failed: 0,
    })

    render(wrap(<DriftReviewBoard wsId="ws1" />))
    await screen.findByTestId("drift-review-row-agent-1111-2222")

    // Select both candidates on agent 1 via the per-agent "select all".
    const selectAll = screen.getByTestId("drift-bulk-select-all")
    fireEvent.click(selectAll)

    // Sticky bar appears with the promote action.
    const promoteBtn = await screen.findByTestId("drift-bulk-promote")
    fireEvent.click(promoteBtn)

    // Confirm in the AlertDialog.
    const confirm = await screen.findByTestId("drift-bulk-promote-confirm")
    fireEvent.click(confirm)

    await waitFor(() => expect(bulkPromoteMock).toHaveBeenCalledTimes(1))
    expect(bulkPromoteMock).toHaveBeenCalledWith("ws1", {
      items: [{ agent_id: "agent-1111-2222", tools: ["web.search", "db.query"] }],
    })
  })

  it("renders a queued_awaiting_approval result as awaiting approval, NOT applied", async () => {
    driftSummaryMock.mockResolvedValue(SUMMARY)
    bulkPromoteMock.mockResolvedValue({
      results: [{ agent_id: "agent-1111-2222", outcome: "queued_awaiting_approval" }],
      promoted: 0,
      queued: 1,
      failed: 0,
    })

    render(wrap(<DriftReviewBoard wsId="ws1" />))
    await screen.findByTestId("drift-review-row-agent-1111-2222")

    fireEvent.click(screen.getByTestId("drift-bulk-select-all"))
    fireEvent.click(await screen.findByTestId("drift-bulk-promote"))
    fireEvent.click(await screen.findByTestId("drift-bulk-promote-confirm"))

    const result = await screen.findByTestId("drift-bulk-result")
    expect(result).toHaveAttribute("data-outcome", "queued_awaiting_approval")
    expect(result).toHaveTextContent(/awaiting approval/i)
    // Must NOT imply the promotion was applied/done.
    expect(within(result).queryByText(/promoted/i)).not.toBeInTheDocument()
    expect(result).not.toHaveTextContent(/^promoted$/i)

    // The counts toast distinguishes queued from applied.
    await waitFor(() => expect(toastSuccess).toHaveBeenCalled())
    const [, opts] = toastSuccess.mock.calls[0] as [string, { description?: string }]
    expect(opts.description).toMatch(/awaiting approval/i)
    expect(opts.description).not.toMatch(/promoted/i)
  })

  it("shows the empty state when the workspace has no drift", async () => {
    driftSummaryMock.mockResolvedValue({
      workspace_id: "ws1",
      agents: [
        { agent_id: "a", project_id: "p", agent_name: "Clean", candidate_count: 0, candidates: [] },
      ],
      total_candidates: 0,
      total_agents_with_drift: 0,
    })

    render(wrap(<DriftReviewBoard wsId="ws1" />))

    expect(await screen.findByTestId("drift-review-empty")).toBeInTheDocument()
    expect(bulkPromoteMock).not.toHaveBeenCalled()
  })
})
