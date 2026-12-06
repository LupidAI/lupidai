/**
 * US-8 / R5 — custom-MCP proposal review panel unit tests.
 *
 * Asserts:
 *   1. Pending proposals render (name/url/scope/first-seen).
 *   2. Approve calls `api.mcp.approveProposal` with the right proposal id and
 *      invalidates the pending-proposals query (a refetch fires).
 *   3. Deny opens the reason dialog and calls `api.mcp.denyProposal` with the
 *      reason, then invalidates.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { McpProposalsResponse } from "@/lib/types"

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() },
}))

const proposalsMock = vi.fn()
const approveMock = vi.fn()
const denyMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    mcp: {
      proposals: (...a: unknown[]) => proposalsMock(...a),
      approveProposal: (...a: unknown[]) => approveMock(...a),
      denyProposal: (...a: unknown[]) => denyMock(...a),
    },
  },
}))

import { McpProposalReviewPanel } from "@/components/agent/mcp-proposal-review-panel"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 },
    },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const PROPOSALS: McpProposalsResponse = {
  proposals: [
    {
      proposal_id: "prop-1",
      server_name: "custom-notion",
      server_url: "https://mcp.user.example/notion",
      scope_dimension: "customer",
      scope_value: "acme.com",
      created_at: "2026-07-01T00:00:00Z",
    },
  ],
}

beforeEach(() => {
  proposalsMock.mockReset()
  approveMock.mockReset()
  denyMock.mockReset()
  proposalsMock.mockResolvedValue(PROPOSALS)
  approveMock.mockResolvedValue({ proposal_id: "prop-1", status: "approved" })
  denyMock.mockResolvedValue({ proposal_id: "prop-1", status: "denied" })
})

describe("McpProposalReviewPanel", () => {
  it("renders pending proposals", async () => {
    render(wrap(<McpProposalReviewPanel wsId="ws-1" pId="p-1" agentId="agent-1" />))

    await waitFor(() =>
      expect(screen.getByTestId("mcp-proposals-list")).toBeInTheDocument(),
    )
    expect(screen.getByTestId("mcp-proposal-row-prop-1")).toBeInTheDocument()
    expect(screen.getByText("custom-notion")).toBeInTheDocument()
    expect(
      screen.getByText("https://mcp.user.example/notion"),
    ).toBeInTheDocument()
    // Fetched pending only.
    expect(proposalsMock).toHaveBeenCalledWith("ws-1", "p-1", "agent-1", {
      status: "pending",
    })
  })

  it("approves via the correct endpoint and refetches", async () => {
    render(wrap(<McpProposalReviewPanel wsId="ws-1" pId="p-1" agentId="agent-1" />))

    await waitFor(() =>
      expect(screen.getByTestId("mcp-proposal-approve-prop-1")).toBeInTheDocument(),
    )
    proposalsMock.mockClear()
    fireEvent.click(screen.getByTestId("mcp-proposal-approve-prop-1"))

    await waitFor(() => expect(approveMock).toHaveBeenCalledTimes(1))
    expect(approveMock).toHaveBeenCalledWith("ws-1", "p-1", "agent-1", "prop-1")
    // Invalidation re-runs the pending query.
    await waitFor(() => expect(proposalsMock).toHaveBeenCalled())
  })

  it("denies with a reason and refetches", async () => {
    render(wrap(<McpProposalReviewPanel wsId="ws-1" pId="p-1" agentId="agent-1" />))

    await waitFor(() =>
      expect(screen.getByTestId("mcp-proposal-deny-prop-1")).toBeInTheDocument(),
    )
    fireEvent.click(screen.getByTestId("mcp-proposal-deny-prop-1"))

    await waitFor(() =>
      expect(screen.getByTestId("mcp-proposal-deny-dialog")).toBeInTheDocument(),
    )
    fireEvent.change(screen.getByTestId("mcp-proposal-deny-reason"), {
      target: { value: "not approved for prod" },
    })
    proposalsMock.mockClear()
    fireEvent.click(screen.getByTestId("mcp-proposal-deny-confirm"))

    await waitFor(() => expect(denyMock).toHaveBeenCalledTimes(1))
    expect(denyMock).toHaveBeenCalledWith("ws-1", "p-1", "agent-1", "prop-1", {
      reason: "not approved for prod",
    })
    await waitFor(() => expect(proposalsMock).toHaveBeenCalled())
  })
})

describe("R95-4 proposals 404", () => {
  it("treats a 404 as 'no proposals' and does not retry", async () => {
    const { ApiStatusError } = await import("@/lib/errors")
    proposalsMock.mockReset()
    proposalsMock.mockRejectedValue(new ApiStatusError("Not Found", 404, null))
    // Production default retry (3) — the panel must override it.
    const qc = new QueryClient({ defaultOptions: { queries: { refetchOnWindowFocus: false } } })
    render(
      <QueryClientProvider client={qc}>
        <McpProposalReviewPanel wsId="ws-1" pId="p-1" agentId="agent-1" />
      </QueryClientProvider>,
    )
    await waitFor(() => expect(proposalsMock).toHaveBeenCalledTimes(1))
    await waitFor(() =>
      expect(screen.queryByTestId("mcp-proposals-loading")).not.toBeInTheDocument(),
    )
    expect(screen.queryByTestId("mcp-proposals-error")).not.toBeInTheDocument()
    await new Promise((r) => setTimeout(r, 50))
    expect(proposalsMock).toHaveBeenCalledTimes(1)
  })
})
