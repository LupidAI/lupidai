/**
 * SURF-5 — Shadow / orphan agent review surface RTL test.
 *
 * Asserts:
 *   1. both sections render their tables when data is present,
 *   2. the promote button fires `api.shadow.promote` with the shadow id,
 *   3. the empty states render when both lists are empty.
 */
import { render, screen, waitFor, fireEvent } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { ShadowResponse, OrphansResponse } from "@/lib/types"

vi.mock("next/navigation", () => ({
  useParams: () => ({ ws: "ws-1" }),
}))

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() },
}))

const shadowListMock = vi.fn()
const shadowPromoteMock = vi.fn()
const orphansListMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    shadow: {
      list: (...a: unknown[]) => shadowListMock(...a),
      promote: (...a: unknown[]) => shadowPromoteMock(...a),
    },
    orphans: {
      list: (...a: unknown[]) => orphansListMock(...a),
    },
  },
}))

import WorkspaceOrphansPage from "@/app/(dashboard)/workspaces/[ws]/orphans/page"

const SHADOW: ShadowResponse = {
  total: 1,
  shadow_agents: [
    {
      shadow_id: "shadow-abc",
      source_ip: "10.0.0.5",
      detected_framework: "langchain",
      endpoint: "https://api.openai.com/v1/chat/completions",
      first_seen: "2026-07-01T00:00:00Z",
      last_seen: "2026-07-08T00:00:00Z",
      request_count: 42,
      promoted: false,
    },
  ],
}

const ORPHANS: OrphansResponse = {
  total: 1,
  truncated: false,
  orphans: [
    {
      agent_id: "agent-xyz",
      name: "Dormant Copilot",
      owner_email: "owner@example.com",
      last_active: "2026-05-01T00:00:00Z",
      created_at: "2026-01-01T00:00:00Z",
      days_inactive: 70,
    },
  ],
}

function wrapper({ children }: { children: ReactNode }) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

describe("WorkspaceOrphansPage (SURF-5)", () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it("renders both tables with rows when data is present", async () => {
    shadowListMock.mockResolvedValue(SHADOW)
    orphansListMock.mockResolvedValue(ORPHANS)

    render(<WorkspaceOrphansPage />, { wrapper })

    expect(screen.getByTestId("orphans-review-page")).toBeInTheDocument()

    await waitFor(() => {
      expect(screen.getByTestId("shadow-agents-table")).toBeInTheDocument()
      expect(screen.getByTestId("orphan-agents-table")).toBeInTheDocument()
    })

    expect(screen.getByTestId("shadow-agent-row-shadow-abc")).toBeInTheDocument()
    expect(screen.getByTestId("orphan-agent-row-agent-xyz")).toBeInTheDocument()
    // Orphans list is workspace-scoped.
    expect(orphansListMock).toHaveBeenCalledWith("ws-1", 30)
  })

  it("promotes a shadow agent via api.shadow.promote", async () => {
    shadowListMock.mockResolvedValue(SHADOW)
    orphansListMock.mockResolvedValue({ total: 0, orphans: [], truncated: false })
    shadowPromoteMock.mockResolvedValue({ shadow_id: "shadow-abc", promoted: true })

    render(<WorkspaceOrphansPage />, { wrapper })

    const btn = await screen.findByTestId("shadow-agent-promote-shadow-abc")
    fireEvent.click(btn)

    await waitFor(() => {
      expect(shadowPromoteMock).toHaveBeenCalledWith("shadow-abc")
    })
  })

  it("renders empty states when both lists are empty", async () => {
    shadowListMock.mockResolvedValue({ total: 0, shadow_agents: [] })
    orphansListMock.mockResolvedValue({ total: 0, orphans: [], truncated: false })

    render(<WorkspaceOrphansPage />, { wrapper })

    await waitFor(() => {
      expect(screen.getByText("No shadow agents detected")).toBeInTheDocument()
      expect(screen.getByText("No orphaned agents")).toBeInTheDocument()
    })

    expect(screen.queryByTestId("shadow-agents-table")).not.toBeInTheDocument()
    expect(screen.queryByTestId("orphan-agents-table")).not.toBeInTheDocument()
  })
})
