/**
 * NAV-5 — agent deep-link resolver. Resolves agent_id → project agent tab via
 * search and redirects; renders a non-crashing not-found when unresolvable.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const replaceMock = vi.fn()
let currentId = "a1"
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: replaceMock }),
  useParams: () => ({ id: currentId }),
}))

const getByIdMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: { agents: { getById: (...a: unknown[]) => getByIdMock(...a) } },
}))

import AgentDeepLinkPage from "../page"

function wrap(node: ReactNode): ReactNode {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return <QueryClientProvider client={qc}>{node}</QueryClientProvider>
}

beforeEach(() => {
  replaceMock.mockReset()
  getByIdMock.mockReset()
  currentId = "a1"
})

describe("AgentDeepLinkPage", () => {
  it("redirects to the project agent tab for the REQUESTED agent (D-2)", async () => {
    getByIdMock.mockResolvedValue({ agent_id: "a1", name: "A", workspace_id: "ws1", project_id: "p1" })
    render(wrap(<AgentDeepLinkPage />))
    await waitFor(() =>
      expect(replaceMock).toHaveBeenCalledWith("/workspaces/ws1/projects/p1/agent?agent=a1"),
    )
  })

  it("shows a non-crashing not-found when the agent is unresolvable", async () => {
    currentId = "ghost"
    getByIdMock.mockRejectedValue(new Error("agent not found"))
    render(wrap(<AgentDeepLinkPage />))
    expect(await screen.findByTestId("agent-deeplink-resolver")).toBeInTheDocument()
    expect(replaceMock).not.toHaveBeenCalled()
  })
})
