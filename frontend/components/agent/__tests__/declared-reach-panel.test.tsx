/**
 * MCP-SEE-2 — DeclaredReachPanel rendering.
 *
 * Guarantees:
 *   1. granted / observed-ungoverned / revoked rows render with the right
 *      enforcement-state badge.
 *   2. A stdio server with NO upstream URL renders (no dangling arrow).
 *   3. The `observed-ungoverned` drift count is foregrounded in the header.
 *   4. NO auto-grant affordance — this is read-only visibility, not a grant CTA.
 *   5. Empty state renders when the agent declared nothing.
 */
import { render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { afterEach, describe, expect, it, vi } from "vitest"

import type { DeclaredMcpServersResponse } from "@/lib/api"

const listDeclaredMock = vi.fn<(agentId: string) => Promise<DeclaredMcpServersResponse>>()
vi.mock("@/lib/api", () => ({
  api: {
    mcp: {
      servers: {
        listDeclared: (agentId: string) => listDeclaredMock(agentId),
      },
    },
  },
}))

import { DeclaredReachPanel } from "@/components/agent/declared-reach-panel"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 },
    },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const ROWS: DeclaredMcpServersResponse = {
  total: 3,
  declared: [
    {
      server_name: "declared-http",
      transport: "http",
      upstream: "https://mcp.example.com",
      tools: ["search_mcp_declared-http"],
      discovered_at: "2026-06-14T00:00:00Z",
      enforcement_state: "granted",
    },
    {
      server_name: "firecrawl",
      transport: "stdio",
      upstream: "",
      tools: [],
      discovered_at: "2026-06-14T00:00:00Z",
      enforcement_state: "observed-ungoverned",
    },
    {
      server_name: "context7",
      transport: "stdio",
      upstream: "",
      tools: ["resolve_mcp_context7"],
      discovered_at: "2026-06-14T00:00:00Z",
      enforcement_state: "revoked",
    },
  ],
}

describe("DeclaredReachPanel", () => {
  afterEach(() => {
    listDeclaredMock.mockReset()
  })

  it("renders granted / observed-ungoverned / revoked rows with badges", async () => {
    listDeclaredMock.mockResolvedValue(ROWS)
    render(wrap(<DeclaredReachPanel agentId="agent-abc" />))

    await waitFor(() => expect(screen.getByTestId("reach-list")).toBeInTheDocument())

    expect(screen.getByTestId("reach-row-declared-http")).toBeInTheDocument()
    expect(screen.getByTestId("reach-row-firecrawl")).toBeInTheDocument()
    expect(screen.getByTestId("reach-row-context7")).toBeInTheDocument()

    const grantedBadge = screen.getByTestId("reach-enforcement-badge-granted")
    expect(grantedBadge).toHaveAttribute("data-enforcement-state", "granted")
    expect(screen.getByTestId("reach-enforcement-badge-observed-ungoverned")).toHaveAttribute(
      "data-enforcement-state",
      "observed-ungoverned",
    )
    expect(screen.getByTestId("reach-enforcement-badge-revoked")).toHaveAttribute(
      "data-enforcement-state",
      "revoked",
    )
  })

  it("renders a stdio server with no upstream URL", async () => {
    listDeclaredMock.mockResolvedValue(ROWS)
    render(wrap(<DeclaredReachPanel agentId="agent-abc" />))

    const row = await screen.findByTestId("reach-row-firecrawl")
    expect(row).toBeInTheDocument()
    // No dangling upstream arrow for URL-less stdio servers.
    expect(row.textContent).not.toContain("→")
  })

  it("foregrounds the ungoverned drift count", async () => {
    listDeclaredMock.mockResolvedValue(ROWS)
    render(wrap(<DeclaredReachPanel agentId="agent-abc" />))

    const count = await screen.findByTestId("reach-ungoverned-count")
    expect(count.textContent).toContain("1 ungoverned")
  })

  it("offers NO auto-grant affordance (read-only visibility)", async () => {
    listDeclaredMock.mockResolvedValue(ROWS)
    render(wrap(<DeclaredReachPanel agentId="agent-abc" />))

    await screen.findByTestId("reach-list")
    // Surfacing reach is not granting it — there must be no grant button.
    expect(screen.queryByRole("button", { name: /grant/i })).toBeNull()
    expect(screen.queryByText(/^grant$/i)).toBeNull()
  })

  it("is titled 'Declared MCP servers' (never 'Reach')", async () => {
    listDeclaredMock.mockResolvedValue(ROWS)
    render(wrap(<DeclaredReachPanel agentId="agent-abc" />))

    await screen.findByTestId("reach-list")
    expect(screen.getByRole("heading", { name: "Declared MCP servers" })).toBeInTheDocument()
    expect(screen.getByTestId("declared-reach-panel").textContent).not.toMatch(/reach/i)
    // Badge labels are sentence case.
    expect(screen.getByTestId("reach-enforcement-badge-granted").textContent).toBe("Governed")
    expect(screen.getByTestId("reach-enforcement-badge-observed-ungoverned").textContent).toBe("Ungoverned")
  })

  it("renders an empty state when nothing is declared", async () => {
    listDeclaredMock.mockResolvedValue({ declared: [], total: 0 })
    render(wrap(<DeclaredReachPanel agentId="agent-abc" />))

    await waitFor(() => expect(screen.getByTestId("reach-empty")).toBeInTheDocument())
    expect(screen.queryByTestId("reach-list")).toBeNull()
    expect(screen.queryByTestId("reach-ungoverned-count")).toBeNull()
    // One line: the explainer lives in the info popover, not the body.
    expect(screen.getByTestId("declared-reach-panel-content").querySelectorAll("p")).toHaveLength(1)
  })
})
