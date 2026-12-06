/**
 * W5-T2 — granted / to-review MCP cards.
 *
 *   1. "MCP servers to review" folds per-(server, tool) rows into one row per
 *      server, so drift counts servers (what a grant acts on), not tools.
 *   2. "Granted MCP servers" shows plain-language auth labels, never raw enums.
 *   3. Both use the glossary titles and keep their test-ids.
 */
import { render, screen, within } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { afterEach, describe, expect, it, vi } from "vitest"

import type { McpServerCandidatesResponse } from "@/lib/types"

const mcpCandidatesMock = vi.fn<() => Promise<McpServerCandidatesResponse>>()
const agentServersMock = vi.fn<() => Promise<{ servers: unknown[]; total: number }>>()

vi.mock("@/lib/api", () => ({
  api: {
    agents: {
      mcpServerCandidates: () => mcpCandidatesMock(),
      promoteMcpServers: vi.fn(),
    },
    mcp: { servers: { listAgentServers: () => agentServersMock() } },
  },
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ role: "admin", isLoading: false }),
}))

vi.mock("@/hooks/use-proposal-outcome-toast", () => ({
  handleProposalOutcome: vi.fn(),
}))

import { GrantedMcpPanel, authTypeLabel } from "@/components/agent/granted-mcp-panel"
import { McpPromotePanel, groupMcpCandidatesByServer } from "@/components/agent/mcp-promote-panel"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const props = { wsId: "ws1", pId: "p1", agentId: "agent-1", enabled: true }

const CANDIDATES: McpServerCandidatesResponse = {
  agent_id: "agent-1",
  drift_count: 3,
  candidates: [
    { server_id: "github", tool: "create_issue", call_count: 5, denied_count: 1, last_seen_at: "2026-11-12T10:00:00Z", granted: false, drift: true },
    { server_id: "github", tool: "list_repos", call_count: 3, denied_count: 0, last_seen_at: "2026-11-12T12:00:00Z", granted: false, drift: true },
    { server_id: "slack", tool: "post_message", call_count: 2, denied_count: 0, last_seen_at: "2026-11-12T09:00:00Z", granted: false, drift: true },
    { server_id: "docs", tool: "search", call_count: 20, denied_count: 0, last_seen_at: "2026-11-12T11:00:00Z", granted: true, drift: false },
  ],
}

afterEach(() => {
  mcpCandidatesMock.mockReset()
  agentServersMock.mockReset()
})

describe("groupMcpCandidatesByServer", () => {
  it("folds tools per server, sums counts, keeps the latest timestamp", () => {
    const rows = groupMcpCandidatesByServer(CANDIDATES.candidates)
    expect(rows.map((r) => r.server_id)).toEqual(["docs", "github", "slack"])
    const github = rows.find((r) => r.server_id === "github")
    expect(github).toMatchObject({
      tools: ["create_issue", "list_repos"],
      call_count: 8,
      denied_count: 1,
      last_seen_at: "2026-11-12T12:00:00Z",
      drift: true,
    })
  })
})

describe("McpPromotePanel", () => {
  it("renders one row per server and counts ungranted servers", async () => {
    mcpCandidatesMock.mockResolvedValue(CANDIDATES)
    render(wrap(<McpPromotePanel {...props} />))

    const list = await screen.findByTestId("mcp-promote-list")
    expect(within(list).getAllByRole("listitem")).toHaveLength(3)
    // 2 servers (github, slack) are ungranted — not 3 server/tool rows.
    expect(screen.getByTestId("mcp-drift-count").textContent).toContain("2 not granted")
    expect(screen.getByTestId("mcp-promote-tag-drift-github")).toBeInTheDocument()
    expect(screen.getByTestId("mcp-promote-tag-granted-docs")).toBeInTheDocument()
    expect(screen.getByTestId("mcp-promote-select-github")).toBeInTheDocument()
    expect(screen.queryByTestId("mcp-promote-select-docs")).toBeNull()
    expect(screen.getByRole("heading", { name: "MCP servers to review" })).toBeInTheDocument()
  })

  it("renders a single line when nothing was observed", async () => {
    mcpCandidatesMock.mockResolvedValue({ agent_id: "agent-1", drift_count: 0, candidates: [] })
    render(wrap(<McpPromotePanel {...props} />))
    expect(await screen.findByTestId("mcp-promote-empty")).toBeInTheDocument()
    expect(screen.queryByTestId("mcp-promote-btn")).toBeNull()
    expect(screen.getByTestId("mcp-promote-panel-content").querySelectorAll("p")).toHaveLength(1)
  })
})

describe("GrantedMcpPanel", () => {
  it("shows sentence-case auth labels and status", async () => {
    agentServersMock.mockResolvedValue({
      total: 1,
      servers: [{ server_id: "s1", name: "GitHub", status: "active", url: "https://mcp.github.com", auth_type: "oauth2_cc" }],
    })
    render(wrap(<GrantedMcpPanel {...props} />))

    const row = await screen.findByTestId("granted-mcp-row-s1")
    expect(row.textContent).toContain("OAuth client credentials")
    expect(row.textContent).not.toContain("oauth2_cc")
    expect(screen.getByTestId("granted-mcp-status-active").textContent).toContain("Active")
    expect(screen.getByRole("heading", { name: "Granted MCP servers" })).toBeInTheDocument()
  })

  it("renders a single line when nothing is granted", async () => {
    agentServersMock.mockResolvedValue({ total: 0, servers: [] })
    render(wrap(<GrantedMcpPanel {...props} />))
    expect(await screen.findByTestId("granted-mcp-empty")).toBeInTheDocument()
    expect(screen.getByTestId("granted-mcp-panel-content").querySelectorAll("p")).toHaveLength(1)
  })

  it("never shows a raw auth enum", () => {
    expect(authTypeLabel("bearer")).toBe("Bearer token")
    expect(authTypeLabel("none")).toBe("No auth")
    expect(authTypeLabel("mtls_cert")).not.toContain("_")
    expect(authTypeLabel(undefined)).toBe("Unknown auth")
  })
})
