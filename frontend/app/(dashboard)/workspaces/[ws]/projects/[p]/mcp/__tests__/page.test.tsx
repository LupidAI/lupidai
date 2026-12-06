/**
 * MCP tool calls page — UX overhaul W5-T3 (UX-49 / UX-07 / UX-14).
 *
 * Asserts:
 *   - PageHeader title "MCP tool calls" (sub-tabs come from the nav).
 *   - Honest KPIs: zero calls renders "—" + "No traffic yet" in neutral,
 *     never a green "100% allowed"; a low allow rate turns warn/danger and
 *     denied calls turn danger only when non-zero.
 *   - The custom-server review queue is no longer on this page; a
 *     "Servers to review" tile links to it on the Servers page.
 *   - The empty sessions state offers a next step (link to Servers).
 *   - Column headers are sentence case (no "Tool Calls" / uppercase chrome).
 */
import { render, screen, waitFor, within } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { McpSession, McpToolCall, Project } from "@/lib/types"

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() },
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ role: "admin", isLoading: false }),
}))

vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

// The allowlist panel has its own tests; stub it so its queries don't fire.
vi.mock("@/components/agent/mcp-scope-allowlist-panel", () => ({
  McpScopeAllowlistPanel: () => <div data-testid="allowlist-panel-stub" />,
}))

const PROJECT: Project = {
  project_id: "p-1",
  workspace_id: "ws-1",
  tenant_id: "t-1",
  name: "Demo",
  slug: "demo",
  archetype: "custom",
  agent_id: "agent-1",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
} as Project

let project: Project = PROJECT
vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({ project, effectiveAddons: { addons: [] } }),
}))

const sessionsMock = vi.fn()
const toolCallsMock = vi.fn()
const serversListMock = vi.fn()
const listAccessMock = vi.fn()
const proposalsMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    mcp: {
      sessions: (...a: unknown[]) => sessionsMock(...a),
      toolCalls: (...a: unknown[]) => toolCallsMock(...a),
      proposals: (...a: unknown[]) => proposalsMock(...a),
      terminate: vi.fn(),
      servers: {
        list: (...a: unknown[]) => serversListMock(...a),
        listAccess: (...a: unknown[]) => listAccessMock(...a),
      },
    },
  },
}))

import McpPage from "../page"

function wrap(children: ReactNode) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

function call(i: number, outcome: string): McpToolCall {
  return {
    event_id: `ev-${i}`,
    ts: "2026-11-13T00:00:00Z",
    agent_id: "agent-1",
    session_id: "sess-1",
    tool: `tool_${i}`,
    resource: "",
    outcome,
    detail: {},
  } as McpToolCall
}

function toolCalls(allow: number, deny: number) {
  const list = [
    ...Array.from({ length: allow }, (_, i) => call(i, "allow")),
    ...Array.from({ length: deny }, (_, i) => call(allow + i, "deny")),
  ]
  return { tool_calls: list, total: allow + deny, allow_count: allow, deny_count: deny }
}

beforeEach(() => {
  project = PROJECT
  sessionsMock.mockReset().mockResolvedValue({ sessions: [] as McpSession[] })
  toolCallsMock.mockReset().mockResolvedValue(toolCalls(0, 0))
  serversListMock.mockReset().mockResolvedValue({ servers: [] })
  listAccessMock.mockReset().mockResolvedValue({ access: [], total: 0 })
  proposalsMock.mockReset().mockResolvedValue({ proposals: [] })
  try { localStorage.clear() } catch { /* jsdom */ }
})

describe("MCP tool calls page", () => {
  it("renders the PageHeader title and sentence-case chrome", async () => {
    render(wrap(<McpPage />))
    expect(screen.getByRole("heading", { level: 1, name: "MCP tool calls" })).toBeInTheDocument()
    expect(screen.getByRole("tab", { name: /Tool calls/ })).toBeInTheDocument()
    expect(screen.queryByText("Tool Calls")).toBeNull()
  })

  it("renders every KPI the same way with no traffic — 0, neutral, never a green 100% or a lone —", async () => {
    render(wrap(<McpPage />))
    const allowed = await screen.findByTestId("mcp-kpi-allowed")
    await waitFor(() => expect(within(allowed).getByText("0")).toBeInTheDocument())
    expect(within(allowed).getByText("Allowed calls")).toBeInTheDocument()
    expect(within(allowed).getByText("No traffic yet")).toBeInTheDocument()
    expect(allowed).toHaveAttribute("data-intent", "neutral")
    expect(screen.queryByText("100%")).toBeNull()

    const denied = screen.getByTestId("mcp-kpi-denied")
    expect(denied).toHaveAttribute("data-intent", "neutral")
    expect(within(denied).getByText("0")).toBeInTheDocument()
    expect(within(denied).getByText("No traffic yet")).toBeInTheDocument()

    const sessions = screen.getByTestId("mcp-kpi-sessions")
    expect(sessions).toHaveAttribute("data-intent", "neutral")
    expect(within(sessions).getByText("0")).toBeInTheDocument()
    expect(within(sessions).getByText("No sessions yet")).toBeInTheDocument()

    const review = screen.getByTestId("mcp-review-queue-link")
    await waitFor(() => expect(within(review).getByText("0")).toBeInTheDocument())
    expect(review).toHaveAttribute("data-intent", "neutral")

    // Known zeros never fall back to the "unavailable" dash.
    for (const tile of [allowed, denied, sessions, review]) {
      expect(within(tile).queryByText("—")).toBeNull()
    }

    // The posture strip keeps its legacy test-id.
    expect(screen.getByTestId("mcp-posture")).toBeInTheDocument()
  })

  it("colours the allow rate and denials only when there is a problem", async () => {
    toolCallsMock.mockResolvedValue(toolCalls(7, 3))
    render(wrap(<McpPage />))
    const allowed = await screen.findByTestId("mcp-kpi-allowed")
    await waitFor(() => expect(within(allowed).getByText("7")).toBeInTheDocument())
    expect(allowed).toHaveAttribute("data-intent", "danger")
    expect(within(allowed).getByText("70% of 10 calls")).toBeInTheDocument()

    const denied = screen.getByTestId("mcp-kpi-denied")
    expect(denied).toHaveAttribute("data-intent", "danger")
    expect(within(denied).getByText("30% of 10 calls")).toBeInTheDocument()
  })

  it("keeps a healthy allow rate neutral", async () => {
    toolCallsMock.mockResolvedValue(toolCalls(20, 0))
    render(wrap(<McpPage />))
    const allowed = await screen.findByTestId("mcp-kpi-allowed")
    await waitFor(() => expect(within(allowed).getByText("20")).toBeInTheDocument())
    expect(within(allowed).getByText("100% of 20 calls")).toBeInTheDocument()
    expect(allowed).toHaveAttribute("data-intent", "neutral")
  })

  it("shows — with a reason only when the numbers are unavailable", async () => {
    toolCallsMock.mockRejectedValue(new Error("boom"))
    sessionsMock.mockRejectedValue(new Error("boom"))
    render(wrap(<McpPage />))
    const allowed = await screen.findByTestId("mcp-kpi-allowed")
    await waitFor(() => expect(within(allowed).getByText("—")).toBeInTheDocument())
    expect(within(allowed).getByText("Couldn't load tool calls")).toBeInTheDocument()
    const denied = screen.getByTestId("mcp-kpi-denied")
    expect(within(denied).getByText("—")).toBeInTheDocument()
    expect(within(denied).getByText("Couldn't load tool calls")).toBeInTheDocument()
    const sessions = screen.getByTestId("mcp-kpi-sessions")
    await waitFor(() => expect(within(sessions).getByText("—")).toBeInTheDocument())
    expect(within(sessions).getByText("Couldn't load sessions")).toBeInTheDocument()
    for (const tile of [allowed, denied, sessions]) {
      expect(tile).toHaveAttribute("data-intent", "neutral")
    }
  })

  it("gives the search field an id and a name", async () => {
    render(wrap(<McpPage />))
    const search = await screen.findByLabelText("Search MCP")
    expect(search).toHaveAttribute("id", "mcp-search")
    expect(search).toHaveAttribute("name", "mcp-search")
  })

  it("links to the review queue on the Servers page instead of hosting it", async () => {
    proposalsMock.mockResolvedValue({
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
    })
    render(wrap(<McpPage />))
    const link = await screen.findByTestId("mcp-review-queue-link")
    expect(link).toHaveAttribute("href", "/workspaces/ws-1/projects/p-1/mcp-servers#review-queue")
    await waitFor(() => expect(within(link).getByText("1")).toBeInTheDocument())
    expect(link).toHaveAttribute("data-intent", "warn")

    expect(screen.queryByTestId("mcp-proposal-review-panel")).toBeNull()
    // The per-scope allowlist stays on this page.
    expect(screen.getByTestId("mcp-operator-control")).toBeInTheDocument()
    expect(screen.getByTestId("allowlist-panel-stub")).toBeInTheDocument()
  })

  it("hides the review tile and operator controls without an agent", async () => {
    project = { ...PROJECT, agent_id: null }
    render(wrap(<McpPage />))
    await screen.findByTestId("mcp-kpi-allowed")
    expect(screen.queryByTestId("mcp-review-queue-link")).toBeNull()
    expect(screen.queryByTestId("mcp-operator-control")).toBeNull()
    expect(proposalsMock).not.toHaveBeenCalled()
  })

  it("gives the empty sessions list a next step", async () => {
    render(wrap(<McpPage />))
    const empty = await screen.findByTestId("mcp-sessions-empty")
    expect(within(empty).getByText("No MCP sessions yet")).toBeInTheDocument()
    expect(within(empty).getByTestId("mcp-sessions-empty-servers")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1/mcp-servers",
    )
  })
})
