/**
 * MCP servers page — UX overhaul W5-T3 (UX-49 / UX-07 / UX-14).
 *
 * Asserts:
 *   - PageHeader title "MCP servers"; the scope note keeps its test-id.
 *   - An empty registry shows neutral KPIs ("—" active, 0 grants) and never
 *     the endless grants skeleton.
 *   - The empty state is actionable: "Register server" (opens the header's
 *     dialog), "Import from config", and a `lupid` CLI snippet — no
 *     `agentum` in copy.
 *   - The custom-server review queue sits at the top as a "Review queue (n)"
 *     SectionCard with the panel's rows and mutations (same test-ids).
 *   - With servers registered, the grants tile sums the per-server totals.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { useState, type ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { McpServer, Project } from "@/lib/types"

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

// BrandIcon pulls an ESM-only icon pack that vitest can't resolve; stub it.
vi.mock("@/components/brand/brand-icon", () => ({
  BrandIcon: () => <span data-testid="brand-icon-stub" />,
}))

// The register dialog owns its trigger + open state; a stub with the same
// trigger test-id is enough to prove the empty-state button opens it.
vi.mock("@/components/register-server-dialog", () => ({
  RegisterServerDialog: () => {
    const [open, setOpen] = useState(false)
    return (
      <>
        <button type="button" data-testid="register-server-trigger" onClick={() => setOpen(true)}>
          Register Server
        </button>
        {open && <div data-testid="register-server-dialog-open" />}
      </>
    )
  },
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

const serversListMock = vi.fn()
const listAccessMock = vi.fn()
const proposalsMock = vi.fn()
const approveMock = vi.fn()
const denyMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    mcp: {
      proposals: (...a: unknown[]) => proposalsMock(...a),
      approveProposal: (...a: unknown[]) => approveMock(...a),
      denyProposal: (...a: unknown[]) => denyMock(...a),
      servers: {
        list: (...a: unknown[]) => serversListMock(...a),
        listAccess: (...a: unknown[]) => listAccessMock(...a),
      },
    },
  },
}))

import McpServersPage from "../page"

function wrap(children: ReactNode) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

function server(id: string, status: "active" | "disabled"): McpServer {
  return {
    server_id: id,
    name: `server-${id}`,
    url: `https://mcp.example/${id}`,
    auth_type: "none",
    status,
    has_api_key: false,
    created_at: "2026-11-01T00:00:00Z",
    updated_at: "2026-11-01T00:00:00Z",
  } as McpServer
}

const PROPOSALS = {
  proposals: [
    {
      proposal_id: "prop-1",
      server_name: "custom-notion",
      server_url: "https://mcp.user.example/notion",
      scope_dimension: "customer",
      scope_value: "acme.com",
      created_at: "2026-07-01T00:00:00Z",
    },
    {
      proposal_id: "prop-2",
      server_name: "custom-linear",
      server_url: "https://mcp.user.example/linear",
      scope_dimension: "customer",
      scope_value: "acme.com",
      created_at: "2026-07-02T00:00:00Z",
    },
  ],
}

beforeEach(() => {
  project = PROJECT
  serversListMock.mockReset().mockResolvedValue({ servers: [] })
  listAccessMock.mockReset().mockResolvedValue({ access: [], total: 0 })
  proposalsMock.mockReset().mockResolvedValue({ proposals: [] })
  approveMock.mockReset().mockResolvedValue({ proposal_id: "prop-1", status: "approved" })
  denyMock.mockReset().mockResolvedValue({ proposal_id: "prop-1", status: "denied" })
  try { localStorage.clear() } catch { /* jsdom */ }
})

describe("MCP servers page", () => {
  it("renders the PageHeader with the scope note", async () => {
    render(wrap(<McpServersPage />))
    expect(screen.getByRole("heading", { level: 1, name: "MCP servers" })).toBeInTheDocument()
    expect(screen.getByTestId("mcp-registry-scope-banner")).toHaveTextContent(/this project/)
    expect(screen.queryByText("Bulk Import")).toBeNull()
    expect(screen.getByTestId("mcp-servers-import-link")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1/mcp-servers/import",
    )
  })

  it("shows neutral KPIs and no stuck skeleton for an empty registry", async () => {
    render(wrap(<McpServersPage />))
    const grants = await screen.findByTestId("registry-kpi-grants")
    await waitFor(() => expect(within(grants).getByText("0")).toBeInTheDocument())
    expect(screen.queryByTestId("registry-kpi-grants-skeleton")).toBeNull()
    expect(listAccessMock).not.toHaveBeenCalled()

    const active = screen.getByTestId("registry-kpi-active")
    expect(within(active).getByText("Active servers")).toBeInTheDocument()
    expect(within(active).getByText("0")).toBeInTheDocument()
    expect(within(active).getByText("No servers registered yet")).toBeInTheDocument()
    expect(active).toHaveAttribute("data-intent", "neutral")
    expect(screen.queryByText("0%")).toBeNull()

    const disabled = screen.getByTestId("registry-kpi-disabled")
    expect(disabled).toHaveAttribute("data-intent", "neutral")
    expect(within(disabled).getByText("0")).toBeInTheDocument()

    // Every tile renders a known zero the same way — no lone "—".
    for (const tile of [active, disabled, grants]) {
      expect(within(tile).queryByText("—")).toBeNull()
    }
    expect(screen.getByTestId("registry-posture")).toBeInTheDocument()
  })

  it("shows — with a reason only when the registry can't be loaded", async () => {
    serversListMock.mockRejectedValue(new Error("boom"))
    render(wrap(<McpServersPage />))
    const active = await screen.findByTestId("registry-kpi-active")
    await waitFor(() => expect(within(active).getByText("—")).toBeInTheDocument())
    expect(within(active).getByText("Couldn't load servers")).toBeInTheDocument()
    const disabled = screen.getByTestId("registry-kpi-disabled")
    expect(within(disabled).getByText("—")).toBeInTheDocument()
    expect(within(disabled).getByText("Couldn't load servers")).toBeInTheDocument()
    expect(active).toHaveAttribute("data-intent", "neutral")
    expect(disabled).toHaveAttribute("data-intent", "neutral")
    const grants = screen.getByTestId("registry-kpi-grants")
    expect(within(grants).getByText("—")).toBeInTheDocument()
    expect(within(grants).getByText("Couldn't load servers")).toBeInTheDocument()
  })

  it("gives the search field an id and a name", async () => {
    render(wrap(<McpServersPage />))
    const search = await screen.findByLabelText("Search servers")
    expect(search).toHaveAttribute("id", "mcp-servers-search")
    expect(search).toHaveAttribute("name", "mcp-servers-search")
  })

  it("makes the empty state actionable", async () => {
    render(wrap(<McpServersPage />))
    const empty = await screen.findByTestId("mcp-servers-empty")
    expect(within(empty).getByText("No MCP servers yet")).toBeInTheDocument()
    expect(within(empty).getByTestId("mcp-servers-empty-import")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1/mcp-servers/import",
    )
    const cli = within(empty).getByTestId("mcp-servers-empty-cli")
    expect(cli).toHaveTextContent("Prefer the CLI?")
    expect(cli).toHaveTextContent("lupid mcp server create --name <name> --url <url>")
    expect(empty.textContent ?? "").not.toMatch(/agentum/i)

    expect(screen.queryByTestId("register-server-dialog-open")).toBeNull()
    fireEvent.click(within(empty).getByTestId("mcp-servers-empty-register"))
    expect(screen.getByTestId("register-server-dialog-open")).toBeInTheDocument()
    // Only one register trigger on the page.
    expect(screen.getAllByTestId("register-server-trigger")).toHaveLength(1)
  })

  it("puts the review queue first, with its count and the panel's actions", async () => {
    proposalsMock.mockResolvedValue(PROPOSALS)
    render(wrap(<McpServersPage />))
    const card = await screen.findByTestId("mcp-review-queue")
    await waitFor(() => expect(within(card).getByText("Review queue (2)")).toBeInTheDocument())
    expect(card.closest("#review-queue")).not.toBeNull()

    // Same panel, same test-ids.
    expect(within(card).getByTestId("mcp-proposal-review-panel")).toBeInTheDocument()
    expect(within(card).getByTestId("mcp-proposal-row-prop-1")).toBeInTheDocument()

    // The queue renders above the KPI strip.
    const kpis = screen.getByTestId("registry-posture")
    expect(card.compareDocumentPosition(kpis) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()

    fireEvent.click(within(card).getByTestId("mcp-proposal-approve-prop-1"))
    await waitFor(() =>
      expect(approveMock).toHaveBeenCalledWith("ws-1", "p-1", "agent-1", "prop-1"),
    )
  })

  it("omits the review queue when the project has no agent", async () => {
    project = { ...PROJECT, agent_id: null }
    render(wrap(<McpServersPage />))
    await screen.findByTestId("mcp-servers-empty")
    expect(screen.queryByTestId("mcp-review-queue")).toBeNull()
    expect(proposalsMock).not.toHaveBeenCalled()
  })

  it("sums grants and flags disabled servers when the registry has servers", async () => {
    serversListMock.mockResolvedValue({ servers: [server("a", "active"), server("b", "disabled")] })
    listAccessMock.mockImplementation((_ws: string, _p: string, id: string) =>
      Promise.resolve({ access: [], total: id === "a" ? 2 : 1 }),
    )
    render(wrap(<McpServersPage />))
    const grants = await screen.findByTestId("registry-kpi-grants")
    await waitFor(() => expect(within(grants).getByText("3")).toBeInTheDocument())

    const active = screen.getByTestId("registry-kpi-active")
    expect(within(active).getByText("1")).toBeInTheDocument()
    expect(within(active).getByText("50% of 2 servers")).toBeInTheDocument()
    expect(active).toHaveAttribute("data-intent", "danger")
    expect(screen.getByTestId("registry-kpi-disabled")).toHaveAttribute("data-intent", "warn")

    // The disabled badge filters the table.
    fireEvent.click(screen.getByTestId("registry-disabled-filter"))
    expect(screen.getByTestId("mcp-server-row-b")).toBeInTheDocument()
    expect(screen.queryByTestId("mcp-server-row-a")).toBeNull()
  })
})
