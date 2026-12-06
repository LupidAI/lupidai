/**
 * UX overhaul W5-T1 — agent page (UX-48, UX-27, UX-55, UX-13).
 *
 * Covers:
 *   1. Four tabs (Overview · Capabilities · Credentials · Identity schema);
 *      Users / Sessions (raw) / Audit / Reach are gone.
 *   2. Legacy `?tab=` URLs redirect (users/sessions/audit → project pages
 *      filtered to the agent; reach → Overview #locations).
 *   3. Overview: deep-link chips, KPI tiles first (drift = tool + MCP drift),
 *      one "Tools & MCP" card whose segmented control swaps the panels.
 *   4. Sidebar: no destructive button outside the Actions menu; lifecycle
 *      actions confirm through ConfirmActionDialog before calling the API.
 *   5. Declared agent of an endpoint project: summary card + "Go to devices",
 *      no lifecycle or credential actions.
 *   6. Credentials: "Manage all project keys" link, rows labelled by key
 *      label (never the UUID), empty leases state with "Revoke all" disabled.
 *   7. W5P-T1: the agent DLP control sits in a "Data protection" section as
 *      a labelled row; the declared agent of an endpoint project shows no
 *      Sessions / End users links unless its schema declares a scoping
 *      dimension; an agent without a schema history never hits
 *      `/schema?live=true`.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

// ────────── next/navigation (mutable search params) ──────────
let searchParams = new URLSearchParams()
const replaceMock = vi.fn()
const pushMock = vi.fn()
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: replaceMock, push: pushMock, back: vi.fn() }),
  useSearchParams: () => searchParams,
  usePathname: () => "/workspaces/ws-1/projects/p-1/agent",
}))

vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={typeof href === "string" ? href : "#"} {...rest}>
      {children}
    </a>
  ),
}))

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

// ────────── project context (mutable kind) ──────────
let projectKind: "agent" | "endpoint" = "agent"
vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({
    project: {
      project_id: "p-1",
      workspace_id: "ws-1",
      tenant_id: "t-1",
      name: "Acme",
      slug: "acme",
      archetype: "agent",
      kind: projectKind,
      agent_id: "agent-1",
      created_at: "2026-01-01T00:00:00Z",
      updated_at: "2026-01-01T00:00:00Z",
    },
    effectiveAddons: { tenant_id: "t-1", workspace_id: "ws-1", project_id: "p-1", addons: {} },
  }),
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ isOperator: true, isAdmin: true, role: "admin", isLoading: false }),
}))

let effectiveActions: Set<string> | undefined = new Set<string>()
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({
    actions: effectiveActions,
    isLoading: effectiveActions === undefined,
    isError: false,
  }),
}))

// ────────── observed tool calls (W5-T2 hook) ──────────
const observedMock = vi.fn()
vi.mock("@/hooks/use-observed-tool-calls", () => ({
  useObservedToolCalls: (...args: unknown[]) => observedMock(...args),
}))

// ────────── stub heavy children — assert where they mount ──────────
function stub(testId: string) {
  const Stub = () => <div data-testid={testId} />
  Stub.displayName = `Stub(${testId})`
  return Stub
}
vi.mock("@/components/capabilities/capability-manager", () => ({ CapabilityManager: stub("stub-capability-manager") }))
vi.mock("@/components/interception-health-panel", () => ({ InterceptionHealthPanel: stub("stub-interception-health") }))
vi.mock("@/components/engine-health-panel", () => ({ EngineHealthPanel: stub("stub-engine-health") }))
vi.mock("@/components/agent-reach-panel", () => ({ AgentReachPanel: stub("stub-reach") }))
vi.mock("@/components/agent-schema-panel", () => ({ AgentSchemaPanel: stub("stub-schema") }))
vi.mock("@/components/agent/customers-tab", () => ({ CustomersTab: stub("stub-customers") }))
vi.mock("@/components/agent/hitl-capability-badge", () => ({ HitlCapabilityBadge: stub("stub-hitl-badge") }))
vi.mock("@/components/agent/declared-reach-panel", () => ({ DeclaredReachPanel: stub("stub-declared-reach") }))
vi.mock("@/components/agent/granted-mcp-panel", () => ({ GrantedMcpPanel: stub("stub-granted-mcp") }))
vi.mock("@/components/agent/observed-tools-panel", () => ({ ObservedToolsPanel: stub("stub-observed-tools") }))
vi.mock("@/components/agent/promote-candidates-panel", () => ({ PromoteCandidatesPanel: stub("stub-promote-tools") }))
vi.mock("@/components/agent/governance-posture-card", () => ({ GovernancePostureCard: stub("stub-posture-card") }))
vi.mock("@/components/agent/dlp-config-control", () => ({ DlpConfigControl: stub("stub-dlp") }))
vi.mock("@/components/agent/agent-no-policy-banner", () => ({ AgentNoPolicyBanner: stub("stub-no-policy") }))
vi.mock("@/components/agent-capabilities-panel", () => ({ AgentCapabilitiesPanel: stub("stub-agent-capabilities") }))
vi.mock("@/components/edit-agent-sheet", () => ({
  EditAgentSheet: () => <button type="button">Edit agent</button>,
}))
vi.mock("@/components/brand/brand-icon", () => ({ BrandIcon: () => null }))
vi.mock("@/components/agent/mcp-promote-panel", async (importActual) => {
  const actual = await importActual<typeof import("@/components/agent/mcp-promote-panel")>()
  return { ...actual, McpPromotePanel: stub("stub-promote-mcp") }
})

// ────────── api ──────────
const agentGetMock = vi.fn()
const agentsListMock = vi.fn()
const killMock = vi.fn()
const suspendMock = vi.fn()
const leasesMock = vi.fn()
const keysListMock = vi.fn()
const mcpCandidatesMock = vi.fn()
const grantedMock = vi.fn()
const schemaHistoryMock = vi.fn()
const schemaMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    agents: {
      get: (...a: unknown[]) => agentGetMock(...a),
      list: (...a: unknown[]) => agentsListMock(...a),
      schema: (...a: unknown[]) => schemaMock(...a),
      schemaHistory: (...a: unknown[]) => schemaHistoryMock(...a),
      identityModel: () => Promise.reject(new Error("404 not found")),
      mcpServerCandidates: (...a: unknown[]) => mcpCandidatesMock(...a),
      kill: (...a: unknown[]) => killMock(...a),
      suspend: (...a: unknown[]) => suspendMock(...a),
      quarantine: vi.fn(),
      activate: vi.fn(),
      rotate: vi.fn(),
    },
    mcp: { servers: { listAgentServers: (...a: unknown[]) => grantedMock(...a) } },
    vault: { leases: (...a: unknown[]) => leasesMock(...a), revokeAgent: vi.fn() },
    adminKeys: { list: () => keysListMock(), create: vi.fn(), revoke: vi.fn() },
  },
}))

import AgentDetailPage from "../page"

function agentFixture(overrides: Record<string, unknown> = {}) {
  return {
    agent_id: "agent-1",
    name: "support-bot",
    framework: "langchain",
    trust_level: "medium",
    version: "1",
    status: "active",
    owner_email: "owner@example.com",
    created_at: "2026-01-01T00:00:00Z",
    last_active: null,
    purpose: "Answers support tickets",
    data_classes: ["pii"],
    capabilities: {},
    mcp_servers: [],
    declared_tools: [],
    governance_posture: "enforce",
    ...overrides,
  }
}

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const Wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={qc}>{children}</QueryClientProvider>
  )
  return render(<AgentDetailPage />, { wrapper: Wrapper })
}

beforeEach(() => {
  vi.clearAllMocks()
  searchParams = new URLSearchParams()
  projectKind = "agent"
  effectiveActions = new Set<string>()
  agentGetMock.mockResolvedValue(agentFixture())
  agentsListMock.mockResolvedValue({ agents: [] })
  // Default: no identity schema installed.
  schemaHistoryMock.mockResolvedValue({ entries: [] })
  schemaMock.mockRejectedValue(new Error("404 not found"))
  observedMock.mockReturnValue({
    tools: [], count: 3, driftCount: 1, declaredTools: [], isLoading: false, error: null,
  })
  mcpCandidatesMock.mockResolvedValue({
    candidates: [
      { server_id: "github", tool: "create_issue", call_count: 2, denied_count: 0, last_seen_at: "2026-01-02T00:00:00Z", drift: true },
      { server_id: "github", tool: "list_issues", call_count: 1, denied_count: 0, last_seen_at: "2026-01-02T00:00:00Z", drift: true },
      { server_id: "jira", tool: "search", call_count: 1, denied_count: 0, last_seen_at: "2026-01-02T00:00:00Z", drift: false },
    ],
  })
  grantedMock.mockResolvedValue({ servers: [{ server_id: "jira" }, { server_id: "slack" }] })
  leasesMock.mockResolvedValue({ leases: [] })
  keysListMock.mockResolvedValue({
    keys: [
      { id: "11111111-2222-3333-4444-555555555555", tenant_id: "t-1", email: "owner@example.com", role: "operator", created_by: null, created_at: "2026-01-01T00:00:00Z", revoked_at: null, last_used_at: null, agent_scope: "agent-1", label: "engine-audit:7cad6a4c-a3e3-48b8-b5bd-8c67db72fcf4" },
      { id: "99999999-2222-3333-4444-555555555555", tenant_id: "t-1", email: "owner@example.com", role: "operator", created_by: null, created_at: "2026-01-01T00:00:00Z", revoked_at: null, last_used_at: null, agent_scope: "agent-1", label: "agent:support-bot" },
      { id: "other-key", tenant_id: "t-1", email: "x@example.com", role: "operator", created_by: null, created_at: "2026-01-01T00:00:00Z", revoked_at: null, last_used_at: null, agent_scope: "agent-2", label: "elsewhere" },
    ],
  })
})

describe("agent page — tabs", () => {
  it("shows Overview, Capabilities, Credentials and Identity schema only", async () => {
    renderPage()
    const tabs = await screen.findAllByRole("tab")
    expect(tabs.map((t) => t.textContent)).toEqual(["Overview", "Capabilities", "Credentials", "Identity schema"])
    expect(screen.queryByRole("tab", { name: /users|sessions|audit|reach/i })).toBeNull()
  })

  it("switches tabs through the URL, keeping ?agent=", async () => {
    searchParams = new URLSearchParams({ agent: "agent-9" })
    renderPage()
    fireEvent.click(await screen.findByTestId("agent-tab-credentials"))
    expect(replaceMock).toHaveBeenCalledWith(
      "/workspaces/ws-1/projects/p-1/agent?agent=agent-9&tab=credentials",
      { scroll: false },
    )
  })
})

// Issue #27: a `?tab=customers` link must never land on a blank body.
describe("agent page — ?tab=customers", () => {
  function withScopingSchema() {
    schemaHistoryMock.mockResolvedValue({
      entries: [{ version: 1, created_at: "2026-01-01T00:00:00Z", applied_at: "2026-01-01T00:00:00Z", retired_at: null }],
    })
    schemaMock.mockResolvedValue({
      tenant_id: "t-1",
      agent_id: "agent-1",
      version: 1,
      definition: { dimensions: [{ name: "customer_id" }] },
      scoping_dimension: "customer_id",
      created_at: "2026-01-01T00:00:00Z",
      applied_at: "2026-01-01T00:00:00Z",
      retired_at: null,
    })
  }

  it("falls back to Overview when the agent has no scoping dimension (tab hidden)", async () => {
    effectiveActions = new Set(["ProjectScopesRead"])
    searchParams = new URLSearchParams({ tab: "customers" })
    renderPage()
    expect(await screen.findByTestId("agent-overview")).toBeInTheDocument()
    expect(screen.getByTestId("agent-tab-overview")).toHaveAttribute("aria-selected", "true")
    expect(screen.queryByTestId("agent-tab-customers")).toBeNull()
    expect(screen.queryByTestId("stub-customers")).toBeNull()
  })

  it("falls back to Overview when the operator cannot read customer scopes", async () => {
    withScopingSchema()
    searchParams = new URLSearchParams({ tab: "customers" })
    renderPage()
    expect(await screen.findByTestId("agent-overview")).toBeInTheDocument()
    expect(screen.getByTestId("agent-tab-overview")).toHaveAttribute("aria-selected", "true")
    expect(screen.queryByTestId("stub-customers")).toBeNull()
  })

  it("falls back to Overview on a non-agent project, where Customers never shows", async () => {
    projectKind = "endpoint"
    effectiveActions = new Set(["ProjectScopesRead"])
    withScopingSchema()
    searchParams = new URLSearchParams({ tab: "customers" })
    renderPage()
    expect(await screen.findByTestId("agent-overview")).toBeInTheDocument()
    expect(screen.queryByTestId("stub-customers")).toBeNull()
  })

  it("does not flash Overview while the gates are still loading", async () => {
    effectiveActions = undefined
    withScopingSchema()
    searchParams = new URLSearchParams({ tab: "customers" })
    renderPage()
    await waitFor(() => expect(schemaMock).toHaveBeenCalled())
    expect(screen.queryByTestId("agent-overview")).toBeNull()
  })

  it("still opens Customers when the tab is visible", async () => {
    effectiveActions = new Set(["ProjectScopesRead"])
    withScopingSchema()
    searchParams = new URLSearchParams({ tab: "customers" })
    renderPage()
    expect(await screen.findByTestId("stub-customers")).toBeInTheDocument()
    expect(screen.getByTestId("agent-tab-customers")).toHaveAttribute("aria-selected", "true")
    expect(screen.queryByTestId("agent-overview")).toBeNull()
  })
})

describe("agent page — legacy tab redirects", () => {
  it.each([
    ["users", "/workspaces/ws-1/projects/p-1/users?agent=agent-1"],
    ["sessions", "/workspaces/ws-1/projects/p-1/sessions?agent=agent-1"],
    ["audit", "/workspaces/ws-1/projects/p-1/audit?agent=agent-1"],
  ])("?tab=%s → the project page filtered to the agent", async (tab, target) => {
    searchParams = new URLSearchParams({ tab })
    const { container } = renderPage()
    await waitFor(() => expect(replaceMock).toHaveBeenCalledWith(target))
    // Nothing of the agent page flashes while redirecting.
    expect(container).toBeEmptyDOMElement()
  })

  it("keeps the requested device agent in the redirect", async () => {
    searchParams = new URLSearchParams({ tab: "audit", agent: "dev-7" })
    renderPage()
    await waitFor(() =>
      expect(replaceMock).toHaveBeenCalledWith("/workspaces/ws-1/projects/p-1/audit?agent=dev-7"),
    )
  })

  it("?tab=reach → Overview #locations", async () => {
    searchParams = new URLSearchParams({ tab: "reach" })
    renderPage()
    await waitFor(() =>
      expect(replaceMock).toHaveBeenCalledWith("/workspaces/ws-1/projects/p-1/agent?tab=overview#locations"),
    )
    expect(await screen.findByTestId("agent-locations")).toHaveAttribute("id", "locations")
  })
})

describe("agent page — overview", () => {
  it("leads with deep links and KPI tiles; drift sums tool and MCP drift", async () => {
    renderPage()
    const links = await screen.findByTestId("agent-deep-links")
    expect(within(links).getByTestId("agent-link-activity")).toHaveAttribute(
      "href", "/workspaces/ws-1/projects/p-1/audit?agent=agent-1",
    )
    expect(within(links).getByTestId("agent-link-sessions")).toHaveAttribute(
      "href", "/workspaces/ws-1/projects/p-1/sessions?agent=agent-1",
    )
    expect(within(links).getByTestId("agent-link-users")).toHaveAttribute(
      "href", "/workspaces/ws-1/projects/p-1/users?agent=agent-1",
    )

    expect(screen.getByTestId("agent-kpi-tools-observed")).toHaveTextContent("3")
    await waitFor(() => expect(screen.getByTestId("agent-kpi-mcp-granted")).toHaveTextContent("2"))
    // 1 drifting tool + 1 drifting MCP server (github; jira is granted).
    await waitFor(() => expect(screen.getByTestId("agent-kpi-drift")).toHaveTextContent("2"))
    expect(screen.getByTestId("agent-kpi-posture")).toHaveTextContent("Enforce")

    // KPIs come before the Tools & MCP card in the document.
    const kpis = screen.getByTestId("agent-kpis")
    const tools = screen.getByTestId("agent-tools-mcp")
    expect(kpis.compareDocumentPosition(tools) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })

  it("renders one Tools & MCP card whose segments swap the existing panels", async () => {
    renderPage()
    await screen.findByTestId("agent-tools-mcp")
    expect(screen.getByTestId("stub-declared-reach")).toBeInTheDocument()
    expect(screen.queryByTestId("stub-granted-mcp")).toBeNull()
    await waitFor(() => expect(screen.getByTestId("agent-tools-drift-count")).toHaveTextContent("2"))

    fireEvent.click(screen.getByTestId("agent-tools-view-drift"))
    expect(replaceMock).toHaveBeenCalledWith(
      "/workspaces/ws-1/projects/p-1/agent?tab=overview&view=drift",
      { scroll: false },
    )
  })

  it.each([
    ["granted", "stub-granted-mcp"],
    ["observed", "stub-observed-tools"],
    ["drift", "stub-promote-tools"],
  ])("?view=%s shows that panel", async (view, testId) => {
    searchParams = new URLSearchParams({ view })
    renderPage()
    expect(await screen.findByTestId(testId)).toBeInTheDocument()
    expect(screen.getByTestId(`agent-tools-view-${view}`)).toHaveAttribute("aria-pressed", "true")
    if (view === "drift") expect(screen.getByTestId("stub-promote-mcp")).toBeInTheDocument()
  })

  it("keeps purpose, data classes and Locations on the overview", async () => {
    renderPage()
    expect(await screen.findByTestId("agent-purpose")).toHaveTextContent("Answers support tickets")
    expect(screen.getByTestId("agent-data-classes")).toHaveTextContent("pii")
    expect(screen.getByTestId("stub-reach")).toBeInTheDocument()
    expect(screen.getByTestId("stub-posture-card")).toBeInTheDocument()
  })

  it("puts the agent DLP control in the Data protection section as a labelled row", async () => {
    renderPage()
    const section = await screen.findByTestId("agent-data-protection")
    expect(section).toHaveTextContent("Data protection")
    const row = within(section).getByTestId("agent-dlp-row")
    expect(row).toHaveTextContent("Agent DLP")
    expect(within(row).getByTestId("stub-dlp")).toBeInTheDocument()
    // The control is not a free-floating element outside any section.
    expect(screen.getAllByTestId("stub-dlp")).toHaveLength(1)
  })

  it("does not request the live schema for an agent without schema history", async () => {
    renderPage()
    await screen.findByTestId("agent-tools-mcp")
    await waitFor(() => expect(schemaHistoryMock).toHaveBeenCalledWith("agent-1"))
    expect(schemaMock).not.toHaveBeenCalled()
  })
})

describe("agent page — sidebar actions", () => {
  it("shows the ID with copy and no destructive button outside the menu", async () => {
    renderPage()
    const details = await screen.findByTestId("agent-details")
    expect(within(details).getByTestId("agent-detail-id")).toHaveTextContent("agent-1")
    expect(within(details).getByRole("button", { name: /copy agent id/i })).toBeInTheDocument()

    const sidebar = screen.getByTestId("agent-sidebar")
    expect(within(sidebar).queryByRole("button", { name: /suspend|quarantine|kill|rotate/i })).toBeNull()
    expect(screen.queryByTestId("agent-action-kill")).toBeNull()

    fireEvent.click(screen.getByTestId("agent-actions-menu"))
    const items = screen.getAllByRole("menuitem").map((i) => i.textContent?.trim())
    expect(items).toEqual([
      "Rotate credentials",
      "Mint API key",
      "Suspend agent",
      "Quarantine agent",
      "Emergency kill",
    ])
    expect(screen.getByTestId("agent-action-kill")).toHaveAttribute("data-variant", "destructive")
  })

  it("asks before Emergency kill and only then calls the API", async () => {
    killMock.mockResolvedValue({})
    renderPage()
    fireEvent.click(await screen.findByTestId("agent-actions-menu"))
    fireEvent.click(screen.getByTestId("agent-action-kill"))

    const dialog = await screen.findByRole("alertdialog")
    expect(dialog).toHaveTextContent("Kill support-bot?")
    expect(dialog).toHaveTextContent("can't be undone")
    expect(killMock).not.toHaveBeenCalled()

    fireEvent.click(within(dialog).getByRole("button", { name: "Kill agent" }))
    await waitFor(() => expect(killMock).toHaveBeenCalledWith("ws-1", "p-1", "agent-1"))
    await waitFor(() => expect(pushMock).toHaveBeenCalledWith("/workspaces/ws-1/projects/p-1"))
  })

  it("offers Activate (not Suspend) for a suspended agent", async () => {
    agentGetMock.mockResolvedValue(agentFixture({ status: "suspended" }))
    renderPage()
    expect(await screen.findByTestId("agent-action-activate")).toBeInTheDocument()
    fireEvent.click(screen.getByTestId("agent-actions-menu"))
    expect(screen.queryByTestId("agent-action-suspend")).toBeNull()
    expect(screen.getByTestId("agent-action-quarantine")).toBeInTheDocument()
  })
})

describe("agent page — declared agent of an endpoint project", () => {
  beforeEach(() => {
    projectKind = "endpoint"
    agentGetMock.mockResolvedValue(agentFixture({ framework: "claude-code" }))
    agentsListMock.mockResolvedValue({
      agents: [{ agent_id: "dev-1", name: "device:laptop-1", framework: "device" }],
    })
  })

  it("shows a read-only summary with Go to devices and no lifecycle or credential actions", async () => {
    renderPage()
    const card = await screen.findByTestId("endpoint-declared-agent-notice")
    expect(card).toHaveTextContent("Enforcement happens on devices.")
    expect(within(card).getByTestId("agent-go-to-devices")).toHaveAttribute(
      "href", "/workspaces/ws-1/projects/p-1/devices",
    )
    expect(await within(card).findByTestId("endpoint-device-agent-link-dev-1")).toHaveTextContent("laptop-1")

    expect(screen.queryByTestId("agent-actions-menu")).toBeNull()
    expect(screen.queryByTestId("agent-action-activate")).toBeNull()
    expect(screen.queryByTestId("stub-posture-card")).toBeNull()
    expect(screen.queryByTestId("stub-no-policy")).toBeNull()
    expect(screen.getByTestId("agent-kpi-posture")).toHaveTextContent("On devices")
  })

  it("shows Activity but no Sessions / End users links without customer-scoped data", async () => {
    renderPage()
    const links = await screen.findByTestId("agent-deep-links")
    await waitFor(() => expect(schemaHistoryMock).toHaveBeenCalled())
    expect(within(links).getByTestId("agent-link-activity")).toBeInTheDocument()
    expect(within(links).queryByTestId("agent-link-sessions")).toBeNull()
    expect(within(links).queryByTestId("agent-link-users")).toBeNull()
  })

  it("keeps Sessions / End users when its live schema declares a scoping dimension", async () => {
    schemaHistoryMock.mockResolvedValue({
      entries: [{ version: 1, created_at: "2026-01-01T00:00:00Z", applied_at: "2026-01-01T00:00:00Z", retired_at: null }],
    })
    schemaMock.mockResolvedValue({
      tenant_id: "t-1",
      agent_id: "agent-1",
      version: 1,
      definition: { dimensions: [{ name: "customer_id" }] },
      scoping_dimension: "customer_id",
      created_at: "2026-01-01T00:00:00Z",
      applied_at: "2026-01-01T00:00:00Z",
      retired_at: null,
    })
    renderPage()
    expect(await screen.findByTestId("agent-link-sessions")).toHaveAttribute(
      "href", "/workspaces/ws-1/projects/p-1/sessions?agent=agent-1",
    )
    expect(screen.getByTestId("agent-link-users")).toBeInTheDocument()
  })

  it("hides mint and revoke on the Credentials tab", async () => {
    searchParams = new URLSearchParams({ tab: "credentials" })
    renderPage()
    expect(await screen.findByTestId("agent-credentials-declared-note")).toBeInTheDocument()
    await screen.findByTestId("agent-api-keys-list")
    expect(screen.queryByTestId("agent-mint-key")).toBeNull()
    expect(screen.queryByTestId("agent-vault-leases-menu")).toBeNull()
    expect(screen.queryByTestId(/agent-api-key-menu-/)).toBeNull()
  })
})

describe("agent page — credentials", () => {
  beforeEach(() => {
    searchParams = new URLSearchParams({ tab: "credentials" })
  })

  it("links to the project keys page and labels rows by key label, not UUID", async () => {
    renderPage()
    expect(await screen.findByTestId("agent-manage-project-keys")).toHaveAttribute(
      "href", "/workspaces/ws-1/projects/p-1/api-keys",
    )
    const list = await screen.findByTestId("agent-api-keys-list")
    const rows = within(list).getAllByRole("listitem")
    expect(rows).toHaveLength(2)
    expect(rows[0]).toHaveTextContent("Engine audit key (7cad6a4c)")
    expect(rows[1]).toHaveTextContent("agent:support-bot")
    // The UUID is a short secondary value with copy, never the row label.
    expect(within(rows[0]).queryByText("11111111-2222-3333-4444-555555555555")).toBeNull()
    expect(within(rows[0]).getByText("11111111")).toBeInTheDocument()
  })

  it("shows the empty leases state and disables Revoke all", async () => {
    renderPage()
    expect(await screen.findByTestId("agent-vault-leases-empty")).toHaveTextContent("No active vault leases")
    fireEvent.click(screen.getByTestId("agent-vault-leases-menu"))
    const revokeAll = screen.getByTestId("agent-vault-revoke-all")
    expect(revokeAll).toHaveAttribute("data-disabled")
  })

  it("revokes a key only after confirming from its row menu", async () => {
    renderPage()
    const list = await screen.findByTestId("agent-api-keys-list")
    expect(within(list).queryByRole("button", { name: /^revoke/i })).toBeNull()
    fireEvent.click(screen.getByTestId("agent-api-key-menu-11111111-2222-3333-4444-555555555555"))
    fireEvent.click(screen.getByTestId("agent-api-key-revoke-11111111-2222-3333-4444-555555555555"))
    const dialog = await screen.findByRole("alertdialog")
    expect(dialog).toHaveTextContent("Revoke this API key?")
    expect(dialog).toHaveTextContent("Engine audit key (7cad6a4c)")
  })
})
