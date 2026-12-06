/**
 * Workspace Home page integration test (UX overhaul W3-T1).
 *
 * The Home mounts `<WorkspaceOverview>` gated on `WorkspaceRead`: the
 * page header, the "Needs attention" KPI tiles (each a link to a filtered
 * page), the compact trend + attention list, the project cards and — for a
 * fresh workspace — the dismissible get-started checklist. The full
 * posture dashboard stays on `/posture`.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { describe, it, expect, vi, beforeEach } from "vitest"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"

vi.mock("@/contexts/workspace-context", () => ({
  useWorkspaceContext: () => ({
    workspace: {
      workspace_id: "ws-xyz",
      slug: "alpha",
      name: "Alpha",
      description: "Alpha workspace",
      project_count: 2,
      member_count: 5,
    },
  }),
}))

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
  usePathname: () => "/workspaces/ws-xyz",
}))

// The compact observability page owns its own queries and tests; stub it.
vi.mock("@/components/observability/page/observability-page", () => ({
  ObservabilityPage: (props: { scope: string; compact?: boolean }) => (
    <div data-testid="observability-stub" data-scope={props.scope} data-compact={String(!!props.compact)} />
  ),
}))

// `useEffectiveActions` drives `<ActionGate>` — allow WorkspaceRead so the
// Home renders, and WorkspaceProjectCreate so the primary action shows.
// Mutable per test (`effectiveActions = …`); `undefined` = still loading.
const OPERATOR_ACTIONS = ["WorkspaceRead", "WorkspaceProjectCreate"]
let effectiveActions: string[] | undefined = OPERATOR_ACTIONS
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({
    actions: effectiveActions ? new Set(effectiveActions) : undefined,
    isLoading: effectiveActions === undefined,
    isError: false,
    role: effectiveActions ? "operator" : null,
  }),
}))

const listProjectsMock = vi.fn()
const getPostureMock = vi.fn()
const hitlListMock = vi.fn()
const eventsListMock = vi.fn()
const alertsListMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    projects: { list: (...args: unknown[]) => listProjectsMock(...args) },
    workspaces: {
      getPosture: (...args: unknown[]) => getPostureMock(...args),
      hitl: { list: (...args: unknown[]) => hitlListMock(...args) },
      alerts: { list: (...args: unknown[]) => alertsListMock(...args) },
    },
    events: { list: (...args: unknown[]) => eventsListMock(...args) },
    policies: { list: vi.fn().mockResolvedValue({ policies: [], total: 0 }) },
    projectKeys: { list: vi.fn().mockResolvedValue({ keys: [] }) },
    devices: { list: vi.fn().mockResolvedValue({ devices: [], total: 0 }) },
  },
}))

const PROJECT = {
  project_id: "p-1",
  workspace_id: "ws-xyz",
  tenant_id: "t-1",
  name: "Billing Agent",
  slug: "billing-agent",
  archetype: "support",
  kind: "agent",
  agent_id: "a-1",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
}

function emptyPosture() {
  return {
    stat_band: {
      open_alerts_by_severity: {},
      silent_devices: 0,
      stale_policy_devices: 0,
      audit_anomalies_24h: 0,
    },
    hot_firings: [],
    projects: [],
  }
}

function renderPage(Page: () => React.ReactNode) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  return render(
    <QueryClientProvider client={qc}>
      <Page />
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  effectiveActions = OPERATOR_ACTIONS
  listProjectsMock.mockReset()
  getPostureMock.mockReset()
  hitlListMock.mockReset()
  eventsListMock.mockReset()
  alertsListMock.mockReset()
  getPostureMock.mockResolvedValue(emptyPosture())
  hitlListMock.mockResolvedValue({ requests: [] })
  alertsListMock.mockResolvedValue({ alerts: [], total: 0, unacked_count: 0 })
  eventsListMock.mockResolvedValue({ events: [], total: 0, next_cursor: null, head_cursor: null })
  try {
    window.localStorage.clear()
  } catch {
    // ignore
  }
})

describe("WorkspaceHomePage", () => {
  it("renders the header, the KPI tiles and a linked project card", async () => {
    listProjectsMock.mockResolvedValue({ projects: [PROJECT], total: 1 })

    const mod = await import("@/app/(dashboard)/workspaces/[ws]/page")
    const Page = mod.default
    renderPage(Page)

    expect(await screen.findByTestId("workspace-overview")).toBeInTheDocument()
    expect(listProjectsMock).toHaveBeenCalledWith("ws-xyz")

    // Header: workspace name, primary + secondary actions.
    expect(screen.getByTestId("workspace-home-header")).toHaveTextContent("Alpha")
    expect(screen.getByTestId("workspace-home-new-project")).toHaveAttribute(
      "href",
      "/workspaces/ws-xyz/projects/new",
    )
    expect(screen.getByTestId("workspace-home-invite")).toHaveAttribute(
      "href",
      "/workspaces/ws-xyz/members",
    )
    // Counts come straight off the workspace record.
    expect(screen.getByTestId("workspace-overview-project-count")).toHaveTextContent("2")
    expect(screen.getByTestId("workspace-overview-member-count")).toHaveTextContent("5")

    // The KPI row is present and every tile drills to a filtered page.
    expect(screen.getByTestId("workspace-home-kpis")).toBeInTheDocument()
    expect(screen.getByTestId("workspace-home-kpi-blocked")).toHaveAttribute(
      "href",
      "/workspaces/ws-xyz/audit?outcome=denied",
    )
    expect(screen.getByTestId("workspace-home-kpi-approvals")).toHaveAttribute(
      "href",
      "/workspaces/ws-xyz/approvals",
    )
    expect(screen.getByTestId("workspace-home-kpi-alerts")).toHaveAttribute(
      "href",
      "/workspaces/ws-xyz/alerts?status=open",
    )
    expect(screen.getByTestId("workspace-home-kpi-devices")).toHaveAttribute(
      "href",
      "/workspaces/ws-xyz/agents?status=silent",
    )
    expect(screen.getByTestId("workspace-home-kpi-stale-policy")).toHaveAttribute(
      "href",
      "/workspaces/ws-xyz/agents?status=stale_policy",
    )
    expect(screen.getByTestId("workspace-home-kpi-anomalies")).toHaveAttribute(
      "href",
      "/workspaces/ws-xyz/audit?event_type=chain_break",
    )

    // The compact trend is embedded at workspace scope.
    const trend = screen.getByTestId("observability-stub")
    expect(trend).toHaveAttribute("data-scope", "workspace")
    expect(trend).toHaveAttribute("data-compact", "true")

    // The async project list renders a linked card with the kind badge and
    // the slug only as a tooltip.
    const card = await screen.findByTestId("workspace-overview-project-p-1")
    expect(card).toHaveTextContent("Billing Agent")
    expect(card).toHaveAttribute("href", "/workspaces/ws-xyz/projects/p-1")
    expect(card).toHaveAttribute("title", "billing-agent")
    expect(card).not.toHaveTextContent("billing-agent")
    expect(screen.getByTestId("workspace-overview-project-kind-p-1")).toHaveTextContent("SDK")
  })

  it("shows the all-clear row when nothing is blocked or waiting", async () => {
    listProjectsMock.mockResolvedValue({ projects: [PROJECT], total: 1 })

    const mod = await import("@/app/(dashboard)/workspaces/[ws]/page")
    renderPage(mod.default)

    expect(await screen.findByTestId("workspace-home-all-clear")).toHaveTextContent(
      "All clear",
    )
    expect(screen.getByTestId("workspace-home-kpi-blocked")).toHaveAttribute(
      "data-intent",
      "neutral",
    )
  })

  it("colours non-zero tiles and lists critical open alerts", async () => {
    listProjectsMock.mockResolvedValue({ projects: [PROJECT], total: 1 })
    getPostureMock.mockResolvedValue({
      ...emptyPosture(),
      stat_band: {
        open_alerts_by_severity: { critical: 1, warning: 1, info: 4 },
        silent_devices: 2,
        stale_policy_devices: 0,
        audit_anomalies_24h: 0,
      },
      hot_firings: [
        {
          alert_id: "alt-1",
          rule_name: "Policy denied tool call",
          project_id: "p-1",
          project_name: "Billing Agent",
          severity: "critical",
          status: "open",
          first_seen_at: "2026-06-01T11:55:00.000Z",
          last_seen_at: "2026-06-01T11:55:00.000Z",
          occurrence_count: 3,
          device_id: null,
        },
      ],
    })
    hitlListMock.mockResolvedValue({
      requests: [
        { request_id: "r-1", agent_id: "a-1", tenant_id: "t-1", project_id: "p-1", action: "x", resource: "y", context: {}, created_at: "2026-06-01T00:00:00Z", status: "pending" },
      ],
    })
    eventsListMock.mockResolvedValue({ events: [], total: 7, next_cursor: null, head_cursor: null })

    const mod = await import("@/app/(dashboard)/workspaces/[ws]/page")
    renderPage(mod.default)

    await waitFor(() =>
      expect(screen.getByTestId("workspace-home-kpi-blocked")).toHaveAttribute("data-intent", "danger"),
    )
    expect(screen.getByTestId("workspace-home-kpi-blocked")).toHaveTextContent("7")
    expect(screen.getByTestId("workspace-home-kpi-approvals")).toHaveAttribute("data-intent", "warn")
    // critical + warning only (info is excluded).
    expect(screen.getByTestId("workspace-home-kpi-alerts")).toHaveTextContent("2")
    expect(screen.getByTestId("workspace-home-kpi-devices")).toHaveAttribute("data-intent", "warn")
    expect(screen.queryByTestId("workspace-home-all-clear")).toBeNull()

    expect(await screen.findByTestId("workspace-home-critical-alt-1")).toHaveAttribute(
      "href",
      "/workspaces/ws-xyz/projects/p-1/alerts/alt-1",
    )
    // The project card's status row carries the per-project signals.
    const status = await screen.findByTestId("workspace-overview-project-status-p-1")
    expect(status).toHaveTextContent("1 pending approval")
  })

  it("shows the get-started checklist for a fresh workspace and lets it be dismissed", async () => {
    listProjectsMock.mockResolvedValue({ projects: [], total: 0 })

    const mod = await import("@/app/(dashboard)/workspaces/[ws]/page")
    renderPage(mod.default)

    const checklist = await screen.findByTestId("get-started-checklist")
    expect(checklist).toHaveAttribute("data-kind", "none")
    expect(screen.getByTestId("get-started-checklist-step-project")).toHaveAttribute(
      "href",
      "/workspaces/ws-xyz/projects/new",
    )

    fireEvent.click(screen.getByTestId("get-started-checklist-dismiss"))
    await waitFor(() => expect(screen.queryByTestId("get-started-checklist")).toBeNull())
    expect(window.localStorage.getItem("lupid.getstarted.dismissed.ws-xyz")).toBe("1")
  })

  it("offers New project in the empty project list to an operator with WorkspaceProjectCreate", async () => {
    listProjectsMock.mockResolvedValue({ projects: [], total: 0 })

    const mod = await import("@/app/(dashboard)/workspaces/[ws]/page")
    renderPage(mod.default)

    expect(await screen.findByTestId("workspace-overview-empty-new-project")).toHaveAttribute(
      "href",
      "/workspaces/ws-xyz/projects/new",
    )
  })

  it("hides every New project CTA from a workspace Viewer (no WorkspaceProjectCreate) — FR-T2", async () => {
    effectiveActions = ["WorkspaceRead"]
    listProjectsMock.mockResolvedValue({ projects: [], total: 0 })

    const mod = await import("@/app/(dashboard)/workspaces/[ws]/page")
    renderPage(mod.default)

    expect(await screen.findByText("No projects yet")).toBeInTheDocument()
    // The empty state and the Get started checklist's project step both say
    // who can create one; neither may be a link to /projects/new.
    const asks = screen.getAllByText(/Ask a workspace owner or admin to create one/)
    expect(asks.length).toBeGreaterThan(0)
    for (const el of asks) expect(el.closest("a")).toBeNull()
    expect(document.querySelector('a[href$="/projects/new"]')).toBeNull()
    expect(screen.queryByTestId("workspace-overview-empty-new-project")).toBeNull()
    expect(screen.queryByTestId("workspace-home-new-project")).toBeNull()
  })

  it("does NOT mount the posture dashboard on Home (it lives on /posture)", async () => {
    listProjectsMock.mockResolvedValue({ projects: [], total: 0 })

    const mod = await import("@/app/(dashboard)/workspaces/[ws]/page")
    renderPage(mod.default)

    await screen.findByTestId("workspace-overview")
    expect(screen.queryByTestId("posture-dashboard")).toBeNull()
    expect(screen.getByTestId("workspace-overview-posture-hint")).toHaveAttribute(
      "href",
      "/workspaces/ws-xyz/posture",
    )
  })
})
