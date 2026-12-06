/**
 * W3-T5 review fixes — the alerts page must not show an "all clear" it
 * has not earned (UX plan §2 principle 10), charts must take their
 * severity colour from the one status registry (principle 3), and the
 * group rows must lead with the agent name (principle 7).
 */
import { describe, expect, it, vi, beforeEach } from "vitest"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"

import type { Alert, EffectiveAddonsResponse, Project } from "@/lib/types"
import { INTENT_STYLES } from "@/lib/status"

const listMock = vi.fn<(...args: unknown[]) => Promise<unknown>>()
const agentsListMock = vi.fn<(...args: unknown[]) => Promise<unknown>>()

vi.mock("@/lib/api", () => ({
  api: {
    alerts: {
      list: (...a: unknown[]) => listMock(...a),
      ack: () => Promise.resolve({}),
      bulkTransition: () => Promise.resolve({ updated: 0, requested: 0 }),
    },
    alertRules: { get: vi.fn(), evidence: vi.fn() },
    agents: { get: () => Promise.resolve({}), list: (...a: unknown[]) => agentsListMock(...a) },
    tenant: { alerts: { dlq: () => Promise.resolve({ dlq: [], total: 0 }) } },
  },
}))
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ user: { email: "a@b.c", role: "admin" }, role: "admin", isLoading: false }),
  useCurrentUser: () => ({ user: { email: "a@b.c", role: "admin" }, isLoading: false }),
}))
vi.mock("@/components/threat-graph", () => ({ ThreatGraph: () => null }))
vi.mock("sonner", () => ({ toast: Object.assign(vi.fn(), { success: vi.fn(), error: vi.fn(), warning: vi.fn(), info: vi.fn() }) }))
vi.mock("next-auth/react", () => ({ useSession: () => ({ data: null, status: "unauthenticated" }) }))
vi.mock("@/hooks/use-schema-dimensions", () => ({ useSchemaDimensions: () => ({ dimensions: [], isLoading: false }) }))
vi.mock("next-themes", () => ({ useTheme: () => ({ theme: "light", resolvedTheme: "light", setTheme: vi.fn() }) }))
vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

function MockEventSource(this: void, url: string) {
  return { url, readyState: 0, onopen: null, onerror: null, close: vi.fn(), addEventListener: () => {} }
}

import { ProjectContextProvider } from "@/contexts/project-context"
import AlertsPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/alerts/page"
import { SEVERITY_MARK, severityTextClass } from "@/components/alerts/threat-monitor/model"

const ALERT_TS = new Date(Date.now() - 5 * 60_000).toISOString()
function makeAlert(over: Partial<Alert> = {}): Alert {
  return {
    alert_id: "alert-1",
    ts: ALERT_TS,
    alert_type: "policy_deny",
    severity: "warning",
    title: "Policy denied tool call",
    detail: {},
    acked: false,
    agent_id: "agent-1",
    status: "open",
    occurrence_count: 1,
    dedup_key: "dk-1",
    last_seen_at: ALERT_TS,
    ...over,
  } as Alert
}
function makeProject(): Project {
  return {
    project_id: "p-1",
    workspace_id: "ws-1",
    tenant_id: "t-1",
    name: "Test Project",
    slug: "test-project",
    archetype: "custom",
    agent_id: "agent-1",
    created_at: "2026-05-01T00:00:00.000Z",
    updated_at: "2026-05-01T00:00:00.000Z",
    kind: "agent",
  }
}
function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } } })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}
function renderPage() {
  render(
    wrap(
      <ProjectContextProvider project={makeProject()} effectiveAddons={{ project_id: "p-1", workspace_id: "ws-1", tenant_id: "t-1", addons: {} } as EffectiveAddonsResponse}>
        <AlertsPage />
      </ProjectContextProvider>,
    ),
  )
}

beforeEach(() => {
  listMock.mockReset()
  agentsListMock.mockReset()
  agentsListMock.mockResolvedValue({ agents: [], total: 0 })
  ;(globalThis as unknown as { EventSource: unknown }).EventSource = MockEventSource
})

describe("alerts page data states (principle 10)", () => {
  it("shows skeletons, not an all-clear, while the alerts query is loading", () => {
    listMock.mockReturnValue(new Promise(() => {})) // never resolves
    renderPage()
    expect(screen.queryByTestId("alerts-all-clear")).toBeNull()
    expect(screen.queryByTestId("grouped-alerts-empty")).toBeNull()
    expect(screen.queryByTestId("alerts-heatmap-empty")).toBeNull()
    expect(screen.getByTestId("alerts-status-loading")).toBeInTheDocument()
    expect(screen.getByTestId("grouped-alerts-skeleton")).toBeInTheDocument()
    expect(screen.getByTestId("alerts-heatmap-skeleton")).toBeInTheDocument()
    expect(screen.getByTestId("vector-tile-CUSTOM-skeleton")).toBeInTheDocument()
  })

  it("shows the error state with neutral sections and no success claims when the query fails", async () => {
    listMock.mockRejectedValue(new Error("boom"))
    renderPage()
    await waitFor(() => expect(screen.getByTestId("alerts-error")).toBeInTheDocument())
    expect(screen.queryByTestId("alerts-all-clear")).toBeNull()
    expect(screen.queryByTestId("grouped-alerts-empty")).toBeNull()
    expect(screen.queryByTestId("alerts-heatmap-empty")).toBeNull()
    expect(screen.getByTestId("grouped-alerts-unavailable")).toBeInTheDocument()
    expect(screen.getByTestId("alerts-heatmap-unavailable")).toBeInTheDocument()
    // Category tiles say "—", not "No alerts" — and never a "0" numeral.
    for (const id of ["CUSTOM", "CONTAIN", "POLICY", "INTRUSION", "DATA", "IDENTITY", "BEHAVIOR", "OTHER"]) {
      const tile = screen.getByTestId(`vector-tile-${id}`)
      expect(tile).not.toHaveTextContent("No alerts")
      expect(tile.textContent).not.toMatch(/0/)
      expect(screen.getByTestId(`vector-tile-${id}-count`)).toHaveTextContent("—")
    }
    // KPI tiles show no count that could read as "0 open", and say
    // "Unavailable" rather than StatTile's default "No data yet".
    for (const id of ["critical", "high", "medium", "mttr", "rate"]) {
      const tile = screen.getByTestId(`alerts-kpi-${id}`)
      expect(tile).not.toHaveTextContent(/\b0\b/)
      expect(tile).toHaveTextContent("Unavailable")
      expect(tile).not.toHaveTextContent("No data yet")
    }
  })

  it("keeps stale counts off the category tiles when a refetch fails", async () => {
    listMock.mockResolvedValueOnce({ alerts: [makeAlert({ severity: "critical" })], total: 1, unacked_count: 1 })
    renderPage()
    await waitFor(() => expect(screen.getByTestId("vector-tile-POLICY-count")).toHaveTextContent("1"))
    expect(screen.getByTestId("vector-tile-POLICY")).toHaveTextContent("1 critical")
    listMock.mockRejectedValue(new Error("boom"))
    fireEvent.click(screen.getByTestId("alerts-refresh"))
    await waitFor(() => expect(screen.getByTestId("alerts-error")).toBeInTheDocument())
    const tile = screen.getByTestId("vector-tile-POLICY")
    expect(screen.getByTestId("vector-tile-POLICY-count")).toHaveTextContent("—")
    expect(tile).not.toHaveTextContent("critical")
    expect(tile).toHaveAttribute("aria-label", expect.stringContaining("counts unavailable"))
  })

  it("earns the all-clear once an empty result has actually arrived", async () => {
    listMock.mockResolvedValue({ alerts: [], total: 0, unacked_count: 0 })
    renderPage()
    await waitFor(() => expect(screen.getByTestId("alerts-all-clear")).toBeInTheDocument())
    expect(screen.getByTestId("grouped-alerts-empty")).toBeInTheDocument()
    expect(screen.getByTestId("alerts-heatmap-empty")).toBeInTheDocument()
  })
})

describe("severity colour comes from the status registry (principle 3)", () => {
  it("colours backend `warning` marks and labels with the High/danger intent, never amber", () => {
    expect(SEVERITY_MARK.warning).toBe("var(--status-danger-fg)")
    expect(SEVERITY_MARK.critical).toBe("var(--status-danger-fg)")
    expect(SEVERITY_MARK.info).toBe("var(--status-info-fg)")
    expect(severityTextClass("warning")).toBe(INTENT_STYLES.danger.fg)
    expect(severityTextClass("warning")).not.toContain("warn")
  })
})

describe("group rows lead with the agent name (principle 7)", () => {
  it("renders the agent name from useProjectAgentNames, with the ID in the tooltip", async () => {
    listMock.mockResolvedValue({ alerts: [makeAlert()], total: 1, unacked_count: 1 })
    agentsListMock.mockResolvedValue({ agents: [{ agent_id: "agent-1", name: "Billing bot" }], total: 1 })
    renderPage()
    await waitFor(() => expect(screen.getByTestId("group-row-agent")).toHaveTextContent("Billing bot"))
    expect(screen.getByTestId("group-row-agent")).not.toHaveTextContent("agent-1")
  })

  it("falls back to the short ID when no name is known", async () => {
    listMock.mockResolvedValue({ alerts: [makeAlert({ agent_id: "0123456789abcdef" })], total: 1, unacked_count: 1 })
    renderPage()
    await waitFor(() => expect(screen.getByTestId("group-row-agent")).toBeInTheDocument())
    expect(screen.getByTestId("group-row-agent").querySelector("[data-testid='entity-link-label']")).toHaveTextContent("01234567")
  })
})

describe("keyboard: Enter on a focused link keeps its own navigation", () => {
  it("does not cancel Enter on the group row's agent link", async () => {
    listMock.mockResolvedValue({ alerts: [makeAlert()], total: 1, unacked_count: 1 })
    renderPage()
    await waitFor(() => expect(screen.getByTestId("group-row-agent")).toBeInTheDocument())
    const row = screen.getByTestId("group-row-agent").closest("li")
    expect(row).not.toBeNull()
    const link = screen.getByTestId("group-row-agent").closest("a") ?? screen.getByTestId("group-row-agent")
    link.focus()
    // Bubbles through the row's onKeyDown and the page's window handler;
    // neither may preventDefault, and neither may open the drawer.
    const notCancelled = fireEvent.keyDown(link, { key: "Enter", bubbles: true })
    expect(notCancelled).toBe(true)
    expect(row).toHaveAttribute("data-selected", "false")
    expect(screen.queryByTestId("alert-detail-drawer")).toBeNull()
  })

  it("still opens the drawer on Enter on the row itself", async () => {
    listMock.mockResolvedValue({ alerts: [makeAlert()], total: 1, unacked_count: 1 })
    renderPage()
    await waitFor(() => expect(screen.getByTestId("group-row-agent")).toBeInTheDocument())
    const row = screen.getByTestId("group-row-agent").closest("li") as HTMLElement
    row.focus()
    const notCancelled = fireEvent.keyDown(row, { key: "Enter", bubbles: true })
    expect(notCancelled).toBe(false)
    await waitFor(() => expect(row).toHaveAttribute("data-selected", "true"))
  })
})

describe("live status is a calm status, not a spinner", () => {
  it("shows 'Connecting…' with a dot while the stream has not opened yet", async () => {
    listMock.mockResolvedValue({ alerts: [], total: 0, unacked_count: 0 })
    renderPage()
    const status = await screen.findByTestId("alerts-live-status")
    expect(status).toHaveTextContent("Connecting…")
    expect(status).toHaveAttribute("data-live-state", "connecting")
    expect(status).toHaveAttribute("data-variant", "dot")
    expect(status.querySelector(".animate-spin")).toBeNull()
  })
})
