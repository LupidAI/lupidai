/**
 * MISSING-5 — notification bell (unacked alerts) in the console header.
 *
 * Verifies: badge renders from a mocked `unacked_count`; no badge at 0; the
 * dropdown lists the recent alerts already fetched; empty dropdown shows the
 * "No unresolved alerts" copy. `api.workspaces.alerts.list` + `useAlertsStream`
 * are mocked (the bell reuses the shell's query key — no second fetch).
 *
 * W2-T3: the bell is inline in the top bar (no fixed positioning) and gains an
 * "Approvals" section (3 oldest pending, agent name + action) above Alerts,
 * fed by the same `["approvals-hitl", ws]` query the Approvals page uses.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const WS_ID = "11111111-1111-4111-8111-111111111111"

const alertsListMock = vi.fn()
const hitlListMock = vi.fn()
const agentsListMock = vi.fn()
const effectiveActionsMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    me: {
      effectiveActions: (...a: unknown[]) => effectiveActionsMock(...a),
    },
    workspaces: {
      alerts: {
        list: (...a: unknown[]) => alertsListMock(...a),
      },
      hitl: {
        list: (...a: unknown[]) => hitlListMock(...a),
      },
      agents: {
        list: (...a: unknown[]) => agentsListMock(...a),
      },
    },
  },
}))

// The bell subscribes for live cache-bust; the SSE hook is irrelevant to the
// render assertions, so stub it out (no EventSource in jsdom).
const useAlertsStreamMock = vi.fn()
vi.mock("@/hooks/use-alerts-stream", () => ({
  useAlertsStream: (...a: unknown[]) => useAlertsStreamMock(...a),
}))

let mockPathname = `/workspaces/${WS_ID}/alerts`
vi.mock("next/navigation", () => ({
  usePathname: () => mockPathname,
}))

import { NotificationBell } from "../notification-bell"

function wrap(node: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 } },
  })
  return <QueryClientProvider client={qc}>{node}</QueryClientProvider>
}

function alert(id: string, title: string) {
  return {
    alert_id: id,
    ts: new Date().toISOString(),
    alert_type: "policy_deny",
    severity: "critical" as const,
    title,
    detail: {},
    acked: false,
    status: "open" as const,
    incident_root_alert_id: id,
  }
}

function hitl(id: string, agentId: string, action: string, createdAt: string) {
  return {
    request_id: id,
    agent_id: agentId,
    tenant_id: "t1",
    workspace_id: WS_ID,
    project_id: "p1",
    action,
    resource: "res",
    context: {},
    created_at: createdAt,
    status: "pending" as const,
  }
}

beforeEach(() => {
  alertsListMock.mockReset()
  hitlListMock.mockReset()
  agentsListMock.mockReset()
  useAlertsStreamMock.mockReset()
  hitlListMock.mockResolvedValue({ requests: [] })
  agentsListMock.mockResolvedValue({ agents: [], total: 0 })
  effectiveActionsMock.mockReset()
  grantActions(["WorkspaceHitlView"])
  mockPathname = `/workspaces/${WS_ID}/alerts`
})

function grantActions(actions: string[]) {
  effectiveActionsMock.mockResolvedValue({
    tenant_id: "00000000-0000-0000-0000-000000000001",
    actions,
    role: null,
    expires_at: null,
    computed_at: "2026-11-26T00:00:00Z",
  })
}

describe("NotificationBell", () => {
  it("renders the badge from unacked_count", async () => {
    alertsListMock.mockResolvedValue({
      alerts: [alert("a1", "PII exfil blocked")],
      total: 3,
      unacked_count: 3,
    })
    render(wrap(<NotificationBell />))
    const badge = await screen.findByTestId("notification-bell-badge")
    expect(badge).toHaveTextContent("3")
  })

  it("hides the badge when unacked_count is 0", async () => {
    alertsListMock.mockResolvedValue({
      alerts: [],
      total: 0,
      unacked_count: 0,
    })
    render(wrap(<NotificationBell />))
    await screen.findByTestId("notification-bell")
    await waitFor(() =>
      expect(alertsListMock).toHaveBeenCalledWith(WS_ID, { limit: 5 }),
    )
    expect(screen.queryByTestId("notification-bell-badge")).not.toBeInTheDocument()
  })

  it("lists the recent alerts in the dropdown", async () => {
    alertsListMock.mockResolvedValue({
      alerts: [alert("a1", "PII exfil blocked"), alert("a2", "Rate limit tripped")],
      total: 2,
      unacked_count: 2,
    })
    render(wrap(<NotificationBell />))
    fireEvent.click(await screen.findByTestId("notification-bell"))
    const items = await screen.findAllByTestId("notification-item")
    expect(items).toHaveLength(2)
    expect(screen.getByText("PII exfil blocked")).toBeInTheDocument()
    expect(screen.getByText("Rate limit tripped")).toBeInTheDocument()
  })

  it("shows the empty state when there are no alerts", async () => {
    alertsListMock.mockResolvedValue({ alerts: [], total: 0, unacked_count: 0 })
    render(wrap(<NotificationBell />))
    fireEvent.click(await screen.findByTestId("notification-bell"))
    expect(await screen.findByText("No unresolved alerts")).toBeInTheDocument()
    expect(screen.queryByTestId("notification-item")).not.toBeInTheDocument()
  })

  it("does not fetch outside a workspace scope", async () => {
    mockPathname = "/tenant/operators"
    alertsListMock.mockResolvedValue({ alerts: [], total: 0, unacked_count: 0 })
    render(wrap(<NotificationBell />))
    await screen.findByTestId("notification-bell")
    expect(alertsListMock).not.toHaveBeenCalled()
    expect(hitlListMock).not.toHaveBeenCalled()
    expect(screen.queryByTestId("notification-bell-badge")).not.toBeInTheDocument()
  })

  // Regression (upstream-sync console smoke, 26 Nov 2026): the ungated
  // approvals query 403'd for a workspace the operator can see but whose
  // approvals they cannot read, and that shell 403 blanked the page.
  it("does not ask for approvals without WorkspaceHitlView in this workspace", async () => {
    grantActions([])
    alertsListMock.mockResolvedValue({ alerts: [], total: 0, unacked_count: 0 })
    render(wrap(<NotificationBell />))
    await screen.findByTestId("notification-bell")
    await waitFor(() => expect(effectiveActionsMock).toHaveBeenCalled())
    expect(hitlListMock).not.toHaveBeenCalled()
  })

  it("is inline (no fixed positioning) so it cannot overlap page headers", async () => {
    alertsListMock.mockResolvedValue({ alerts: [], total: 0, unacked_count: 0 })
    render(wrap(<NotificationBell />))
    const trigger = await screen.findByTestId("notification-bell")
    expect(trigger.className).not.toMatch(/\bfixed\b/)
  })

  it("lists the 3 oldest pending approvals (agent name + action) above alerts", async () => {
    alertsListMock.mockResolvedValue({ alerts: [alert("a1", "PII exfil blocked")], total: 1, unacked_count: 1 })
    hitlListMock.mockResolvedValue({
      requests: [
        hitl("r4", "ag-4", "tool:shell", "2026-01-04T00:00:00Z"),
        hitl("r1", "ag-1", "tool:shell", "2026-01-01T00:00:00Z"),
        hitl("r3", "ag-3", "tool:shell", "2026-01-03T00:00:00Z"),
        hitl("r2", "ag-2", "tool:shell", "2026-01-02T00:00:00Z"),
        { ...hitl("r0", "ag-0", "tool:shell", "2025-12-01T00:00:00Z"), status: "approved" as const },
      ],
    })
    agentsListMock.mockResolvedValue({
      agents: [{ agent_id: "ag-1", name: "Billing bot" }, { agent_id: "ag-2", name: "Support bot" }],
      total: 2,
    })
    render(wrap(<NotificationBell />))
    fireEvent.click(await screen.findByTestId("notification-bell"))
    const items = await screen.findAllByTestId("notification-approval-item")
    expect(items).toHaveLength(3)
    await waitFor(() => expect(hitlListMock).toHaveBeenCalledWith(WS_ID))
    // Oldest first, decided requests excluded, names resolved when cached.
    expect(await screen.findByText("Billing bot")).toBeInTheDocument()
    expect(screen.getByText("Support bot")).toBeInTheDocument()
    expect(screen.getByText(/Agent ag-3/)).toBeInTheDocument()
    expect(screen.queryByText(/ag-4/)).not.toBeInTheDocument()
    expect(screen.getByTestId("notification-approvals-section")).toHaveTextContent("4 waiting")
    for (const item of items) {
      expect(item).toHaveAttribute("href", `/workspaces/${WS_ID}/approvals`)
    }
    // Approvals section precedes the Alerts section in the dropdown.
    const dropdown = screen.getByTestId("notification-dropdown")
    const approvalsIdx = dropdown.innerHTML.indexOf("notification-approvals-section")
    const alertIdx = dropdown.innerHTML.indexOf("notification-item")
    expect(approvalsIdx).toBeGreaterThan(-1)
    expect(approvalsIdx).toBeLessThan(alertIdx)
  })

  it("closes the dropdown when an approvals row or 'View all approvals' is clicked", async () => {
    alertsListMock.mockResolvedValue({ alerts: [], total: 0, unacked_count: 0 })
    hitlListMock.mockResolvedValue({
      requests: [hitl("r1", "ag-1", "tool:shell", "2026-01-01T00:00:00Z")],
    })
    render(wrap(<NotificationBell />))
    fireEvent.click(await screen.findByTestId("notification-bell"))
    const [row] = await screen.findAllByTestId("notification-approval-item")
    fireEvent.click(row)
    await waitFor(() => expect(screen.queryByTestId("notification-dropdown")).not.toBeInTheDocument())

    fireEvent.click(screen.getByTestId("notification-bell"))
    fireEvent.click(await screen.findByText("View all approvals"))
    await waitFor(() => expect(screen.queryByTestId("notification-dropdown")).not.toBeInTheDocument())
  })

  it("closes the dropdown when an alert row is clicked", async () => {
    alertsListMock.mockResolvedValue({
      alerts: [alert("a1", "PII exfil blocked")],
      total: 1,
      unacked_count: 1,
    })
    render(wrap(<NotificationBell />))
    fireEvent.click(await screen.findByTestId("notification-bell"))
    fireEvent.click(await screen.findByTestId("notification-item"))
    await waitFor(() => expect(screen.queryByTestId("notification-dropdown")).not.toBeInTheDocument())
  })

  it("closes the dropdown when the route changes", async () => {
    alertsListMock.mockResolvedValue({ alerts: [], total: 0, unacked_count: 0 })
    const { rerender } = render(wrap(<NotificationBell />))
    fireEvent.click(await screen.findByTestId("notification-bell"))
    expect(screen.getByTestId("notification-dropdown")).toBeInTheDocument()
    mockPathname = `/workspaces/${WS_ID}/approvals`
    rerender(wrap(<NotificationBell />))
    await waitFor(() => expect(screen.queryByTestId("notification-dropdown")).not.toBeInTheDocument())
  })

  it("stays closed after navigating A→B→A (does not reopen on back-navigation)", async () => {
    alertsListMock.mockResolvedValue({ alerts: [], total: 0, unacked_count: 0 })
    const { rerender } = render(wrap(<NotificationBell />))
    fireEvent.click(await screen.findByTestId("notification-bell"))
    expect(screen.getByTestId("notification-dropdown")).toBeInTheDocument()
    mockPathname = `/workspaces/${WS_ID}/approvals`
    rerender(wrap(<NotificationBell />))
    await waitFor(() => expect(screen.queryByTestId("notification-dropdown")).not.toBeInTheDocument())
    mockPathname = `/workspaces/${WS_ID}/alerts`
    rerender(wrap(<NotificationBell />))
    await act(async () => {})
    expect(screen.queryByTestId("notification-dropdown")).not.toBeInTheDocument()
    expect(screen.getByTestId("notification-bell")).toHaveAttribute("aria-expanded", "false")
    // …and it still opens normally afterwards.
    fireEvent.click(screen.getByTestId("notification-bell"))
    expect(screen.getByTestId("notification-dropdown")).toBeInTheDocument()
  })

  it("uses the status-warn token for the approvals dot (matches the top-bar pill)", async () => {
    alertsListMock.mockResolvedValue({ alerts: [], total: 0, unacked_count: 0 })
    hitlListMock.mockResolvedValue({
      requests: [hitl("r1", "ag-1", "tool:shell", "2026-01-01T00:00:00Z")],
    })
    render(wrap(<NotificationBell />))
    fireEvent.click(await screen.findByTestId("notification-bell"))
    const [row] = await screen.findAllByTestId("notification-approval-item")
    expect(row.querySelector(".bg-status-warn-fg")).not.toBeNull()
    expect(row.querySelector(".bg-amber-400")).toBeNull()
  })

  it("hides the Approvals section when nothing is pending", async () => {
    alertsListMock.mockResolvedValue({ alerts: [], total: 0, unacked_count: 0 })
    render(wrap(<NotificationBell />))
    fireEvent.click(await screen.findByTestId("notification-bell"))
    await screen.findByText("No unresolved alerts")
    expect(screen.queryByTestId("notification-approvals-section")).not.toBeInTheDocument()
  })
})
