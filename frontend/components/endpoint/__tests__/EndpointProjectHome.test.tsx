/**
 * Endpoint project home (W3-T3).
 *
 *  - H-1: Posture + Observed commands render ABOVE the interception-health
 *    card and the recent-conversations list.
 *  - The first viewport carries four KPIs (devices, blocked, approvals,
 *    alerts) backed by real queries; a turned-off add-on renders a disabled
 *    tile that says how to enable it, never a silent 0.
 *  - Suspend is reachable only from the header's ⋯ menu and asks first
 *    (ConfirmActionDialog) before the W1-T8 mutation runs.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { Device, EffectiveAddonsResponse, Project } from "@/lib/types"

const agentGetMock = vi.fn()
const devicesListMock = vi.fn()
const timelineMock = vi.fn()
const suspendMutateAsync = vi.fn()
const activateMutate = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    agents: { get: (...a: unknown[]) => agentGetMock(...a) },
    devices: { list: (...a: unknown[]) => devicesListMock(...a) },
    audit: { timeline: (...a: unknown[]) => timelineMock(...a) },
  },
}))
vi.mock("@/hooks/use-agent-actions", () => ({
  useAgentActions: () => ({
    suspend: { mutateAsync: suspendMutateAsync, isPending: false },
    activate: { mutate: activateMutate, isPending: false },
  }),
}))
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({ actions: new Set(["ProjectSettingsWrite"]) }),
}))
interface BadgeFlags {
  approvals: boolean
  alerts: boolean
}
const badgeState = vi.hoisted(() => ({
  known: { approvals: true, alerts: true } as BadgeFlags,
  countsLoading: { approvals: false, alerts: false } as BadgeFlags,
  denied: { approvals: false, alerts: false } as BadgeFlags,
}))
vi.mock("@/hooks/use-project-badges-query", () => ({
  useProjectBadgesQuery: () => ({
    isLoading: false,
    // Zero-filled, as the real hook does whenever a count is not known.
    data: {
      approvalsPending: badgeState.known.approvals ? 2 : 0,
      approvalsOverdue: false,
      alertsUnacked: badgeState.known.alerts ? 5 : 0,
      silentDevices: 1,
      revisionsPending: 0,
      byKey: {},
    },
    known: badgeState.known,
    countsLoading: badgeState.countsLoading,
    denied: badgeState.denied,
  }),
}))
vi.mock("@/components/endpoint/shell/endpoint-commands-section", () => ({
  EndpointCommandsSection: () => <div data-testid="mock-commands-section" />,
}))
vi.mock("@/components/endpoint-coverage-panel", () => ({
  EndpointCoveragePanel: (props: Record<string, unknown>) => {
    coveragePanelProps(props)
    return <div data-testid="mock-coverage-panel" className={String(props.className ?? "")} />
  },
}))
vi.mock("@/components/endpoint-conversations-timeline", () => ({
  EndpointConversationsTimeline: () => <div data-testid="mock-conversations" />,
}))
const decisionsChartProps = vi.fn()
vi.mock("@/components/endpoint/endpoint-decisions-chart", () => ({
  EndpointDecisionsChart: (props: Record<string, unknown>) => {
    decisionsChartProps(props)
    return <div data-testid="mock-decisions-chart" className={String(props.className ?? "")} />
  },
}))
const coveragePanelProps = vi.fn()
vi.mock("@/components/dashboard/inline-hitl-queue", () => ({
  InlineHitlQueue: () => <div data-testid="mock-hitl-queue" />,
}))
vi.mock("@/components/enroll-device-sheet", () => ({
  EnrollDeviceSheet: () => null,
}))
vi.mock("@/components/action-gate", () => ({
  ActionGate: ({ children }: { children: ReactNode }) => <>{children}</>,
}))

import {
  EndpointProjectHome,
  deviceHealthCaption,
  deviceHealthIntent,
  summarizeDeviceHealth,
  unknownCountCaption,
  type DeviceHealth,
} from "../EndpointProjectHome"

function healthOf(overrides: Partial<DeviceHealth>): DeviceHealth {
  return { total: 0, healthy: 0, silent: 0, offline: 0, stale: 0, drift: 0, ...overrides }
}

const PROJECT: Project = {
  project_id: "p1",
  workspace_id: "w1",
  tenant_id: "t1",
  name: "SRE Agent",
  slug: "sre-agent",
  archetype: "general" as Project["archetype"],
  agent_id: "a1",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  kind: "endpoint",
}

const ADDONS_ALL_ON: EffectiveAddonsResponse = {
  addons: {
    "addon.policy.hitl": { enabled: true, source: "project", config: {} },
    "addon.detection.alerts": { enabled: true, source: "project", config: {} },
  },
} as unknown as EffectiveAddonsResponse

const ADDONS: EffectiveAddonsResponse = {
  addons: {
    "addon.policy.hitl": { enabled: true, source: "project", config: {} },
    "addon.detection.alerts": { enabled: false, source: "catalog", config: {} },
  },
} as unknown as EffectiveAddonsResponse

function device(overrides: Partial<Device>): Device {
  return {
    device_id: "d",
    machine_hostname: "host",
    platform: "linux",
    installed_agents: [],
    status: "active",
    enrolled_at: "2026-01-01T00:00:00Z",
    last_heartbeat_at: new Date().toISOString(),
    policy_version: "9",
    ...overrides,
  }
}

function wrap(node: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>)
}

beforeEach(() => {
  vi.clearAllMocks()
  badgeState.known = { approvals: true, alerts: true }
  badgeState.countsLoading = { approvals: false, alerts: false }
  badgeState.denied = { approvals: false, alerts: false }
  agentGetMock.mockResolvedValue({
    agent_id: "a1",
    name: "sre-agent",
    status: "active",
    framework: "langchain",
  })
  devicesListMock.mockResolvedValue({
    devices: [
      device({ device_id: "d1" }),
      device({
        device_id: "d2",
        last_heartbeat_at: new Date(Date.now() - 3 * 60 * 60 * 1000).toISOString(),
      }),
    ],
    total: 2,
  })
  timelineMock.mockImplementation((_ws: string, _p: string, params: { to?: string }) =>
    Promise.resolve({ total_denies: params?.to ? 1 : 3 }),
  )
  suspendMutateAsync.mockResolvedValue({})
})

describe("EndpointProjectHome — layout order (H-1)", () => {
  it("renders Posture + Observed commands before the interception card and conversations", () => {
    wrap(<EndpointProjectHome project={PROJECT} workspaceId="w1" effectiveAddons={ADDONS} />)
    const section = screen.getByTestId("project-home-sre-agent")
    const html = section.innerHTML
    const commandsIdx = html.indexOf("mock-commands-section")
    const coverageIdx = html.indexOf("mock-coverage-panel")
    const conversationsIdx = html.indexOf("mock-conversations")
    expect(commandsIdx).toBeGreaterThan(-1)
    expect(coverageIdx).toBeGreaterThan(-1)
    expect(conversationsIdx).toBeGreaterThan(-1)
    expect(commandsIdx).toBeLessThan(coverageIdx)
    expect(commandsIdx).toBeLessThan(conversationsIdx)
  })
})

describe("EndpointProjectHome — signal column (#27)", () => {
  it("keeps the chart and the interception card at full height (shrink-0) so the tiles aren't clipped", () => {
    wrap(<EndpointProjectHome project={PROJECT} workspaceId="w1" effectiveAddons={ADDONS} />)
    const column = screen.getByTestId("endpoint-home-signal-column")
    expect(column).toHaveClass("flex", "flex-col")
    const children = Array.from(column.children)
    expect(children.map((c) => c.getAttribute("data-testid"))).toEqual([
      "mock-decisions-chart",
      "mock-coverage-panel",
    ])
    for (const c of children) expect(c).toHaveClass("shrink-0")
  })

  it("charts every device in the project rather than following one agent", () => {
    wrap(<EndpointProjectHome project={PROJECT} workspaceId="w1" effectiveAddons={ADDONS} />)
    expect(decisionsChartProps).toHaveBeenCalled()
    const props = decisionsChartProps.mock.calls.at(-1)?.[0] as Record<string, unknown>
    expect(props).toMatchObject({ wsId: "w1", projectId: "p1" })
    expect(props).not.toHaveProperty("agentId")
    expect(screen.queryByTestId("mock-allow-deny-chart")).toBeNull()
  })
})

describe("EndpointProjectHome — header", () => {
  it("uses PageHeader with the plane icon, name, kind badge and archetype; no slug eyebrow", () => {
    wrap(<EndpointProjectHome project={PROJECT} workspaceId="w1" effectiveAddons={ADDONS} />)
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("SRE Agent")
    expect(screen.getByTestId("project-name")).toHaveTextContent("SRE Agent")
    expect(screen.getByTestId("endpoint-project-kind-badge")).toHaveTextContent("Endpoint")
    expect(screen.getByTestId("project-archetype")).toHaveTextContent("general")
    expect(screen.queryByTestId("project-header-eyebrow")).toBeNull()
    expect(screen.getByTestId("project-home-sre-agent")).not.toHaveTextContent("sre-agent")
    expect(screen.getByTestId("endpoint-project-enrol-cta")).toBeInTheDocument()
    expect(screen.getByTestId("project-header-configure")).toHaveAttribute(
      "href",
      "/workspaces/w1/projects/p1/settings",
    )
  })

  it("offers Suspend only in the ⋯ menu, and only runs the mutation after confirmation", async () => {
    wrap(<EndpointProjectHome project={PROJECT} workspaceId="w1" effectiveAddons={ADDONS} />)
    // Nothing at header weight.
    expect(screen.queryByTestId("project-header-suspend")).toBeNull()
    const overflow = await screen.findByTestId("project-header-overflow")
    fireEvent.click(overflow)
    const item = await screen.findByTestId("project-header-suspend")
    expect(item).toHaveTextContent("Suspend")
    fireEvent.click(item)
    expect(suspendMutateAsync).not.toHaveBeenCalled()

    const dialog = await screen.findByTestId("project-suspend-dialog")
    expect(dialog).toHaveTextContent("Suspend sre-agent?")
    expect(dialog).toHaveTextContent("Enrolled devices are not affected")
    fireEvent.click(screen.getByTestId("project-suspend-dialog-confirm"))
    await waitFor(() => expect(suspendMutateAsync).toHaveBeenCalledTimes(1))
  })

  it("offers Resume while the agent is suspended and shows the halted state", async () => {
    agentGetMock.mockResolvedValue({
      agent_id: "a1",
      name: "sre-agent",
      status: "suspended",
      framework: "langchain",
    })
    wrap(<EndpointProjectHome project={PROJECT} workspaceId="w1" effectiveAddons={ADDONS} />)
    expect(await screen.findByTestId("project-agent-status")).toHaveTextContent("Suspended")
    expect(screen.getByTestId("project-suspended-line")).toBeInTheDocument()
    fireEvent.click(screen.getByTestId("project-header-overflow"))
    fireEvent.click(await screen.findByTestId("project-header-resume"))
    expect(activateMutate).toHaveBeenCalledTimes(1)
    expect(screen.queryByTestId("project-header-suspend")).toBeNull()
  })
})

describe("EndpointProjectHome — KPIs", () => {
  it("shows four tiles backed by the devices, timeline and badge queries", async () => {
    wrap(<EndpointProjectHome project={PROJECT} workspaceId="w1" effectiveAddons={ADDONS} />)
    const grid = screen.getByTestId("endpoint-kpis")
    expect(grid.children).toHaveLength(4)
    expect(
      Array.from(grid.children).map((c) => c.getAttribute("data-testid")),
    ).toEqual([
      "endpoint-kpi-devices",
      "endpoint-kpi-blocked",
      "endpoint-kpi-approvals",
      "endpoint-kpi-alerts",
    ])

    const devices = screen.getByTestId("endpoint-kpi-devices")
    await waitFor(() => expect(devices).toHaveTextContent("1 / 2"))
    expect(devices).toHaveAttribute("data-intent", "warn")
    expect(devices).toHaveTextContent("1 silent")
    expect(devices).toHaveAttribute("href", "/workspaces/w1/projects/p1/devices")
    expect(devicesListMock).toHaveBeenCalledWith({ workspace_id: "w1", project_id: "p1" })

    const blocked = screen.getByTestId("endpoint-kpi-blocked")
    await waitFor(() => expect(blocked).toHaveTextContent("3"))
    expect(blocked).toHaveAttribute("data-intent", "danger")
    expect(blocked).toHaveTextContent("+2 vs previous 24h")
    expect(blocked).toHaveAttribute("href", "/workspaces/w1/projects/p1/audit?outcome=denied")

    const approvals = screen.getByTestId("endpoint-kpi-approvals")
    expect(approvals).toHaveTextContent("2")
    expect(approvals).toHaveAttribute("data-intent", "warn")
    expect(approvals).toHaveAttribute("href", "/workspaces/w1/projects/p1/hitl")
  })

  it("renders a disabled Open-alerts tile with the enable path when the add-on is off", () => {
    wrap(<EndpointProjectHome project={PROJECT} workspaceId="w1" effectiveAddons={ADDONS} />)
    const alerts = screen.getByTestId("endpoint-kpi-alerts")
    expect(alerts.tagName).toBe("DIV")
    expect(alerts).toHaveTextContent("—")
    expect(alerts).toHaveTextContent("Alerts add-on is off")
    expect(alerts.querySelector("a")).toHaveAttribute(
      "href",
      "/workspaces/w1/projects/p1/integrations",
    )
    expect(screen.getByTestId("mock-decisions-chart")).toBeInTheDocument()
    expect(screen.getByTestId("mock-hitl-queue")).toBeInTheDocument()
    // §2 Principle 2: no alpha on text — the disabled state must not be
    // expressed via opacity (the 12px caption + link would drop below AA).
    expect(alerts.className).not.toMatch(/opacity/)
    expect(alerts.className).toContain("border-dashed")
  })

  it("names a policy-out-of-date device in the caption instead of claiming all report", async () => {
    const now = Date.now()
    devicesListMock.mockResolvedValue({
      devices: [
        device({ device_id: "a", last_heartbeat_at: new Date(now).toISOString() }),
        device({
          device_id: "b",
          last_heartbeat_at: new Date(now).toISOString(),
          policy_version: "",
          policy_applied_at: new Date(now - 48 * 60 * 60 * 1000).toISOString(),
        }),
      ],
    })
    wrap(<EndpointProjectHome project={PROJECT} workspaceId="w1" effectiveAddons={ADDONS} />)
    const devices = screen.getByTestId("endpoint-kpi-devices")
    await waitFor(() => expect(devices).toHaveTextContent("1 / 2"))
    expect(devices).toHaveAttribute("data-intent", "warn")
    expect(devices).toHaveTextContent("1 policy out of date")
    expect(devices).not.toHaveTextContent("All devices reporting")
  })
})

describe("EndpointProjectHome — approvals / alerts never show a confident 0 (FR-T5)", () => {
  it("shows the real counts when they are known", () => {
    wrap(<EndpointProjectHome project={PROJECT} workspaceId="w1" effectiveAddons={ADDONS_ALL_ON} />)
    const alerts = screen.getByTestId("endpoint-kpi-alerts")
    expect(alerts).toHaveTextContent("5")
    expect(alerts).toHaveAttribute("data-intent", "danger")
    expect(alerts).toHaveAttribute("href", "/workspaces/w1/projects/p1/alerts?status=open")
    expect(screen.getByTestId("endpoint-kpi-approvals")).toHaveTextContent("2")
  })

  it("shows a skeleton, not 0, while RBAC actions / counts are still resolving", () => {
    badgeState.known = { approvals: false, alerts: false }
    badgeState.countsLoading = { approvals: true, alerts: true }
    wrap(<EndpointProjectHome project={PROJECT} workspaceId="w1" effectiveAddons={ADDONS_ALL_ON} />)
    for (const id of ["endpoint-kpi-approvals", "endpoint-kpi-alerts"]) {
      const tile = screen.getByTestId(id)
      expect(tile).toHaveAttribute("aria-busy", "true")
      expect(tile).not.toHaveTextContent(/\b0\b/)
    }
  })

  it("an operator without the view actions sees what is missing, not 0", () => {
    badgeState.known = { approvals: false, alerts: false }
    badgeState.denied = { approvals: true, alerts: true }
    wrap(<EndpointProjectHome project={PROJECT} workspaceId="w1" effectiveAddons={ADDONS_ALL_ON} />)
    const approvals = screen.getByTestId("endpoint-kpi-approvals")
    expect(approvals).toHaveTextContent("—")
    expect(approvals).not.toHaveTextContent(/\b0\b/)
    expect(approvals).toHaveTextContent("You can't view approvals here · ask a project admin")
    expect(approvals).toHaveAttribute("data-intent", "neutral")
    expect(approvals.tagName).toBe("DIV")
    const alerts = screen.getByTestId("endpoint-kpi-alerts")
    expect(alerts).toHaveTextContent("—")
    expect(alerts).toHaveTextContent("You can't view alerts here · ask a project admin")
    expect(alerts.tagName).toBe("DIV")
  })

  it("a failed approvals or alerts fetch reads Unavailable, not 0", () => {
    badgeState.known = { approvals: false, alerts: false }
    wrap(<EndpointProjectHome project={PROJECT} workspaceId="w1" effectiveAddons={ADDONS_ALL_ON} />)
    for (const id of ["endpoint-kpi-approvals", "endpoint-kpi-alerts"]) {
      const tile = screen.getByTestId(id)
      expect(tile).toHaveTextContent("—")
      expect(tile).toHaveTextContent("Unavailable")
      expect(tile).not.toHaveTextContent(/\b0\b/)
    }
    // Still links to the destination, which shows the error and a retry.
    expect(screen.getByTestId("endpoint-kpi-approvals")).toHaveAttribute(
      "href",
      "/workspaces/w1/projects/p1/hitl",
    )
  })

  it("unknownCountCaption", () => {
    expect(unknownCountCaption(true, false, "alerts")).toBeUndefined()
    expect(unknownCountCaption(false, false, "alerts")).toBe("Unavailable")
    expect(unknownCountCaption(false, true, "approvals")).toBe(
      "You can't view approvals here · ask a project admin",
    )
  })
})

describe("device health helpers", () => {
  it("summarises healthy / silent / offline and colours the tile", () => {
    const now = new Date("2026-01-10T12:00:00Z")
    const h = summarizeDeviceHealth(
      [
        device({ device_id: "a", last_heartbeat_at: now.toISOString() }),
        device({ device_id: "b", last_heartbeat_at: new Date(now.getTime() - 60 * 60 * 1000).toISOString() }),
        device({ device_id: "c", last_heartbeat_at: null }),
      ],
      now,
    )
    expect(h.total).toBe(3)
    expect(h.healthy).toBe(1)
    expect(h.silent + h.offline).toBe(2)
    expect(deviceHealthIntent(h)).toBe("warn")
    expect(deviceHealthIntent(healthOf({ total: 0 }))).toBe("neutral")
    expect(deviceHealthIntent(healthOf({ total: 2, healthy: 2 }))).toBe("ok")
    expect(deviceHealthIntent(healthOf({ total: 2, silent: 1, offline: 1 }))).toBe("danger")
  })

  it("counts stale (policy out of date) devices as unhealthy", () => {
    const now = new Date("2026-01-10T12:00:00Z")
    const h = summarizeDeviceHealth(
      [
        device({ device_id: "a", last_heartbeat_at: now.toISOString() }),
        device({
          device_id: "b",
          last_heartbeat_at: now.toISOString(),
          policy_version: "",
          policy_applied_at: new Date(now.getTime() - 48 * 60 * 60 * 1000).toISOString(),
        }),
      ],
      now,
    )
    expect(h).toEqual(healthOf({ total: 2, healthy: 1, stale: 1 }))
    expect(deviceHealthIntent(h)).toBe("warn")
  })

  it("builds the caption from every non-healthy state using §4 glossary terms", () => {
    expect(deviceHealthCaption(healthOf({ total: 0 }))).toBe("No devices enrolled yet")
    expect(deviceHealthCaption(healthOf({ total: 2, healthy: 2 }))).toBe("All devices reporting")
    expect(deviceHealthCaption(healthOf({ total: 2, healthy: 1, stale: 1 }))).toBe(
      "1 policy out of date",
    )
    expect(deviceHealthCaption(healthOf({ total: 3, healthy: 1, drift: 1, stale: 1 }))).toBe(
      "1 policy out of date · 1 outdated engine",
    )
    expect(
      deviceHealthCaption(healthOf({ total: 5, healthy: 1, silent: 1, offline: 1, stale: 1, drift: 1 })),
    ).toBe("1 silent · 1 offline · 1 policy out of date · 1 outdated engine")
  })
})
