/**
 * Issue #27 — workspace Home polish:
 *  - "Pending approvals" / "Open alerts" showed confident zeros while the
 *    only project had those add-ons off. They now read "—" + "… add-on is
 *    off", derived from the projects' effective add-ons.
 *  - "Devices trending worst" led with raw device UUIDs; it now shows the
 *    device hostname (short id fallback).
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import type { EffectiveAddonsResponse, Project, Workspace, WorkspacePosture } from "@/lib/types"

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), prefetch: vi.fn() }),
  usePathname: () => "/workspaces/ws-1",
  useSearchParams: () => new URLSearchParams(),
}))

// The trend card is covered by its own tests; keep Recharts out of jsdom.
vi.mock("@/components/observability/page/observability-page", () => ({
  ObservabilityPage: () => <div data-testid="observability-stub" />,
}))

vi.mock("@/hooks/use-workspace-sparklines-query", () => ({
  useWorkspaceSparklinesQuery: () => ({ data: undefined }),
}))

const listMock = vi.fn()
const postureMock = vi.fn()
const addonsMock = vi.fn()
const devicesMock = vi.fn()
const hitlMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    projects: { list: (...a: unknown[]) => listMock(...a) },
    workspaces: {
      getPosture: (...a: unknown[]) => postureMock(...a),
      hitl: { list: (...a: unknown[]) => hitlMock(...a) },
    },
    events: { list: vi.fn().mockResolvedValue({ events: [], total: 0 }) },
    addons: { getEffective: (...a: unknown[]) => addonsMock(...a) },
    devices: { list: (...a: unknown[]) => devicesMock(...a) },
    policies: { list: vi.fn().mockResolvedValue({ policies: [], total: 0 }) },
    me: {
      home: vi.fn().mockResolvedValue({ landing: { path: "/workspaces" } }),
      effectiveActions: vi.fn().mockResolvedValue({
        tenant_id: "t",
        actions: ["WorkspaceRead"],
        role: null,
        expires_at: null,
        computed_at: "",
      }),
    },
  },
}))

import { WorkspaceOverview, addonOffEverywhere } from "@/components/workspace/workspace-overview"
import { AccessDeniedBoundary } from "@/components/access-denied-boundary"
import { AccessDeniedError } from "@/lib/errors"

function wrap(node: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>)
}

const WORKSPACE: Workspace = {
  workspace_id: "ws-1",
  name: "Default Workspace",
  slug: "default",
  cascade_tenant_admins: false,
  project_count: 1,
  member_count: 2,
  created_at: "2026-01-01T00:00:00Z",
}

const PROJECT: Project = {
  project_id: "p-1",
  workspace_id: "ws-1",
  tenant_id: "t-1",
  name: "Laptops",
  slug: "laptops",
  archetype: "custom" as Project["archetype"],
  kind: "endpoint",
  agent_id: "a-1",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
}

const UUID = "1a3032ba-85c1-4b7e-9d1e-2f0c7a9b1c11"

const POSTURE: WorkspacePosture = {
  stat_band: {
    open_alerts_by_severity: {},
    silent_devices: 0,
    stale_policy_devices: 0,
    audit_anomalies_24h: 0,
  },
  projects: [],
  hot_firings: [],
  devices_health: [
    {
      device_id: UUID,
      project_id: "p-1",
      fleet_id: null,
      deny_rate_24h: 0.5,
      heartbeat_lag_minutes: 0,
      posture_state: "healthy",
      firing_count_24h: 0,
    },
  ],
}

function addons(hitl: boolean, alerts: boolean): EffectiveAddonsResponse {
  const entry = (enabled: boolean) => ({ enabled, source: "catalog" as const, config: {} })
  return {
    addons: {
      "addon.policy.hitl": entry(hitl),
      "addon.detection.alerts": entry(alerts),
    },
  } as EffectiveAddonsResponse
}

beforeEach(() => {
  hitlMock.mockReset()
  hitlMock.mockResolvedValue({ requests: [] })
  listMock.mockReset()
  postureMock.mockReset()
  addonsMock.mockReset()
  devicesMock.mockReset()
  listMock.mockResolvedValue({ projects: [PROJECT], total: 1 })
  postureMock.mockResolvedValue(POSTURE)
  devicesMock.mockResolvedValue({
    devices: [{ device_id: UUID, machine_hostname: "lupid-ep-1" }],
    total: 1,
  })
})

describe("addonOffEverywhere", () => {
  it("is true only when every project is known and has the add-on off", () => {
    const off = addons(false, false)
    const on = addons(true, true)
    expect(addonOffEverywhere(1, [off], "addon.policy.hitl")).toBe(true)
    expect(addonOffEverywhere(2, [off, on], "addon.policy.hitl")).toBe(false)
    // Unknown (loading / failed) → not "off".
    expect(addonOffEverywhere(1, [undefined], "addon.policy.hitl")).toBe(false)
    // Projects past the fan-out cap are unknown → not "off".
    expect(addonOffEverywhere(13, Array(12).fill(off), "addon.policy.hitl")).toBe(false)
    // No projects → nothing to say.
    expect(addonOffEverywhere(0, [], "addon.policy.hitl")).toBe(false)
    // An add-on missing from the effective map counts as off.
    expect(addonOffEverywhere(1, [{ addons: {} } as EffectiveAddonsResponse], "addon.policy.hitl")).toBe(true)
  })
})

describe("WorkspaceOverview — add-on-off tiles (issue #27)", () => {
  it("shows — with 'add-on is off' instead of confident zeros when the add-ons are off", async () => {
    addonsMock.mockResolvedValue(addons(false, false))
    wrap(<WorkspaceOverview workspace={WORKSPACE} />)

    // Re-query each time: the tile's root swaps from a link to a plain box
    // once it learns the add-on is off.
    const approvalsTile = () => screen.getByTestId("workspace-home-kpi-approvals")
    const alertsTile = () => screen.getByTestId("workspace-home-kpi-alerts")
    await waitFor(() => expect(approvalsTile()).toHaveTextContent("Approvals add-on is off"))
    expect(approvalsTile()).toHaveTextContent("—")
    expect(approvalsTile()).not.toHaveTextContent("Nothing waiting on you")
    expect(approvalsTile().tagName).not.toBe("A")
    expect(approvalsTile().closest("a")).toBeNull()

    await waitFor(() => expect(alertsTile()).toHaveTextContent("Alerts add-on is off"))
    expect(alertsTile()).toHaveTextContent("—")
    expect(alertsTile().closest("a")).toBeNull()
  })

  it("keeps the real zero when the add-ons are on", async () => {
    addonsMock.mockResolvedValue(addons(true, true))
    wrap(<WorkspaceOverview workspace={WORKSPACE} />)

    const approvals = await screen.findByTestId("workspace-home-kpi-approvals")
    await waitFor(() => expect(approvals).toHaveTextContent("Nothing waiting on you"))
    expect(approvals).toHaveTextContent("0")
    expect(approvals).not.toHaveTextContent("add-on is off")
    const alerts = screen.getByTestId("workspace-home-kpi-alerts")
    await waitFor(() => expect(alerts).toHaveTextContent("Critical and warning"))
    expect(alerts).not.toHaveTextContent("add-on is off")
  })

  it("does not claim 'off' while the project add-ons are unknown", async () => {
    addonsMock.mockRejectedValue(new Error("500"))
    wrap(<WorkspaceOverview workspace={WORKSPACE} />)

    const approvals = await screen.findByTestId("workspace-home-kpi-approvals")
    await waitFor(() => expect(approvals).toHaveTextContent("Nothing waiting on you"))
    expect(approvals).not.toHaveTextContent("add-on is off")
  })
})

describe("WorkspaceOverview — devices trending worst (issue #27)", () => {
  it("names devices by hostname, not raw UUID", async () => {
    addonsMock.mockResolvedValue(addons(true, true))
    wrap(<WorkspaceOverview workspace={WORKSPACE} />)

    const list = await screen.findByTestId("workspace-home-attention-list")
    await waitFor(() =>
      expect(within(list).getByTestId(`worst-devices-list-name-${UUID}`)).toHaveTextContent(
        "lupid-ep-1",
      ),
    )
    expect(within(list).queryByText(UUID)).toBeNull()
    expect(within(list).getByTestId(`worst-devices-list-reason-${UUID}`)).toHaveTextContent(
      "Blocked",
    )
  })
})

// Regression (upstream-sync console smoke, 26 Nov 2026): an operator who can
// open a workspace but not read its approvals got the full-page access-denied
// panel instead of the workspace home. The tile already renders the error.
describe("WorkspaceOverview — an approvals 403 stays in its tile (R18)", () => {
  it("keeps the home and marks only the approvals tile unavailable", async () => {
    addonsMock.mockResolvedValue(addons(true, true))
    hitlMock.mockRejectedValue(new AccessDeniedError("permission denied"))
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
    render(
      <QueryClientProvider client={qc}>
        <AccessDeniedBoundary>
          <WorkspaceOverview workspace={WORKSPACE} />
        </AccessDeniedBoundary>
      </QueryClientProvider>,
    )

    const approvals = await screen.findByTestId("workspace-home-kpi-approvals")
    await waitFor(() => expect(hitlMock).toHaveBeenCalled())
    await waitFor(() => expect(approvals).not.toHaveTextContent("Nothing waiting on you"))
    expect(screen.queryByText(/access denied/i)).toBeNull()
    expect(screen.getByTestId("workspace-home-kpi-alerts")).toBeInTheDocument()
  })
})
