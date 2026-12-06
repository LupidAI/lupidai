/**
 * W6-T1 — tenant KPI row: Workspaces · Agents · Open alerts · Pending
 * approvals · Risk. Skeletons while loading (never "…"), "—" + "Unavailable"
 * when a source fails, neutral zeros, and alert/approval totals summed from
 * the per-workspace caches the Workspaces card fills (no extra fetches).
 */
import { render, screen, waitFor, within } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { RiskResponse, TenantQuota, Workspace } from "@/lib/types"

const quotaGet = vi.fn()
const riskTenant = vi.fn()
const alertsList = vi.fn()
const hitlList = vi.fn()
const fleetHealth = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    tenantQuota: { get: () => quotaGet() },
    observability: { risk: { tenant: () => riskTenant() } },
    agents: { engineFleetHealth: () => fleetHealth() },
    workspaces: {
      alerts: { list: (...a: unknown[]) => alertsList(...a) },
      hitl: { list: (...a: unknown[]) => hitlList(...a) },
    },
  },
}))

vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={typeof href === "string" ? href : "#"} {...rest}>
      {children}
    </a>
  ),
}))

import {
  RISK_BASIS_CAPTION,
  riskTileView,
  TenantStatStrip,
} from "@/components/tenant/tenant-stat-strip"
import {
  useWorkspaceSparklinesQuery,
  type WorkspaceSparklines,
} from "@/hooks/use-workspace-sparklines-query"

function ws(id: string, opts: Partial<Workspace> = {}): Workspace {
  return {
    workspace_id: id,
    name: `ws ${id}`,
    slug: id,
    project_count: 2,
    member_count: 3,
    ...opts,
  } as Workspace
}

const QUOTA: TenantQuota = {
  tenant_id: "t1",
  tier: "team",
  effective_limits: { max_agents: 10, max_operators: null, max_api_keys: null, max_mcp_servers: null },
  usage: { agents: 4, operators: 1, api_keys: 0, mcp_servers: 0 },
}

function risk(band: RiskResponse["self"]["band"]): RiskResponse {
  return {
    self: {
      band,
      band_changed_at: null,
      sparkline_24h: [],
      breakdown: {
        shield: { band: "ok", counts: {} },
        alerts: { band: "ok", counts: {} },
        anomaly: { band: "ok", counts: {} },
        hitl: { band: "ok", counts: {} },
      },
    },
    children: [],
  }
}

const FLEET_OK = { total: 2, in_sync: 2, pending: 0, stale: 0, drifted: 0, never_heartbeated: 0 }

function makeClient() {
  return new QueryClient({ defaultOptions: { queries: { retry: false } } })
}

function renderStrip(
  workspaces: Workspace[],
  opts: { isLoading?: boolean; qc?: QueryClient } = {},
) {
  const qc = opts.qc ?? makeClient()
  render(
    <QueryClientProvider client={qc}>
      <TenantStatStrip workspaces={workspaces} isLoading={opts.isLoading} />
    </QueryClientProvider>,
  )
  return qc
}

describe("TenantStatStrip", () => {
  beforeEach(() => {
    quotaGet.mockReset().mockResolvedValue(QUOTA)
    riskTenant.mockReset().mockResolvedValue(risk("ok"))
    fleetHealth.mockReset().mockResolvedValue(FLEET_OK)
    alertsList.mockReset()
    hitlList.mockReset()
  })

  it("renders the five KPIs in order", async () => {
    renderStrip([ws("w1")])
    const grid = screen.getByTestId("tenant-kpis")
    const labels = Array.from(grid.children).map((c) => c.getAttribute("data-testid"))
    expect(labels).toEqual([
      "stat-card-tenant-stat-workspaces",
      "tenant-stat-agents",
      "tenant-stat-open-alerts",
      "tenant-stat-pending-approvals",
      "tenant-risk",
    ])
  })

  it("shows skeletons — not '…' placeholders — while loading", () => {
    quotaGet.mockReturnValue(new Promise(() => {}))
    riskTenant.mockReturnValue(new Promise(() => {}))
    renderStrip([], { isLoading: true })
    expect(screen.getByTestId("stat-card-tenant-stat-workspaces-skeleton")).toBeInTheDocument()
    expect(screen.getByTestId("tenant-stat-agents-skeleton")).toBeInTheDocument()
    expect(screen.getByTestId("tenant-risk-skeleton")).toBeInTheDocument()
    expect(screen.getByTestId("tenant-kpis")).not.toHaveTextContent("…")
    expect(screen.getByTestId("tenant-kpis")).not.toHaveTextContent("•••")
  })

  it("keeps project and member totals (and their test-ids) on the Workspaces tile", () => {
    renderStrip([ws("w1"), ws("w2", { project_count: 1, member_count: 1 })])
    const tile = screen.getByTestId("stat-card-tenant-stat-workspaces")
    expect(tile).toHaveTextContent("2")
    expect(within(tile).getByTestId("stat-card-tenant-stat-projects")).toHaveTextContent("3 projects")
    expect(within(tile).getByTestId("stat-card-tenant-stat-members")).toHaveTextContent("4 members")
  })

  it("uses singular nouns for a count of 1", () => {
    renderStrip([ws("w1", { project_count: 1, member_count: 1 })])
    expect(screen.getByTestId("stat-card-tenant-stat-projects")).toHaveTextContent(/^1 project$/)
    expect(screen.getByTestId("stat-card-tenant-stat-members")).toHaveTextContent(/^1 member$/)
  })

  it("shows the agent count against the plan limit", async () => {
    renderStrip([ws("w1")])
    const tile = screen.getByTestId("tenant-stat-agents")
    await waitFor(() => expect(tile).toHaveTextContent("4"))
    expect(tile).toHaveTextContent("4 of 10 on your plan")
  })

  it("shows '—' and Unavailable (never 0) when the quota can't be read", async () => {
    quotaGet.mockRejectedValue(new Error("403"))
    renderStrip([ws("w1")])
    const tile = screen.getByTestId("tenant-stat-agents")
    await waitFor(() => expect(tile).toHaveTextContent("Unavailable"))
    expect(tile).toHaveTextContent("—")
  })

  // #27 — "Healthy" in green clashed with a never-connected enforcement point
  // in Needs attention and with denied decisions in the trend.
  it("says what the risk band is based on, including that denials don't count", async () => {
    renderStrip([ws("w1")])
    const tile = screen.getByTestId("tenant-risk")
    await waitFor(() => expect(tile).toHaveTextContent("Healthy"))
    expect(tile).toHaveTextContent(RISK_BASIS_CAPTION)
    expect(RISK_BASIS_CAPTION).toMatch(/denied requests don't count/i)
    expect(tile.querySelector('[data-slot="stat-value"]')).toHaveAttribute("data-intent", "ok")
  })

  it("never shows a green Healthy while an enforcement point never connected", async () => {
    fleetHealth.mockResolvedValue({ ...FLEET_OK, total: 3, never_heartbeated: 1 })
    renderStrip([ws("w1")])
    const tile = screen.getByTestId("tenant-risk")
    await waitFor(() => expect(tile).toHaveTextContent("Attention"))
    expect(tile).not.toHaveTextContent("Healthy")
    expect(tile).toHaveTextContent("1 enforcement point never connected")
    expect(tile.querySelector('[data-slot="stat-value"]')).toHaveAttribute("data-intent", "warn")
  })

  it("keeps the band when the fleet read fails", async () => {
    fleetHealth.mockRejectedValue(new Error("boom"))
    renderStrip([ws("w1")])
    const tile = screen.getByTestId("tenant-risk")
    await waitFor(() => expect(tile).toHaveTextContent("Healthy"))
    expect(tile.querySelector('[data-slot="stat-value"]')).toHaveAttribute("data-intent", "ok")
  })

  it("colours the risk tile by band", async () => {
    riskTenant.mockResolvedValue(risk("high"))
    renderStrip([ws("w1")])
    const tile = screen.getByTestId("tenant-risk")
    await waitFor(() => expect(tile).toHaveTextContent("High"))
    expect(tile.querySelector('[data-slot="stat-value"]')).toHaveAttribute("data-intent", "danger")
  })

  it("sums alerts/approvals from the workspace caches and keeps zeros neutral", async () => {
    const qc = makeClient()
    const allow = { tenant_id: "t1", actions: ["WorkspaceAlertsView", "WorkspaceHitlView"], role: null, expires_at: null, computed_at: "x" }
    qc.setQueryData(["me", "effective-actions", "workspace", "w1"], allow)
    qc.setQueryData(["me", "effective-actions", "workspace", "w2"], allow)
    qc.setQueryData(["workspace-sparklines", "w1"], {
      alerts7d: [{ d: "a", n: 2 }, { d: "b", n: 1 }],
      hitl7d: [{ d: "a", n: 0 }],
      openAlerts: 3,
    })
    qc.setQueryData(["workspace-sparklines", "w2"], {
      alerts7d: [{ d: "a", n: 4 }],
      hitl7d: [{ d: "a", n: 0 }],
      openAlerts: 4,
    })
    renderStrip([ws("w1"), ws("w2")], { qc })

    const alerts = screen.getByTestId("tenant-stat-open-alerts")
    expect(alerts).toHaveTextContent("7")
    expect(alerts.querySelector('[data-slot="stat-value"]')).toHaveAttribute("data-intent", "danger")
    expect(alerts).toHaveTextContent("Open now · 2 workspaces")

    const approvalsCaption = screen.getByTestId("tenant-stat-pending-approvals")
    expect(approvalsCaption).toHaveTextContent("Last 7 days · 2 workspaces")

    const approvals = screen.getByTestId("tenant-stat-pending-approvals")
    expect(approvals).toHaveTextContent("0")
    expect(approvals.querySelector('[data-slot="stat-value"]')).toHaveAttribute("data-intent", "neutral")

    // Observing only: nothing was fetched for the tiles.
    expect(alertsList).not.toHaveBeenCalled()
    expect(hitlList).not.toHaveBeenCalled()
  })

  it("excludes workspaces the operator can't read, and says so", () => {
    const qc = makeClient()
    qc.setQueryData(["me", "effective-actions", "workspace", "w1"], {
      tenant_id: "t1", actions: ["WorkspaceAlertsView"], role: null, expires_at: null, computed_at: "x",
    })
    qc.setQueryData(["me", "effective-actions", "workspace", "w2"], {
      tenant_id: "t1", actions: [], role: null, expires_at: null, computed_at: "x",
    })
    qc.setQueryData(["workspace-sparklines", "w1"], {
      alerts7d: [{ d: "a", n: 3 }],
      hitl7d: [{ d: "a", n: 1 }],
      openAlerts: 3,
    })
    renderStrip([ws("w1"), ws("w2")], { qc })

    const alerts = screen.getByTestId("tenant-stat-open-alerts")
    expect(alerts).toHaveTextContent("3")
    expect(alerts).toHaveTextContent("1 of 2 workspaces")
  })

  it("tracks readability per tile: approvals-only access never shows a confident 0 alerts", () => {
    const qc = makeClient()
    qc.setQueryData(["me", "effective-actions", "workspace", "w1"], {
      tenant_id: "t1", actions: ["WorkspaceHitlView"], role: null, expires_at: null, computed_at: "x",
    })
    // The sparklines hook turns the alerts 403 into [].
    qc.setQueryData(["workspace-sparklines", "w1"], { alerts7d: [], hitl7d: [{ d: "a", n: 2 }], openAlerts: 0 })
    renderStrip([ws("w1")], { qc })

    const alerts = screen.getByTestId("tenant-stat-open-alerts")
    expect(alerts).toHaveTextContent("—")
    expect(alerts).not.toHaveTextContent("0")
    expect(alerts).toHaveTextContent("You can't see alerts in any workspace")

    const approvals = screen.getByTestId("tenant-stat-pending-approvals")
    expect(approvals).toHaveTextContent("2")
    expect(approvals).toHaveTextContent("Last 7 days")
  })

  it("tracks readability per tile: alerts-only access never shows a confident 0 approvals", () => {
    const qc = makeClient()
    const alertsOnly = { tenant_id: "t1", actions: ["WorkspaceAlertsView"], role: null, expires_at: null, computed_at: "x" }
    const both = { ...alertsOnly, actions: ["WorkspaceAlertsView", "WorkspaceHitlView"] }
    qc.setQueryData(["me", "effective-actions", "workspace", "w1"], alertsOnly)
    qc.setQueryData(["me", "effective-actions", "workspace", "w2"], both)
    qc.setQueryData(["workspace-sparklines", "w1"], { alerts7d: [{ d: "a", n: 1 }], hitl7d: [], openAlerts: 1 })
    qc.setQueryData(["workspace-sparklines", "w2"], { alerts7d: [{ d: "a", n: 2 }], hitl7d: [{ d: "a", n: 1 }], openAlerts: 2 })
    renderStrip([ws("w1"), ws("w2")], { qc })

    const alerts = screen.getByTestId("tenant-stat-open-alerts")
    expect(alerts).toHaveTextContent("3")
    expect(alerts).toHaveTextContent("Open now · 2 workspaces")

    const approvals = screen.getByTestId("tenant-stat-pending-approvals")
    expect(approvals).toHaveTextContent("1")
    expect(approvals).toHaveTextContent("1 of 2 workspaces")
  })

  it("shows '—' when no workspace's alerts are readable", () => {
    const qc = makeClient()
    qc.setQueryData(["me", "effective-actions", "workspace", "w1"], {
      tenant_id: "t1", actions: [], role: null, expires_at: null, computed_at: "x",
    })
    renderStrip([ws("w1")], { qc })
    const alerts = screen.getByTestId("tenant-stat-open-alerts")
    expect(alerts).toHaveTextContent("—")
    expect(alerts).toHaveTextContent("You can't see alerts in any workspace")
  })

  it("shows a skeleton while the workspace access is still resolving", () => {
    renderStrip([ws("w1")])
    expect(screen.getByTestId("tenant-stat-open-alerts-skeleton")).toBeInTheDocument()
  })

  it("links the alert and approval tiles straight into the only workspace", () => {
    const qc = makeClient()
    qc.setQueryData(["me", "effective-actions", "workspace", "w1"], {
      tenant_id: "t1", actions: ["WorkspaceAlertsView"], role: null, expires_at: null, computed_at: "x",
    })
    qc.setQueryData(["workspace-sparklines", "w1"], { alerts7d: [], hitl7d: [], openAlerts: 0 })
    renderStrip([ws("w1")], { qc })
    expect(screen.getByTestId("tenant-stat-open-alerts").closest("a") ?? screen.getByTestId("tenant-stat-open-alerts")).toHaveAttribute(
      "href",
      "/workspaces/w1/alerts",
    )
  })

  // FR-T4 — the tile must count the server's uncapped open-alert total, not
  // the (200-row-capped, 7-day-windowed) sparkline it used to sum.
  describe("Open alerts counts the server total, not the capped 7-day list", () => {
    const allow = {
      tenant_id: "t1",
      actions: ["WorkspaceAlertsView", "WorkspaceHitlView"],
      role: null,
      expires_at: null,
      computed_at: "x",
    }

    /** Mounts the real sparklines hook (as the Workspaces card does) next to the strip. */
    function Fetcher({ id }: { id: string }) {
      useWorkspaceSparklinesQuery(id)
      return null
    }

    function renderWithFetchers(workspaces: Workspace[]) {
      const qc = makeClient()
      for (const w of workspaces) {
        qc.setQueryData(["me", "effective-actions", "workspace", w.workspace_id], allow)
      }
      render(
        <QueryClientProvider client={qc}>
          {workspaces.map((w) => (
            <Fetcher key={w.workspace_id} id={w.workspace_id} />
          ))}
          <TenantStatStrip workspaces={workspaces} />
        </QueryClientProvider>,
      )
      return qc
    }

    function recentAlerts(n: number) {
      const ts = new Date().toISOString()
      return Array.from({ length: n }, (_, i) => ({ id: `a${i}`, ts }))
    }

    it("350 recent + 40 older open alerts, list capped at 200 → tile shows 390", async () => {
      hitlList.mockResolvedValue({ requests: [] })
      // The workspace route caps rows at 200 but reports the uncapped total.
      alertsList.mockResolvedValue({ alerts: recentAlerts(200), total: 200, unacked_count: 390 })
      renderWithFetchers([ws("w1")])

      const alerts = screen.getByTestId("tenant-stat-open-alerts")
      await waitFor(() =>
        expect(alerts.querySelector('[data-slot="stat-value"]')).toHaveTextContent("390"),
      )
      expect(alerts).not.toHaveTextContent("200")
      expect(alerts).toHaveTextContent("Open now")
      expect(alerts).not.toHaveTextContent("Last 7 days")
    })

    it("sums each workspace's server total across workspaces", async () => {
      hitlList.mockResolvedValue({ requests: [] })
      alertsList.mockImplementation((id: string) =>
        Promise.resolve(
          id === "w1"
            ? { alerts: recentAlerts(200), total: 200, unacked_count: 250 }
            : { alerts: recentAlerts(5), total: 5, unacked_count: 12 },
        ),
      )
      renderWithFetchers([ws("w1"), ws("w2")])

      const alerts = screen.getByTestId("tenant-stat-open-alerts")
      await waitFor(() =>
        expect(alerts.querySelector('[data-slot="stat-value"]')).toHaveTextContent("262"),
      )
      expect(alerts).toHaveTextContent("Open now · 2 workspaces")
    })

    it("prefers openAlerts over the sparkline sum when both are cached", () => {
      const qc = makeClient()
      qc.setQueryData(["me", "effective-actions", "workspace", "w1"], allow)
      qc.setQueryData(["workspace-sparklines", "w1"], {
        alerts7d: [{ d: "a", n: 200 }],
        hitl7d: [],
        openAlerts: 390,
      })
      renderStrip([ws("w1")], { qc })
      expect(
        screen.getByTestId("tenant-stat-open-alerts").querySelector('[data-slot="stat-value"]'),
      ).toHaveTextContent("390")
    })
  })
})

describe("useWorkspaceSparklinesQuery openAlerts", () => {
  beforeEach(() => {
    alertsList.mockReset()
    hitlList.mockReset().mockResolvedValue({ requests: [] })
  })

  function Probe({ onData }: { onData: (d: WorkspaceSparklines) => void }) {
    const q = useWorkspaceSparklinesQuery("w1")
    if (q.data) onData(q.data)
    return null
  }

  async function load(): Promise<WorkspaceSparklines> {
    let got: WorkspaceSparklines | undefined
    render(
      <QueryClientProvider client={makeClient()}>
        <Probe onData={(d) => (got = d)} />
      </QueryClientProvider>,
    )
    await waitFor(() => expect(got).toBeDefined())
    return got!
  }

  it("reads the response's uncapped unacked_count", async () => {
    alertsList.mockResolvedValue({ alerts: [], total: 0, unacked_count: 41 })
    expect((await load()).openAlerts).toBe(41)
  })

  it("falls back to the returned row count when unacked_count is missing", async () => {
    alertsList.mockResolvedValue({ alerts: [{ ts: new Date().toISOString() }, { ts: new Date().toISOString() }] })
    expect((await load()).openAlerts).toBe(2)
  })

  it("is 0 when the alerts fetch fails", async () => {
    alertsList.mockRejectedValue(new Error("403"))
    const d = await load()
    expect(d.openAlerts).toBe(0)
    expect(d.alerts7d.every((p) => p.n === 0)).toBe(true)
  })
})

describe("riskTileView (#27)", () => {
  const fleet = (o: Partial<typeof FLEET_OK> = {}) => ({ ...FLEET_OK, ...o })

  it("shows the band with its basis when the fleet is clean", () => {
    expect(riskTileView("ok", fleet())).toEqual({
      value: "Healthy",
      intent: "ok",
      caption: RISK_BASIS_CAPTION,
    })
  })

  it("turns a Healthy band amber when enforcement points are off policy or never connected", () => {
    const v = riskTileView("ok", fleet({ stale: 1, drifted: 1, never_heartbeated: 1 }))
    expect(v.value).toBe("Attention")
    expect(v.intent).toBe("warn")
    expect(v.caption).toContain("2 enforcement points on an old policy")
    expect(v.caption).toContain("1 enforcement point never connected")
    expect(v.caption).toContain(RISK_BASIS_CAPTION)
  })

  it("keeps a worse band's own label and colour, noting the fleet", () => {
    const v = riskTileView("high", fleet({ never_heartbeated: 2 }))
    expect(v).toMatchObject({ value: "High", intent: "danger" })
    expect(v.caption).toContain("2 enforcement points never connected")
  })

  it("ignores a missing fleet and reports unavailable risk", () => {
    expect(riskTileView("ok", null).value).toBe("Healthy")
    expect(riskTileView(undefined, fleet())).toEqual({ value: null, intent: "neutral", caption: undefined })
    expect(riskTileView("ok", fleet(), true)).toEqual({ value: null, intent: "neutral", caption: "Unavailable" })
  })
})
