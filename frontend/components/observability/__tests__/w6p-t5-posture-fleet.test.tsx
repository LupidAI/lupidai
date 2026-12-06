/**
 * W6P-T5 — posture / fleet truthfulness:
 *   - the endpoints rail shows hostnames (fallback: short id), never a raw UUID;
 *   - rail dots use status intents with a text label;
 *   - the default timeline tab skips the unavailable Incidents tab;
 *   - the "Policy out of date" tile names the 24 h rule it counts;
 *   - the tenant fleet note points at that tile by its 24 h rule without
 *     claiming the two counts match (engines + devices vs. devices only).
 */
import { render, screen, fireEvent } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { describe, expect, it, vi } from "vitest"

vi.mock("@/components/action-gate", () => ({
  ActionGate: ({ children }: { children: ReactNode }) => <>{children}</>,
}))

const getPosture = vi.fn()
const engineFleetHealth = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    workspaces: { getPosture: (...a: unknown[]) => getPosture(...a) },
    agents: { engineFleetHealth: (...a: unknown[]) => engineFleetHealth(...a) },
  },
}))

import {
  FleetsEndpointsRail,
  healthStatus,
} from "@/components/observability/page/rail/fleets-endpoints-rail"
import {
  defaultTab,
  deviceLabel,
} from "@/components/observability/page/observability-page"
import {
  PostureDashboard,
  STALE_POLICY_CAPTION,
} from "@/components/observability/posture-dashboard"
import { EngineFleetRollup } from "@/components/engine-fleet-rollup"

const UUID = "1a3032ba-85c1-4e17-b7e1-f076e82ce1b5"

describe("deviceLabel", () => {
  it("prefers the hostname", () => {
    expect(deviceLabel(UUID, new Map([[UUID, "lupid-ep-1"]]))).toBe("lupid-ep-1")
  })
  it("falls back to a short id, never the full UUID", () => {
    expect(deviceLabel(UUID, new Map())).toBe("1a3032ba…")
    expect(deviceLabel(UUID, new Map([[UUID, "  "]]))).toBe("1a3032ba…")
    expect(deviceLabel("alice", new Map())).toBe("alice")
  })
})

describe("defaultTab", () => {
  const off = { incidentsAvailable: false, hasEvents: true }
  it("skips the unavailable Incidents tab when the URL names none", () => {
    expect(defaultTab("incidents", false, off)).toBe("all")
    expect(defaultTab("incidents", false, { ...off, hasEvents: false })).toBe("signal")
  })
  it("keeps an explicit ?tab= and any other remembered tab", () => {
    expect(defaultTab("incidents", true, off)).toBe("incidents")
    expect(defaultTab("signal", false, off)).toBe("signal")
    expect(defaultTab("incidents", false, { ...off, incidentsAvailable: true })).toBe("incidents")
  })
})

describe("FleetsEndpointsRail device rows", () => {
  it("labels rows by name, keeps the id as a tooltip and test id, and emits the id", () => {
    const onEndpointClick = vi.fn()
    render(
      <FleetsEndpointsRail
        data={{
          fleets: [],
          devices_health: [{ id: UUID, name: "lupid-ep-1", shield_health: "shield_quiet" }],
        }}
        onEndpointClick={onEndpointClick}
        onFleetClick={vi.fn()}
      />,
    )
    const row = screen.getByTestId(`rail-endpoint-${UUID}`)
    expect(row.textContent).toContain("lupid-ep-1")
    expect(row.textContent).not.toContain(UUID)
    expect(row).toHaveAttribute("title", `lupid-ep-1 · ${UUID}`)
    expect(screen.getByRole("img", { name: "Silent" })).toHaveAttribute("data-intent", "warn")
    fireEvent.click(row)
    expect(onEndpointClick).toHaveBeenCalledWith(UUID)
  })

  it("maps rail health to status intents", () => {
    expect(healthStatus("denied").intent).toBe("danger")
    expect(healthStatus("host_offline").intent).toBe("danger")
    expect(healthStatus("shield_broken").intent).toBe("warn")
    expect(healthStatus("ok").intent).toBe("ok")
  })
})

describe("PostureDashboard Policy out of date tile", () => {
  it("names the 24 h rule it counts, keeping the tile's test id, value and link", async () => {
    getPosture.mockResolvedValue({
      stat_band: {
        open_alerts_by_severity: {},
        silent_devices: 1,
        stale_policy_devices: 1,
        audit_anomalies_24h: 0,
      },
      hot_firings: [],
      projects: [],
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <PostureDashboard workspaceId="ws-1" showProjects={false} />
      </QueryClientProvider>,
    )
    const tile = await screen.findByTestId("posture-stat-stale_policy")
    await vi.waitFor(() => expect(tile.textContent).toContain("1"))
    expect(tile.textContent).toContain(STALE_POLICY_CAPTION)
    expect(tile.textContent).not.toContain("Devices not on the latest policy")
    expect(tile.closest("a") ?? tile).toHaveAttribute("href", "/workspaces/ws-1/agents?status=stale_policy")
  })
})

describe("tenant fleet note vs Posture Policy out of date", () => {
  it("points at the tile by its 24 h rule and does not claim the counts match", async () => {
    engineFleetHealth.mockResolvedValue({
      total: 3,
      in_sync: 1,
      pending: 0,
      stale: 0,
      drifted: 0,
      never_heartbeated: 1,
      offline: 1,
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <EngineFleetRollup />
      </QueryClientProvider>,
    )
    const note = await screen.findByTestId("engine-fleet-unreachable-note")
    const text = note.textContent ?? ""
    // Offline + never connected spans engines and devices.
    expect(text).toContain("2 enforcement points are offline or have never connected")
    // Same 24 h rule as the Posture tile caption, scoped to devices.
    expect(STALE_POLICY_CAPTION).toContain("24 hours")
    expect(text).toContain("Devices with no check-in for 24 hours show under Posture → Policy out of date")
    expect(text).not.toMatch(/Posture counts (it|them)/)
  })
})
