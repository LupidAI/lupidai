/**
 * Phase 1 Task 1.1 — `WorstDevicesList` lagging + leading tests.
 *
 * Locks the contract three ways:
 *  - Lagging empty state when `hot_firings` has no endpoint rows.
 *  - Lagging ranks by `firing_count` DESC, ties broken by `last_seen_at` DESC.
 *  - Leading elevates a high-deny zero-firing device above a low-deny one-
 *    firing device (D8 weights w_deny=0.4 · w_drift=0.3 · w_post=0.2
 *    · w_fire=0.1).
 *
 * Tests address the pure `selectLagging` / `selectLeading` selectors
 * directly where the assertion is about scoring/order, and render the
 * component for the empty-state UX assertion. This matches the layout
 * in `worst-devices-widget.test.tsx`.
 */
import { render, screen } from "@testing-library/react"
import { describe, it, expect, vi } from "vitest"

import {
  WorstDevicesList,
  reasonStatus,
  selectLagging,
  selectLeading,
} from "@/components/observability/worst-devices-list"
import type {
  DeviceHealthRow,
  FiringSummary,
  WorkspacePosture,
} from "@/lib/types"

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn() }),
}))

function firing(over: Partial<FiringSummary> = {}): FiringSummary {
  return {
    alert_id: "f1",
    rule_name: "Rule 1",
    project_id: "p1",
    project_name: "Proj 1",
    severity: "critical",
    status: "open",
    first_seen_at: "2026-06-01T11:00:00.000Z",
    last_seen_at: "2026-06-01T11:55:00.000Z",
    occurrence_count: 1,
    device_id: null,
    ...over,
  }
}

function healthRow(over: Partial<DeviceHealthRow> = {}): DeviceHealthRow {
  return {
    device_id: "d-stub",
    project_id: "p1",
    fleet_id: null,
    deny_rate_24h: 0,
    heartbeat_lag_minutes: 0,
    posture_state: "healthy",
    firing_count_24h: 0,
    ...over,
  }
}

function posture(over: Partial<WorkspacePosture> = {}): WorkspacePosture {
  return {
    stat_band: {
      open_alerts_by_severity: {},
      silent_devices: 0,
      stale_policy_devices: 0,
      audit_anomalies_24h: 0,
    },
    hot_firings: [],
    projects: [],
    ...over,
  }
}

describe("WorstDevicesList lagging variant", () => {
  it("renders the empty-state placeholder when there are no endpoint firings", () => {
    render(
      <WorstDevicesList
        variant="lagging"
        workspaceId="ws-1"
        posture={posture({ hot_firings: [] })}
      />,
    )
    expect(screen.getByTestId("worst-devices-list-empty")).toBeInTheDocument()
    expect(
      screen.queryAllByTestId(/^worst-devices-list-row-/),
    ).toHaveLength(0)
  })

  it("ranks by firing_count DESC then last_seen_at DESC, excluding null device_id", () => {
    const firings: FiringSummary[] = [
      // device "a": 1 firing, latest 2026-06-02T10:00:00Z
      firing({
        alert_id: "a1",
        device_id: "a",
        last_seen_at: "2026-06-02T10:00:00.000Z",
      }),
      // device "b": 2 firings → outranks "a" on count
      firing({
        alert_id: "b1",
        device_id: "b",
        last_seen_at: "2026-06-02T09:00:00.000Z",
      }),
      firing({
        alert_id: "b2",
        device_id: "b",
        severity: "warning",
        last_seen_at: "2026-06-02T08:00:00.000Z",
      }),
      // device "c": same count as "a" (1), tied → broken by newer last_seen_at
      firing({
        alert_id: "c1",
        device_id: "c",
        last_seen_at: "2026-06-02T11:00:00.000Z",
      }),
      // SDK-plane firing (null device_id) — must be dropped.
      firing({
        alert_id: "sdk",
        device_id: null,
      }),
    ]

    const rows = selectLagging(posture({ hot_firings: firings }), 10)
    expect(rows).toHaveLength(3)
    expect(rows[0].device_id).toBe("b") // highest count
    expect(rows[1].device_id).toBe("c") // tie on count(1), wins on newer last_seen_at
    expect(rows[2].device_id).toBe("a")
    // verify aggregation: device "b" rolls up two firings, only one critical.
    expect(rows[0].firing_count).toBe(2)
    expect(rows[0].critical_count).toBe(1)
  })

  it("honours a non-default limit shorter than the candidate set", () => {
    // Five distinct devices, all valid endpoint firings; limit=3 must cap.
    const firings: FiringSummary[] = [
      firing({
        alert_id: "a",
        device_id: "a",
        last_seen_at: "2026-06-02T10:00:00.000Z",
      }),
      firing({
        alert_id: "b",
        device_id: "b",
        last_seen_at: "2026-06-02T09:00:00.000Z",
      }),
      firing({
        alert_id: "c",
        device_id: "c",
        last_seen_at: "2026-06-02T08:00:00.000Z",
      }),
      firing({
        alert_id: "d",
        device_id: "d",
        last_seen_at: "2026-06-02T07:00:00.000Z",
      }),
      firing({
        alert_id: "e",
        device_id: "e",
        last_seen_at: "2026-06-02T06:00:00.000Z",
      }),
    ]
    const rows = selectLagging(posture({ hot_firings: firings }), 3)
    expect(rows).toHaveLength(3)
  })
})

describe("WorstDevicesList leading variant", () => {
  it("elevates a high-deny zero-firing device above a low-deny one-firing device", () => {
    const devices_health: DeviceHealthRow[] = [
      // High deny, no firings → score dominated by 0.4·0.8 = 0.32
      healthRow({
        device_id: "high-deny",
        deny_rate_24h: 0.8,
        firing_count_24h: 0,
      }),
      // Low deny, one firing → 0.4·0.05 + 0.1·(1/10) = 0.02 + 0.01 = 0.03
      healthRow({
        device_id: "low-deny",
        deny_rate_24h: 0.05,
        firing_count_24h: 1,
      }),
    ]

    const rows = selectLeading(posture({ devices_health }), 10)
    expect(rows[0].device_id).toBe("high-deny")
    expect(rows[1].device_id).toBe("low-deny")
    expect(rows[0].reason).toBe("deny")
    // Sanity-check the locked weights: high-deny score should be ≈ 0.32.
    expect(rows[0].score).toBeCloseTo(0.32, 2)
  })

  it("renders the empty-state placeholder when devices_health is absent", () => {
    render(
      <WorstDevicesList
        variant="leading"
        workspaceId="ws-1"
        posture={posture()}
      />,
    )
    expect(screen.getByTestId("worst-devices-list-empty")).toBeInTheDocument()
  })

  it("treats NaN numeric inputs as zero so a bad row doesn't poison ranking", () => {
    // Backend regression / payload corruption could surface NaN in any of
    // the three numeric fields. The bad row must score as if those inputs
    // were zero, and a well-formed high-deny row must still rank above it.
    const devices_health: DeviceHealthRow[] = [
      healthRow({
        device_id: "nan-row",
        deny_rate_24h: Number.NaN,
        heartbeat_lag_minutes: Number.NaN,
        firing_count_24h: Number.NaN,
      }),
      healthRow({
        device_id: "good-row",
        deny_rate_24h: 0.8,
      }),
    ]

    const rows = selectLeading(posture({ devices_health }), 10)
    const byId = new Map(rows.map((r) => [r.device_id, r]))
    // Bad row must produce a finite score (not NaN), so the comparator stays
    // stable.
    expect(Number.isFinite(byId.get("nan-row")!.score)).toBe(true)
    expect(byId.get("nan-row")!.score).toBe(0)
    // Well-formed high-deny row outranks the sanitised-to-zero bad row.
    expect(rows[0].device_id).toBe("good-row")
    expect(rows[1].device_id).toBe("nan-row")
  })

  it("normalises heartbeat lag at 60 minutes and firing count at 10", () => {
    // Build two devices that only differ in the over-cap dimension; both
    // should score the same as their capped twin, proving the clamp.
    const devices_health: DeviceHealthRow[] = [
      healthRow({ device_id: "lag-cap", heartbeat_lag_minutes: 60 }),
      healthRow({ device_id: "lag-over", heartbeat_lag_minutes: 240 }),
      healthRow({ device_id: "fire-cap", firing_count_24h: 10 }),
      healthRow({ device_id: "fire-over", firing_count_24h: 50 }),
    ]
    const rows = selectLeading(posture({ devices_health }), 10)
    const byId = new Map(rows.map((r) => [r.device_id, r]))
    expect(byId.get("lag-over")!.score).toBeCloseTo(
      byId.get("lag-cap")!.score,
      6,
    )
    expect(byId.get("fire-over")!.score).toBeCloseTo(
      byId.get("fire-cap")!.score,
      6,
    )
  })
})

// Issue #27 — "Devices trending worst" led with raw device UUIDs and
// uppercase raw-enum chips (DRIFT / DENY).
describe("WorstDevicesList names and reason chips (issue #27)", () => {
  const UUID = "1a3032ba-85c1-4b7e-9d1e-2f0c7a9b1c11"
  const OTHER = "55e411f5-0000-4000-8000-000000000000"

  it("shows the hostname when known and a short id otherwise, never the full UUID", () => {
    render(
      <WorstDevicesList
        variant="leading"
        workspaceId="ws-1"
        posture={posture({
          devices_health: [
            healthRow({ device_id: UUID, deny_rate_24h: 0.9 }),
            healthRow({ device_id: OTHER, heartbeat_lag_minutes: 45 }),
          ],
        })}
        hostnames={new Map([[UUID, "lupid-ep-1"]])}
      />,
    )
    expect(screen.getByTestId(`worst-devices-list-name-${UUID}`)).toHaveTextContent("lupid-ep-1")
    expect(screen.getByTestId(`worst-devices-list-name-${OTHER}`)).toHaveTextContent("55e411f5…")
    expect(screen.queryByText(UUID)).toBeNull()
    expect(screen.queryByText(OTHER)).toBeNull()
    // The full id stays reachable as a tooltip.
    expect(screen.getByTestId(`worst-devices-list-name-${OTHER}`)).toHaveAttribute("title", OTHER)
  })

  it("renders sentence-case reason chips, not raw uppercase enums", () => {
    render(
      <WorstDevicesList
        variant="leading"
        workspaceId="ws-1"
        posture={posture({
          devices_health: [
            healthRow({ device_id: "deny-dev", deny_rate_24h: 0.9 }),
            healthRow({ device_id: "drift-dev", heartbeat_lag_minutes: 60 }),
            healthRow({ device_id: "quiet-dev", posture_state: "quiet" }),
          ],
        })}
      />,
    )
    const deny = screen.getByTestId("worst-devices-list-reason-deny-dev")
    const drift = screen.getByTestId("worst-devices-list-reason-drift-dev")
    const quiet = screen.getByTestId("worst-devices-list-reason-quiet-dev")
    expect(deny).toHaveTextContent("Blocked")
    expect(drift).toHaveTextContent("Heartbeat lag")
    expect(quiet).toHaveTextContent("Quiet")
    for (const chip of [deny, drift, quiet]) {
      expect(chip.className).not.toMatch(/\buppercase\b/)
      expect(chip.textContent).not.toMatch(/\b(DENY|DRIFT|POSTURE|FIRING)\b/)
    }
  })

  it("labels the lagging list by hostname too", () => {
    render(
      <WorstDevicesList
        variant="lagging"
        workspaceId="ws-1"
        posture={posture({ hot_firings: [firing({ device_id: UUID })] })}
        hostnames={new Map([[UUID, "lupid-ep-1"]])}
      />,
    )
    expect(screen.getByTestId(`worst-devices-list-name-${UUID}`)).toHaveTextContent("lupid-ep-1")
    expect(screen.queryByText(UUID)).toBeNull()
  })
})

describe("reasonStatus", () => {
  it("maps every reason to a sentence-case label", () => {
    expect(reasonStatus({ reason: "deny", posture_state: "healthy" }).label).toBe("Blocked")
    expect(reasonStatus({ reason: "drift", posture_state: "healthy" }).label).toBe("Heartbeat lag")
    expect(reasonStatus({ reason: "posture", posture_state: "degraded" }).label).toBe("Degraded")
    expect(reasonStatus({ reason: "firing", posture_state: "healthy" }).label).toBe("Alerts firing")
  })
})
