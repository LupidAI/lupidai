/**
 * AlertsHeaderMetrics tests (MERGE-F16, Phase 3).
 *
 * Covers:
 *   1. Counters bucket per severity.
 *   2. `computeVelocity` flips sign on last-hour vs prior-hour delta.
 *   3. `fmtMttr` round-trips the obvious cases.
 *   4. `computeMttrMs` returns null when no terminal rows are present.
 */
import { describe, it, expect, vi, afterEach } from "vitest"
import { render, screen } from "@testing-library/react"

import {
  AlertsHeaderMetrics,
  computeMttrMs,
  computeVelocity,
  fmtMttr,
} from "@/components/alerts/header-metrics"
import type { Alert } from "@/lib/types"

function mk(over: Partial<Alert>): Alert {
  const alert_id = over.alert_id ?? "a1"
  return {
    alert_id,
    ts: new Date().toISOString(),
    alert_type: "policy_deny",
    severity: "critical",
    title: "t",
    detail: {},
    acked: false,
    status: "open",
    occurrence_count: 1,
    // Rows are their own incident root unless overridden (self-reference).
    incident_root_alert_id: alert_id,
    ...over,
  }
}

afterEach(() => {
  vi.useRealTimers()
})

describe("AlertsHeaderMetrics", () => {
  it("renders one tile per severity bucket and a Crit tile reflecting count", () => {
    render(
      <AlertsHeaderMetrics
        alerts={[
          mk({ alert_id: "c1", severity: "critical" }),
          mk({ alert_id: "c2", severity: "critical" }),
          mk({ alert_id: "w1", severity: "warning" }),
          mk({ alert_id: "i1", severity: "info" }),
        ]}
      />,
    )
    expect(screen.getByTestId("alerts-header-metrics")).toBeInTheDocument()
    expect(
      screen.getByTestId("alerts-header-metric-critical"),
    ).toHaveTextContent("2")
    expect(
      screen.getByTestId("alerts-header-metric-warning"),
    ).toHaveTextContent("1")
    expect(screen.getByTestId("alerts-header-metric-info")).toHaveTextContent(
      "1",
    )
  })

  it("Open tile counts only open + investigating rows", () => {
    render(
      <AlertsHeaderMetrics
        alerts={[
          mk({ alert_id: "o", status: "open" }),
          mk({ alert_id: "i", status: "investigating" }),
          mk({ alert_id: "r", status: "resolved" }),
          mk({ alert_id: "s", status: "suppressed" }),
        ]}
      />,
    )
    expect(screen.getByTestId("alerts-header-metric-open")).toHaveTextContent(
      "2",
    )
  })

  it("hides the velocity tile when both windows are empty", () => {
    render(
      <AlertsHeaderMetrics
        alerts={[
          mk({
            alert_id: "old",
            ts: new Date(Date.now() - 5 * 3_600_000).toISOString(),
          }),
        ]}
      />,
    )
    expect(screen.queryByTestId("alerts-header-metric-velocity")).toBeNull()
  })
})

describe("computeVelocity", () => {
  it("returns 0 when both windows are empty", () => {
    expect(computeVelocity([], Date.now())).toBe(0)
  })

  it("returns 999 when last hour has events and prior is zero", () => {
    const now = Date.now()
    const a = mk({
      alert_id: "x",
      ts: new Date(now - 10 * 60_000).toISOString(),
    })
    expect(computeVelocity([a], now)).toBe(999)
  })

  it("flips negative when last hour < prior hour", () => {
    const now = Date.now()
    const last = mk({
      alert_id: "l",
      ts: new Date(now - 10 * 60_000).toISOString(),
      occurrence_count: 1,
    })
    const prev1 = mk({
      alert_id: "p1",
      ts: new Date(now - 90 * 60_000).toISOString(),
      occurrence_count: 1,
    })
    const prev2 = mk({
      alert_id: "p2",
      ts: new Date(now - 100 * 60_000).toISOString(),
      occurrence_count: 1,
    })
    expect(computeVelocity([last, prev1, prev2], now)).toBeLessThan(0)
  })
})

describe("computeMttrMs / fmtMttr", () => {
  it("returns null when no terminal rows are present", () => {
    expect(computeMttrMs([mk({ status: "open" })])).toBeNull()
  })

  it("computes the median across resolved + false_positive rows", () => {
    const t0 = "2026-06-01T10:00:00.000Z"
    const a1 = mk({
      alert_id: "r1",
      first_seen_at: t0,
      acked_at: "2026-06-01T10:01:00.000Z", // 60s
      status: "resolved",
    })
    const a2 = mk({
      alert_id: "r2",
      first_seen_at: t0,
      acked_at: "2026-06-01T10:02:00.000Z", // 120s
      status: "false_positive",
    })
    const a3 = mk({
      alert_id: "r3",
      first_seen_at: t0,
      acked_at: "2026-06-01T10:05:00.000Z", // 300s
      status: "resolved",
    })
    expect(computeMttrMs([a1, a2, a3])).toBe(120_000)
  })

  it("fmtMttr formats common ranges", () => {
    expect(fmtMttr(null)).toBe("—")
    expect(fmtMttr(45_000)).toBe("45s")
    expect(fmtMttr(5 * 60_000)).toBe("5m")
    expect(fmtMttr(2 * 3_600_000)).toBe("2.0h")
  })
})
