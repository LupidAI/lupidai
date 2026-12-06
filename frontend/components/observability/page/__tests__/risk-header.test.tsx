/**
 * RiskHeader — Task 2.2 tests.
 *
 * Verifies the risk hero header renders:
 *   1. CRITICAL band pill, non-zero chips (shield/alerts/anomaly/hitl),
 *      sparkline, and a band-change marker derived from `band_changed_at`.
 *   2. Hides chips with zero counts and falls back to "no change in 24h"
 *      when `band_changed_at` is null.
 *
 * NOTE: counts use the actual backend JSON keys emitted by Phase 1
 *   (`crates/agentum-api/src/routes/observability_risk.rs`):
 *     shield  → broken_count, quiet_count
 *     alerts  → critical_count, high_count
 *     anomaly → new_capability_count
 *     hitl    → waiting_long_count
 *   The plan-text used speculative key names; backend wins.
 */
import { render, screen } from "@testing-library/react"
import { describe, it, expect } from "vitest"
import {
  RiskHeader,
  bandChangeText,
  sparklineTransitions,
} from "@/components/observability/page/risk-header"
import type { RiskSelf } from "@/lib/types"

const selfCritical: RiskSelf = {
  band: "critical",
  breakdown: {
    shield: { band: "critical", counts: { broken_count: 3, quiet_count: 0 } },
    alerts: { band: "critical", counts: { critical_count: 5, high_count: 0 } },
    anomaly: { band: "high", counts: { new_capability_count: 2 } },
    hitl: { band: "high", counts: { waiting_long_count: 1 } },
  },
  band_changed_at: new Date(Date.now() - 14 * 60 * 1000).toISOString(),
  sparkline_24h: [
    { ts: new Date(Date.now() - 24 * 3600 * 1000).toISOString(), band: "ok" },
    { ts: new Date().toISOString(), band: "critical" },
  ],
}

describe("RiskHeader", () => {
  it("renders CRITICAL band pill, non-zero chips, sparkline, and band-change marker", () => {
    render(<RiskHeader self={selfCritical} />)
    expect(screen.getByTestId("risk-band-pill")).toHaveTextContent(/CRITICAL/i)
    expect(screen.getByTestId("risk-chip-shield")).toHaveTextContent("3")
    expect(screen.getByTestId("risk-chip-alerts")).toHaveTextContent("5")
    expect(screen.getByTestId("risk-chip-anomaly")).toHaveTextContent("2")
    expect(screen.getByTestId("risk-chip-hitl")).toHaveTextContent("1")
    expect(screen.getByTestId("risk-band-changed")).toHaveTextContent(/changed once in 24h, most recently 14 min ago/i)
    expect(screen.getByTestId("risk-sparkline")).toBeInTheDocument()
  })

  it("hides chips with zero counts", () => {
    const allOk: RiskSelf = {
      band: "ok",
      breakdown: {
        shield: { band: "ok", counts: { broken_count: 0, quiet_count: 0 } },
        alerts: { band: "ok", counts: { critical_count: 0, high_count: 0 } },
        anomaly: { band: "ok", counts: { new_capability_count: 0 } },
        hitl: { band: "ok", counts: { waiting_long_count: 0 } },
      },
      band_changed_at: null,
      sparkline_24h: [],
    }
    render(<RiskHeader self={allOk} />)
    expect(screen.queryByTestId("risk-chip-shield")).toBeNull()
    expect(screen.queryByTestId("risk-chip-alerts")).toBeNull()
    expect(screen.queryByTestId("risk-chip-anomaly")).toBeNull()
    expect(screen.queryByTestId("risk-chip-hitl")).toBeNull()
    expect(screen.getByTestId("risk-band-changed")).toHaveTextContent(/unchanged/i)
  })

  it("uses plain-language chip labels (no 'firings', no HITL)", () => {
    render(<RiskHeader self={selfCritical} />)
    expect(screen.getByTestId("risk-chip-alerts")).toHaveTextContent(/5 alerts/)
    expect(screen.getByTestId("risk-chip-hitl")).toHaveTextContent(/1 approval/)
    expect(screen.getByTestId("risk-header").textContent).not.toMatch(/firings|HITL/)
  })
})

describe("bandChangeText — derived from the sparkline series (UX-23)", () => {
  const now = Date.now()
  const pt = (minsAgo: number, band: "ok" | "critical" | "high") => ({
    ts: new Date(now - minsAgo * 60_000).toISOString(),
    band,
  })

  it("counts transitions and reports the last one", () => {
    expect(sparklineTransitions([pt(60, "ok"), pt(30, "high"), pt(0, "critical")])).toEqual({
      count: 2,
      lastAt: pt(0, "critical").ts,
    })
  })

  it("never says 'unchanged' when the sparkline moved, even without band_changed_at", () => {
    const text = bandChangeText({
      band_changed_at: null,
      sparkline_24h: [pt(120, "ok"), pt(45, "critical")],
    })
    expect(text).toMatch(/changed once in 24h, most recently 45 min ago/i)
  })

  it("says unchanged only when both the series and the timestamp agree", () => {
    expect(
      bandChangeText({ band_changed_at: null, sparkline_24h: [pt(60, "ok"), pt(0, "ok")] }),
    ).toMatch(/unchanged/i)
  })

  it("falls back to the server timestamp when the sparkline is flat or empty", () => {
    expect(
      bandChangeText({ band_changed_at: pt(14, "ok").ts, sparkline_24h: [] }),
    ).toMatch(/changed 14 min ago/i)
  })
})
