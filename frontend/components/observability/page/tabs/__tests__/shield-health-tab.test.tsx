/**
 * ShieldHealthTab — Task 4.1 tests.
 *
 * Verifies the composite shield-state rows derived from
 * `RiskSelf.breakdown.shield.counts`. Backend axis emits only
 * `broken_count` and `quiet_count` (see
 * `crates/agentum-api/src/routes/observability_risk.rs::counts_to_breakdown`),
 * so this component covers exactly those two states plus a healthy fallback.
 */
import { render, screen } from "@testing-library/react"
import { describe, it, expect } from "vitest"
import { ShieldHealthTab } from "@/components/observability/page/tabs/shield-health-tab"
import type { RiskSelf, RiskBreakdown } from "@/lib/types"

function makeSelf(shieldCounts: Record<string, number>): RiskSelf {
  const breakdown: RiskBreakdown = {
    shield: { band: "ok", counts: shieldCounts },
    alerts: { band: "ok", counts: { critical_count: 0, high_count: 0 } },
    anomaly: { band: "ok", counts: { new_capability_count: 0 } },
    hitl: { band: "ok", counts: { waiting_long_count: 0 } },
  }
  return {
    band: "ok",
    breakdown,
    band_changed_at: null,
    sparkline_24h: [],
  }
}

describe("ShieldHealthTab", () => {
  it("renders broken and quiet rows", () => {
    const self = makeSelf({ broken_count: 3, quiet_count: 1 })
    render(<ShieldHealthTab self={self} />)
    expect(screen.getByTestId("shield-state-broken")).toHaveTextContent("3")
    expect(screen.getByTestId("shield-state-quiet")).toHaveTextContent("1")
    expect(screen.queryByTestId("shield-state-healthy")).toBeNull()
  })

  it("renders healthy fallback when all zero", () => {
    const self = makeSelf({ broken_count: 0, quiet_count: 0 })
    render(<ShieldHealthTab self={self} />)
    expect(screen.getByTestId("shield-state-healthy")).toBeInTheDocument()
    expect(screen.queryByTestId("shield-state-broken")).toBeNull()
    expect(screen.queryByTestId("shield-state-quiet")).toBeNull()
  })

  it("omits zero-count rows", () => {
    const self = makeSelf({ broken_count: 0, quiet_count: 2 })
    render(<ShieldHealthTab self={self} />)
    expect(screen.getByTestId("shield-state-quiet")).toHaveTextContent("2")
    expect(screen.queryByTestId("shield-state-broken")).toBeNull()
    expect(screen.queryByTestId("shield-state-healthy")).toBeNull()
  })
})
