/**
 * TimelineTabs — Task 4.2 scope-aware tests.
 *
 * Adapted from the plan sketch (lines 2035-2128):
 *   - `offline_count` removed from the fixture (backend axis only emits
 *     `broken_count`/`quiet_count`, see `counts_to_breakdown` in
 *     `crates/agentum-api/src/routes/observability_risk.rs`).
 *   - Uses shadcn `<TabsTrigger>` + `data-testid` selectors instead of the
 *     plan's Mantine + role/name regex (matching existing tab tests).
 *   - Does NOT rename the shipped Incidents/Signal/All events tabs; instead
 *     verifies they are hidden/shown by scope.
 */
import { render, screen } from "@testing-library/react"
import { describe, it, expect } from "vitest"
import { TimelineTabs } from "@/components/observability/page/timeline-tabs"
import type { RiskSelf } from "@/lib/types"

const riskSelf: RiskSelf = {
  band: "ok",
  breakdown: {
    shield: { band: "ok", counts: { broken_count: 0, quiet_count: 0 } },
    alerts: { band: "ok", counts: {} },
    anomaly: { band: "ok", counts: {} },
    hitl: { band: "ok", counts: {} },
  },
  band_changed_at: null,
  sparkline_24h: [],
}

const noopTabs = {
  tab: "shield" as const,
  onTabChange: () => {},
  counts: { incidents: 0, signal: 0, all: 0 },
  incidentsContent: null,
  signalContent: null,
  allContent: null,
}

describe("TimelineTabs scope-aware tab set", () => {
  it("renders the Device health tab at every scope", () => {
    render(<TimelineTabs {...noopTabs} scope="tenant" riskSelf={riskSelf} />)
    expect(screen.getByTestId("tab-trigger-shield")).toBeInTheDocument()
  })

  it("hides Incidents/Signal/All events tabs at tenant scope", () => {
    render(<TimelineTabs {...noopTabs} scope="tenant" riskSelf={riskSelf} />)
    expect(screen.queryByTestId("tab-trigger-incidents")).toBeNull()
    expect(screen.queryByTestId("tab-trigger-signal")).toBeNull()
    expect(screen.queryByTestId("tab-trigger-all")).toBeNull()
  })

  it("renders Incidents/Signal/All events tabs at workspace scope", () => {
    render(
      <TimelineTabs
        {...noopTabs}
        scope="workspace"
        riskSelf={riskSelf}
        workspaceId="ws-1"
      />,
    )
    expect(screen.getByTestId("tab-trigger-incidents")).toBeInTheDocument()
    expect(screen.getByTestId("tab-trigger-signal")).toBeInTheDocument()
    expect(screen.getByTestId("tab-trigger-all")).toBeInTheDocument()
  })

  it("renders Agents tab only at project scope", () => {
    render(
      <TimelineTabs
        {...noopTabs}
        scope="project"
        riskSelf={riskSelf}
        workspaceId="ws-1"
        projectId="p-1"
      />,
    )
    expect(screen.getByTestId("tab-trigger-agents")).toBeInTheDocument()
  })

  it("does not render Agents tab at workspace scope", () => {
    render(
      <TimelineTabs
        {...noopTabs}
        scope="workspace"
        riskSelf={riskSelf}
        workspaceId="ws-1"
      />,
    )
    expect(screen.queryByTestId("tab-trigger-agents")).toBeNull()
  })
})
