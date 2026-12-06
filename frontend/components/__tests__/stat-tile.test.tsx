import { fireEvent, render, screen } from "@testing-library/react"
import { describe, it, expect, vi } from "vitest"
import { axe } from "vitest-axe"
import { Activity, Users } from "lucide-react"

import {
  StatTile,
  formatQuota,
  resolveStatIntent,
  safeRatio,
} from "@/components/ui/stat-tile"
import { StatCard, STAT_TONE_INTENT } from "@/components/dashboard/stat-card"
import { StatGrid } from "@/components/dashboard/stat-grid"
import { SegmentedBar } from "@/components/charts/segmented-bar"
import { Sparkline, summarizeTrend } from "@/components/charts/sparkline"

function valueEl(testId: string) {
  const root = screen.getByTestId(testId)
  const v = root.querySelector('[data-slot="stat-value"]')
  if (!v) throw new Error("value element missing")
  return v as HTMLElement
}

describe("resolveStatIntent", () => {
  it("auto: 0 is neutral, non-zero takes positiveIntent (default warn)", () => {
    expect(resolveStatIntent({ value: 0 })).toBe("neutral")
    expect(resolveStatIntent({ value: 3 })).toBe("warn")
    expect(resolveStatIntent({ value: 3, positiveIntent: "danger" })).toBe("danger")
    expect(resolveStatIntent({ value: "0" })).toBe("neutral")
    expect(resolveStatIntent({ value: "1,204" })).toBe("warn")
  })

  it("auto: null and non-numeric strings are neutral", () => {
    expect(resolveStatIntent({ value: null })).toBe("neutral")
    expect(resolveStatIntent({ value: "—" })).toBe("neutral")
    expect(resolveStatIntent({ value: "…" })).toBe("neutral")
    expect(resolveStatIntent({ value: "Unlimited", positiveIntent: "ok" })).toBe("neutral")
  })

  it("thresholds decide warn / danger (above and below)", () => {
    const t = { warn: 5, danger: 10 }
    expect(resolveStatIntent({ value: 2, thresholds: t })).toBe("neutral")
    expect(resolveStatIntent({ value: 5, thresholds: t })).toBe("warn")
    expect(resolveStatIntent({ value: 12, thresholds: t })).toBe("danger")
    const below = { warn: 90, danger: 50, direction: "below" as const }
    expect(resolveStatIntent({ value: 99, thresholds: below })).toBe("neutral")
    expect(resolveStatIntent({ value: 80, thresholds: below })).toBe("warn")
    expect(resolveStatIntent({ value: "40%", thresholds: below })).toBe("danger")
  })

  it("an explicit intent wins over auto", () => {
    expect(resolveStatIntent({ value: 0, intent: "danger" })).toBe("danger")
    expect(resolveStatIntent({ value: 9, intent: "neutral" })).toBe("neutral")
  })
})

describe("safeRatio / formatQuota", () => {
  it("safeRatio(0, 0) is null, not NaN", () => {
    expect(safeRatio(0, 0)).toBeNull()
    expect(safeRatio(5, 0)).toBeNull()
    expect(safeRatio(null, 4)).toBeNull()
    expect(safeRatio(1, Number.NaN)).toBeNull()
    expect(safeRatio(1, 4)).toBe(0.25)
    expect(safeRatio(0, 4)).toBe(0)
  })

  it("formatQuota: no limit is Unlimited with no bar", () => {
    expect(formatQuota(3, null)).toEqual({
      text: "Unlimited",
      ratio: null,
      unlimited: true,
      over: false,
    })
    expect(formatQuota(3, undefined).unlimited).toBe(true)
    expect(formatQuota(3, Number.POSITIVE_INFINITY).unlimited).toBe(true)
  })

  it("formatQuota: a limit renders 'x of y' with a capped ratio", () => {
    expect(formatQuota(3, 10)).toEqual({ text: "3 of 10", ratio: 0.3, unlimited: false, over: false })
    expect(formatQuota(1200, 1000)).toMatchObject({ text: "1,200 of 1,000", ratio: 1, over: true })
    expect(formatQuota(0, 0)).toMatchObject({ text: "0 of 0", ratio: null, unlimited: false })
  })
})

describe("StatTile", () => {
  it("renders a zero value as neutral with no accent colour", () => {
    render(<StatTile label="Blocked · 24h" value={0} icon={Activity} testId="t" />)
    const root = screen.getByTestId("t")
    expect(root).toHaveAttribute("data-intent", "neutral")
    expect(valueEl("t")).toHaveTextContent("0")
    expect(valueEl("t").className).toContain("text-fg-secondary")
    const accent = root.querySelector('[data-slot="stat-accent"]')
    expect(accent?.className).toContain("bg-transparent")
  })

  it("renders a non-zero value in the positive intent with a left accent", () => {
    render(<StatTile label="Blocked" value={1204} positiveIntent="danger" testId="t" />)
    const root = screen.getByTestId("t")
    expect(root).toHaveAttribute("data-intent", "danger")
    expect(valueEl("t")).toHaveTextContent("1,204")
    expect(valueEl("t").className).toContain("text-status-danger-fg")
    expect(valueEl("t").className).toContain("text-kpi")
    expect(valueEl("t").className).toContain("tabular-nums")
    expect(root.querySelector('[data-slot="stat-accent"]')?.className).toContain(
      "bg-status-danger-fg",
    )
  })

  it("renders null as an em dash with 'No data yet'", () => {
    render(<StatTile label="Events" value={null} testId="t" />)
    expect(valueEl("t")).toHaveTextContent("—")
    expect(screen.getByTestId("t")).toHaveTextContent("No data yet")
    expect(screen.getByTestId("t")).toHaveAttribute("data-intent", "neutral")
  })

  it("loading shows a skeleton and hides the caption", () => {
    render(<StatTile label="Events" value={4} caption="Last 24 hours" loading testId="t" />)
    expect(screen.getByTestId("t-skeleton")).toBeInTheDocument()
    expect(screen.getByTestId("t")).not.toHaveTextContent("Last 24 hours")
    expect(screen.getByTestId("t").querySelector('[data-slot="stat-value"]')).toBeNull()
  })

  it("href makes the whole tile a link", () => {
    render(<StatTile label="Alerts" value={2} href="/alerts?status=open" testId="t" />)
    const root = screen.getByTestId("t")
    expect(root.tagName).toBe("A")
    expect(root).toHaveAttribute("href", "/alerts?status=open")
    expect(screen.getByRole("link")).toHaveTextContent("Alerts")
  })

  it("renders a string delta and a sparkline for a trend", () => {
    render(<StatTile label="Events" value={12} delta="+3" trend={[1, 4, 2, 9]} testId="t" />)
    expect(screen.getByTestId("t")).toHaveTextContent("+3")
    expect(screen.getByTestId("sparkline")).toHaveTextContent(
      "Events trend over 4 points: from 1 to 9, low 1, high 9",
    )
  })

  it("has no axe violations as a link tile", async () => {
    const { container } = render(
      <StatTile label="Alerts" value={2} icon={Users} href="/x" caption="Open" />,
    )
    expect(await axe(container)).toHaveNoViolations()
  })
})

describe("StatCard (legacy alias)", () => {
  it("keeps the stat-card-${testId} test-id and renders foot as the caption", () => {
    render(
      <StatCard icon={Users} tone="green" value={3} label="Workspaces" foot="2 operators" testId="ws" />,
    )
    const card = screen.getByTestId("stat-card-ws")
    expect(card).toHaveTextContent("Workspaces")
    expect(card).toHaveTextContent("2 operators")
    expect(card).toHaveAttribute("data-intent", "ok")
  })

  it("falls back to the bare stat-card test-id", () => {
    render(<StatCard icon={Users} tone="blue" value={1} label="X" />)
    expect(screen.getByTestId("stat-card")).toBeInTheDocument()
  })

  it("tone is the non-zero intent: zero is neutral whatever the tone", () => {
    render(<StatCard icon={Users} tone="red" value={0} label="Alerts" testId="a" />)
    expect(screen.getByTestId("stat-card-a")).toHaveAttribute("data-intent", "neutral")
  })

  it("maps indigo onto info and supports neutral", () => {
    expect(STAT_TONE_INTENT.indigo).toBe("info")
    expect(STAT_TONE_INTENT.neutral).toBe("neutral")
  })

  it("no longer renders the mono uppercase foot", () => {
    render(<StatCard icon={Users} tone="amber" value={2} label="X" foot="Pending" testId="f" />)
    const card = screen.getByTestId("stat-card-f")
    expect(card.querySelector(".font-mono")).toBeNull()
    expect(card.querySelector(".uppercase")).toBeNull()
  })
})

describe("StatGrid", () => {
  it("auto-fits 200px tiles and keeps the stat-grid test-id", () => {
    render(
      <StatGrid>
        <div />
      </StatGrid>,
    )
    expect(screen.getByTestId("stat-grid").className).toContain(
      "grid-cols-[repeat(auto-fit,minmax(200px,1fr))]",
    )
  })
})

describe("Sparkline", () => {
  it("summarises the series for screen readers", () => {
    expect(summarizeTrend([])).toBe("Trend: no data")
    expect(summarizeTrend([5])).toBe("Trend over 1 point: from 5 to 5, low 5, high 5")
    render(<Sparkline data={[2, 3]} label="Blocked" />)
    expect(screen.getByTestId("sparkline")).toHaveTextContent("Blocked trend over 2 points")
  })
})

describe("SegmentedBar", () => {
  const segments = [
    { key: "active", label: "Active", count: 6, intent: "ok" as const },
    { key: "silent", label: "Silent", count: 0, intent: "warn" as const },
    { key: "offline", label: "Offline", count: 2, intent: "danger" as const },
  ]

  it("hides zero segments from the bar but keeps them greyed in the legend", () => {
    render(<SegmentedBar segments={segments} />)
    expect(screen.getByTestId("segmented-bar-segment-active")).toHaveStyle({ width: "75%" })
    expect(screen.getByTestId("segmented-bar-segment-offline")).toHaveStyle({ width: "25%" })
    expect(screen.queryByTestId("segmented-bar-segment-silent")).toBeNull()
    const silent = screen.getByTestId("segmented-bar-legend-silent")
    expect(silent).toHaveAttribute("data-zero", "true")
    expect(silent).toHaveTextContent("Silent0")
  })

  it("calls onSelect from a segment and from a legend item; zero items are disabled", () => {
    const onSelect = vi.fn()
    render(<SegmentedBar segments={segments} onSelect={onSelect} label="Devices by health" />)
    fireEvent.click(screen.getByTestId("segmented-bar-segment-offline"))
    expect(onSelect).toHaveBeenLastCalledWith("offline")
    fireEvent.click(screen.getByRole("button", { name: /Active/ }))
    expect(onSelect).toHaveBeenLastCalledWith("active")
    expect(screen.getByRole("button", { name: /Silent/ })).toBeDisabled()
  })

  it("renders an empty track when every count is zero", () => {
    render(
      <SegmentedBar segments={segments.map((s) => ({ ...s, count: 0 }))} />,
    )
    expect(screen.getByTestId("segmented-bar-track").children).toHaveLength(0)
  })
})
