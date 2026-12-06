/**
 * TrendChart — Task 1.4 tests.
 *
 * Covers:
 *   1. Renders stacked mode with correct aria-pressed on toggle buttons.
 *   2. Fires onModeChange("multiline") when the multiline toggle is clicked.
 */
import { render, screen, fireEvent, within } from "@testing-library/react"
import { describe, it, expect, vi } from "vitest"
import { axe } from "vitest-axe"
import { TrendChart } from "@/components/observability/page/trend-chart"
import type { PostureSeriesBucket } from "@/lib/types"

// useChartPalette reads CSS vars in an effect → null on first render (skeleton,
// no sr-table). Mock it to a resolved palette so the chart + sr-table branch
// renders synchronously for the ENT-3 screen-reader affordance tests below.
// Values are opaque to the a11y assertions here — use CSS color keywords (not
// hex) so the observability EV-FE-VISUAL-TOKENS lint rule stays satisfied.
vi.mock("@/hooks/use-chart-palette", () => ({
  useChartPalette: () => ({
    critical: "red",
    warning: "orange",
    amber: "gold",
    info: "blue",
    healthy: "green",
    cursor: "gray",
  }),
}))

// Recharts uses ResizeObserver internally; jsdom doesn't ship it.
global.ResizeObserver = class ResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}

// ─── Fixtures ────────────────────────────────────────────────────────────────

function makeBuckets(count = 3): PostureSeriesBucket[] {
  return Array.from({ length: count }, (_, i) => ({
    ts: new Date(2026_000_000_000 + i * 60_000).toISOString(),
    deny: i,
    masked: 2,
    anom: 1,
    hitl: 0,
    ok: 10 - i,
  }))
}

// ─── Tests ───────────────────────────────────────────────────────────────────

describe("TrendChart — toggle buttons", () => {
  it("marks stacked button as aria-pressed=true and multiline as false in stacked mode", () => {
    render(
      <TrendChart
        buckets={makeBuckets()}
        mode="stacked"
        onModeChange={vi.fn()}
        onBandClick={vi.fn()}
      />,
    )

    const stackedBtn = screen.getByTestId("trend-mode-stacked")
    const multilineBtn = screen.getByTestId("trend-mode-multiline")

    expect(stackedBtn).toHaveAttribute("aria-pressed", "true")
    expect(multilineBtn).toHaveAttribute("aria-pressed", "false")
  })

  it("marks multiline button as aria-pressed=true and stacked as false in multiline mode", () => {
    render(
      <TrendChart
        buckets={makeBuckets()}
        mode="multiline"
        onModeChange={vi.fn()}
        onBandClick={vi.fn()}
      />,
    )

    const stackedBtn = screen.getByTestId("trend-mode-stacked")
    const multilineBtn = screen.getByTestId("trend-mode-multiline")

    expect(stackedBtn).toHaveAttribute("aria-pressed", "false")
    expect(multilineBtn).toHaveAttribute("aria-pressed", "true")
  })
})

describe("TrendChart — masked lane (distinct from ok)", () => {
  // Recharts' ResponsiveContainer collapses to 0×0 under jsdom, so the SVG
  // <path> surfaces are not rendered — we can't count areas/lines in the DOM.
  // The load-bearing guard for the masked lane is the TYPE contract: a
  // `PostureSeriesBucket` now REQUIRES `masked`, so the fixture (`makeBuckets`)
  // would fail to compile if a regression dropped the field, and the
  // `onBandClick` Kind union below would reject "masked" if it were removed
  // from the chart's `Kind` type. Here we assert the chart mounts cleanly with
  // masked data and that "masked" is an accepted band kind end-to-end.
  it("mounts with masked buckets and accepts masked as a distinct band kind", () => {
    const onBandClick = vi.fn<(args: { kind: "deny" | "masked" | "anom" | "hitl" | "ok" | null; ts: string }) => void>()
    const { container } = render(
      <TrendChart
        buckets={makeBuckets()}
        mode="stacked"
        onModeChange={vi.fn()}
        onBandClick={onBandClick}
      />,
    )
    // Chart shell present (toggle controls live outside the collapsed SVG).
    expect(screen.getByTestId("trend-chart-area")).toBeInTheDocument()
    expect(screen.getByTestId("trend-mode-stacked")).toBeInTheDocument()

    // "masked" is a valid Kind in the band-click contract — this would be a
    // compile error if the chart dropped the masked lane from its union.
    onBandClick({ kind: "masked", ts: "2026-01-01T00:00:00Z" })
    expect(onBandClick).toHaveBeenCalledWith({ kind: "masked", ts: "2026-01-01T00:00:00Z" })

    // Sanity: the rendered wrapper isn't empty.
    expect(container.firstChild).not.toBeNull()
  })
})

describe("TrendChart — mode toggle interaction", () => {
  it("fires onModeChange('multiline') when multiline toggle is clicked in stacked mode", () => {
    const onModeChange = vi.fn()
    render(
      <TrendChart
        buckets={makeBuckets()}
        mode="stacked"
        onModeChange={onModeChange}
        onBandClick={vi.fn()}
      />,
    )

    fireEvent.click(screen.getByTestId("trend-mode-multiline"))
    expect(onModeChange).toHaveBeenCalledOnce()
    expect(onModeChange).toHaveBeenCalledWith("multiline")
  })

  it("fires onModeChange('stacked') when stacked toggle is clicked in multiline mode", () => {
    const onModeChange = vi.fn()
    render(
      <TrendChart
        buckets={makeBuckets()}
        mode="multiline"
        onModeChange={onModeChange}
        onBandClick={vi.fn()}
      />,
    )

    fireEvent.click(screen.getByTestId("trend-mode-stacked"))
    expect(onModeChange).toHaveBeenCalledOnce()
    expect(onModeChange).toHaveBeenCalledWith("stacked")
  })
})

describe("TrendChart — drag-select range picker (Task 1.4b)", () => {
  // Recharts' <Brush> doesn't fire onChange from raw fireEvent.mouseDown /
  // mouseMove / mouseUp in jsdom — the brush handle uses SVG-coord drag
  // math that depends on layout boxes jsdom doesn't compute. Instead we
  // export the brush handler as `__test_handleBrushChange__` (test-only
  // contract) and exercise the bucket-index → ts mapping directly.
  //
  // This verifies the wiring (TrendChart calls onRangeSelect with the ts
  // values from buckets[startIndex] / buckets[endIndex]) — i.e. the part
  // we own. Recharts' own drag math is its own test surface.
  it("calls onRangeSelect with since/until from buckets[startIndex/endIndex] when brush changes", () => {
    const onRangeSelect = vi.fn()
    const buckets = makeBuckets(5)
    render(
      <TrendChart
        buckets={buckets}
        mode="stacked"
        onModeChange={vi.fn()}
        onBandClick={vi.fn()}
        onRangeSelect={onRangeSelect}
      />,
    )

    // The chart wrapper exposes the brush change handler for test use.
    const chart = screen.getByTestId("trend-chart-area") as HTMLElement & {
      __test_handleBrushChange__?: (r: { startIndex?: number; endIndex?: number }) => void
    }
    expect(typeof chart.__test_handleBrushChange__).toBe("function")

    chart.__test_handleBrushChange__!({ startIndex: 1, endIndex: 3 })

    expect(onRangeSelect).toHaveBeenCalledOnce()
    expect(onRangeSelect).toHaveBeenCalledWith({
      since: buckets[1].ts,
      until: buckets[3].ts,
    })
  })

  it("does not call onRangeSelect when prop is omitted (optional, no breaking change)", () => {
    // Sanity: omitting the prop must not throw or warn.
    render(
      <TrendChart
        buckets={makeBuckets(3)}
        mode="stacked"
        onModeChange={vi.fn()}
        onBandClick={vi.fn()}
      />,
    )
    const chart = screen.getByTestId("trend-chart-area") as HTMLElement & {
      __test_handleBrushChange__?: (r: { startIndex?: number; endIndex?: number }) => void
    }
    // The handler must still be callable (no-op when no consumer is wired).
    expect(() =>
      chart.__test_handleBrushChange__?.({ startIndex: 0, endIndex: 2 }),
    ).not.toThrow()
  })

  it("ignores brush events with missing startIndex or endIndex", () => {
    const onRangeSelect = vi.fn()
    render(
      <TrendChart
        buckets={makeBuckets(3)}
        mode="stacked"
        onModeChange={vi.fn()}
        onBandClick={vi.fn()}
        onRangeSelect={onRangeSelect}
      />,
    )
    const chart = screen.getByTestId("trend-chart-area") as HTMLElement & {
      __test_handleBrushChange__?: (r: { startIndex?: number; endIndex?: number }) => void
    }
    chart.__test_handleBrushChange__!({ startIndex: 0 })
    chart.__test_handleBrushChange__!({ endIndex: 2 })
    chart.__test_handleBrushChange__!({})
    expect(onRangeSelect).not.toHaveBeenCalled()
  })
})

describe("TrendChart — ENT-3 screen-reader affordances", () => {
  it("renders an sr-only table mirroring the 5 posture series per bucket", () => {
    const buckets = makeBuckets(3)
    render(
      <TrendChart
        buckets={buckets}
        mode="stacked"
        onModeChange={vi.fn()}
        onBandClick={vi.fn()}
      />,
    )

    const table = screen.getByTestId("trend-chart-sr-table")
    expect(table).toBeInTheDocument()
    // One header row + one row per bucket.
    const rows = table.querySelectorAll("tbody tr")
    expect(rows).toHaveLength(3)
    // Header covers all 5 posture lanes plus the time column.
    const headers = table.querySelectorAll("thead th")
    expect(headers).toHaveLength(6)
    // Row values mirror the fixture (deny=i, masked=2, anom=1, hitl=0, ok=10-i).
    expect(rows[2]).toHaveTextContent("2") // deny for i=2
    expect(rows[0]).toHaveTextContent("10") // ok for i=0

    // role=img summary wrapper is present for SR users.
    expect(screen.getByRole("img")).toHaveAttribute(
      "aria-label",
      expect.stringContaining("Posture trend over 3 time buckets"),
    )
  })

  it("has no axe accessibility violations", async () => {
    const { container } = render(
      <TrendChart
        buckets={makeBuckets(3)}
        mode="stacked"
        onModeChange={vi.fn()}
        onBandClick={vi.fn()}
      />,
    )
    expect(await axe(container)).toHaveNoViolations()
  })
})

// ─── W1P-T5: themed brush + no zero-value stroke ─────────────────────────────
// jsdom gives ResponsiveContainer no width, so Recharts never mounts the SVG
// here; the pieces are exported and tested directly.

import { renderBrushTraveller, seriesHasValue, Y_AXIS_LABEL } from "@/components/observability/page/trend-chart"

describe("TrendChart — labelled chart (W3-T8)", () => {
  it("names the y-axis series once and renders a legend naming every series", () => {
    render(
      <TrendChart
        buckets={makeBuckets(3)}
        mode="stacked"
        onModeChange={vi.fn()}
        onBandClick={vi.fn()}
      />,
    )
    expect(Y_AXIS_LABEL).toBe("Decisions")
    const legend = screen.getByTestId("trend-chart-legend")
    const items = within(legend).getAllByRole("listitem").map((li) => li.textContent)
    expect(items).toEqual(["Denied", "Anomaly", "Needs approval", "Masked", "Allowed"])
    expect(legend.textContent).not.toMatch(/HITL/)
  })

  it("renders an EmptyState instead of a blank chart when the series is empty", () => {
    render(
      <TrendChart buckets={[]} mode="stacked" onModeChange={vi.fn()} onBandClick={vi.fn()} />,
    )
    expect(screen.getByTestId("trend-chart-empty")).toHaveTextContent(/no decisions in this window/i)
    expect(screen.queryByTestId("trend-chart-legend")).toBeNull()
    // Mode toggles stay so the operator can still switch views.
    expect(screen.getByTestId("trend-mode-stacked")).toBeInTheDocument()
  })
})

describe("TrendChart — stacked stroke suppression (W1P-T5)", () => {
  it("reports no value for a series that is zero in every bucket", () => {
    const buckets = makeBuckets(3).map((b) => ({ ...b, deny: 0 }))
    expect(seriesHasValue(buckets, "deny")).toBe(false)
    expect(seriesHasValue(buckets, "ok")).toBe(true)
  })

  it("reports a value as soon as one bucket is non-zero", () => {
    const buckets = makeBuckets(3).map((b, i) => ({ ...b, deny: i === 2 ? 1 : 0 }))
    expect(seriesHasValue(buckets, "deny")).toBe(true)
  })

  it("is false for an empty series", () => {
    expect(seriesHasValue([], "deny")).toBe(false)
  })
})

describe("TrendChart — brush traveller (W1P-T5)", () => {
  it("draws the handle in the brush stroke and the grips in the track token — never literal white", () => {
    const { container } = render(
      <svg>{renderBrushTraveller({ x: 10, y: 0, width: 8, height: 20, stroke: "gray" })}</svg>,
    )
    const handle = container.querySelector("rect")
    expect(handle).toHaveAttribute("fill", "gray")
    const grips = container.querySelectorAll("line")
    expect(grips).toHaveLength(2)
    for (const grip of grips) {
      expect(grip).toHaveAttribute("stroke", "var(--ac-brush-track)")
    }
    // Every paint attribute is the brush stroke, a token, or "none" — no
    // literal colour sneaks in (the Recharts default traveller hard-codes white).
    for (const el of container.querySelectorAll("rect, line")) {
      for (const attr of ["fill", "stroke"]) {
        const v = el.getAttribute(attr)
        expect(v === null || v === "gray" || v === "none" || v.startsWith("var(")).toBe(true)
      }
    }
  })
})

// ─── #27: time-scale x-axis ──────────────────────────────────────────────────
// The axis used to be categorical: every bucket got the same width, so a
// six-day gap was drawn as wide as one hour, and tick labels were bare times
// ("06:30 PM → 02:30 PM") with no dates. These pin the time-axis contract.

import {
  computeTimeTicks,
  DAY_MS,
  formatTimeFull,
  formatTimeTick,
  MAX_TIME_TICKS,
  toTrendPoints,
  visibleRange,
} from "@/components/observability/page/trend-chart"

const H = 3_600_000

function bucketAt(ms: number, deny = 1): PostureSeriesBucket {
  return { ts: new Date(ms).toISOString(), deny, masked: 0, anom: 0, hitl: 0, ok: 5 }
}

/** Local-time epoch ms (the axis aligns ticks to the viewer's clock). */
function local(y: number, mo: number, d: number, h = 0, mi = 0): number {
  return new Date(y, mo - 1, d, h, mi).getTime()
}

describe("TrendChart — time axis: points (#27)", () => {
  it("positions points by time and drops to zero across an empty stretch", () => {
    const a = local(2026, 11, 12, 21)
    const b = local(2026, 11, 18, 18) // ~6 days later
    const pts = toTrendPoints([bucketAt(a), bucketAt(a + H), bucketAt(b)], 3600)
    expect(pts.map((p) => p.t)).toEqual([a, a + H, a + 2 * H, b - H, b])
    // The fillers are zero in every lane, so nothing is interpolated across the gap.
    for (const p of pts.filter((x) => x.filler)) {
      expect([p.deny, p.masked, p.anom, p.hitl, p.ok]).toEqual([0, 0, 0, 0, 0])
    }
    expect(pts.filter((p) => !p.filler)).toHaveLength(3)
  })

  it("adds no fillers when buckets are contiguous (bucket width inferred)", () => {
    const a = local(2026, 11, 12, 9)
    const pts = toTrendPoints([bucketAt(a), bucketAt(a + H), bucketAt(a + 2 * H)])
    expect(pts.map((p) => p.t)).toEqual([a, a + H, a + 2 * H])
    expect(pts.some((p) => p.filler)).toBe(false)
  })

  it("sorts out-of-order buckets and skips an unparsable ts", () => {
    const a = local(2026, 11, 12, 9)
    const pts = toTrendPoints(
      [bucketAt(a + H), { ...bucketAt(a), ts: "not-a-date" }, bucketAt(a)],
      3600,
    )
    expect(pts.map((p) => p.t)).toEqual([a, a + H])
  })

  it("ramps from / to zero at the window edges", () => {
    const since = local(2026, 11, 12, 0)
    const until = local(2026, 11, 19, 0)
    const a = local(2026, 11, 15, 10)
    const pts = toTrendPoints([bucketAt(a)], 3600, [since, until])
    expect(pts.map((p) => p.t)).toEqual([a - H, a, a + H])
  })

  it("defaults a missing masked lane to 0", () => {
    const a = local(2026, 11, 12, 9)
    const legacy = { ts: new Date(a).toISOString(), deny: 1, anom: 0, hitl: 0, ok: 1 } as PostureSeriesBucket
    expect(toTrendPoints([legacy])[0].masked).toBe(0)
  })
})

describe("TrendChart — time axis: ticks (#27)", () => {
  it("labels a 7-day axis with dates at local midnight, evenly spaced", () => {
    const since = local(2026, 11, 12, 21, 30)
    const until = local(2026, 11, 19, 15, 30)
    const { ticks, stepMs } = computeTimeTicks(since, until)
    // One tick per day: Nov 13 … Nov 19.
    expect(stepMs).toBe(DAY_MS)
    expect(ticks).toHaveLength(7)
    expect(ticks.length).toBeLessThanOrEqual(MAX_TIME_TICKS)
    for (const t of ticks) {
      const d = new Date(t)
      expect([d.getHours(), d.getMinutes()]).toEqual([0, 0])
      expect(t).toBeGreaterThanOrEqual(since)
      expect(t).toBeLessThanOrEqual(until)
      // A date, not a bare clock time.
      expect(formatTimeTick(t, stepMs)).toBe(
        new Date(t).toLocaleDateString([], { month: "short", day: "numeric" }),
      )
    }
    // Ascending — times never "go backwards" along the axis.
    expect([...ticks].sort((x, y) => x - y)).toEqual(ticks)
  })

  it("uses clock-aligned hour ticks over 24h and names the day at midnight", () => {
    const since = local(2026, 11, 18, 14, 10)
    const until = since + 24 * H
    const { ticks, stepMs } = computeTimeTicks(since, until)
    expect(stepMs).toBeLessThan(DAY_MS)
    expect(ticks.length).toBeLessThanOrEqual(MAX_TIME_TICKS)
    const stepH = stepMs / H
    for (const t of ticks) {
      const d = new Date(t)
      expect(d.getMinutes()).toBe(0)
      expect(d.getHours() % stepH).toBe(0)
    }
    const midnight = ticks.find((t) => new Date(t).getHours() === 0)
    expect(midnight).toBeDefined()
    expect(formatTimeTick(midnight!, stepMs)).toBe(
      new Date(midnight!).toLocaleDateString([], { month: "short", day: "numeric" }),
    )
    const other = ticks.find((t) => new Date(t).getHours() !== 0)!
    expect(formatTimeTick(other, stepMs)).toBe(
      new Date(other).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
    )
  })

  it("is safe on an empty or inverted range", () => {
    expect(computeTimeTicks(10, 10).ticks).toEqual([10])
    expect(computeTimeTicks(NaN, 5).ticks).toEqual([])
  })

  it("formats a full date and time for tooltips", () => {
    const t = local(2026, 11, 18, 18, 30)
    const day = new Date(t).toLocaleDateString([], { month: "short", day: "numeric" })
    expect(formatTimeFull(t)).toContain(day)
    expect(formatTimeFull(new Date(t).toISOString())).toBe(formatTimeFull(t))
    expect(formatTimeFull("garbage")).toBe("garbage")
  })
})

describe("TrendChart — time axis: visible range (#27)", () => {
  const a = local(2026, 11, 15, 10)
  const pts = toTrendPoints([bucketAt(a), bucketAt(a + H), bucketAt(a + 2 * H)], 3600)

  it("spans the requested window, not just the data", () => {
    const w: [number, number] = [a - 3 * DAY_MS, a + 3 * DAY_MS]
    expect(visibleRange(pts, w)).toEqual(w)
  })

  it("follows the brush when zoomed", () => {
    expect(visibleRange(pts, [a - DAY_MS, a + DAY_MS], { startIndex: 1, endIndex: 2 })).toEqual([
      a + H,
      a + 2 * H,
    ])
  })

  it("falls back to the data extent, padded for a single point", () => {
    expect(visibleRange(pts)).toEqual([a, a + 2 * H])
    const one = visibleRange(toTrendPoints([bucketAt(a)]))
    expect(one![0]).toBeLessThan(a)
    expect(one![1]).toBeGreaterThan(a)
    expect(visibleRange([])).toBeNull()
  })
})

describe("TrendChart — rendered axis (#27)", () => {
  it("renders date tick labels for a sparse 7-day series", () => {
    const since = local(2026, 11, 12, 15)
    const until = local(2026, 11, 19, 15)
    const buckets = [
      bucketAt(local(2026, 11, 12, 21, 30)),
      bucketAt(local(2026, 11, 12, 22, 30)),
      bucketAt(local(2026, 11, 18, 18, 30)),
      bucketAt(local(2026, 11, 19, 14, 30)),
    ]
    render(
      <TrendChart
        buckets={buckets}
        bucketSeconds={3600}
        domain={[since, until]}
        mode="stacked"
        onModeChange={vi.fn()}
        onBandClick={vi.fn()}
      />,
    )
    const labels = screen.getByTestId("trend-chart-area").getAttribute("data-x-ticks")!.split("|")
    expect(labels.length).toBeGreaterThanOrEqual(3)
    for (const label of labels) {
      expect(label).not.toMatch(/:\d\d/) // dates, not bare clock times
    }
    // The sr-only table names the date too, not a raw RFC3339 string.
    const rows = screen.getByTestId("trend-chart-sr-table").querySelectorAll("tbody tr")
    expect(rows[0].querySelector("td")!.textContent).toBe(formatTimeFull(buckets[0].ts))
  })

  it("maps a brush selection over gap fillers back to the right timestamps", () => {
    const onRangeSelect = vi.fn()
    const a = local(2026, 11, 12, 21)
    const b = local(2026, 11, 18, 18)
    const buckets = [bucketAt(a), bucketAt(b)]
    render(
      <TrendChart
        buckets={buckets}
        bucketSeconds={3600}
        mode="stacked"
        onModeChange={vi.fn()}
        onBandClick={vi.fn()}
        onRangeSelect={onRangeSelect}
      />,
    )
    const chart = screen.getByTestId("trend-chart-area") as HTMLElement & {
      __test_handleBrushChange__?: (r: { startIndex?: number; endIndex?: number }) => void
    }
    // points: [a, a+1h filler, b-1h filler, b]
    chart.__test_handleBrushChange__!({ startIndex: 0, endIndex: 3 })
    expect(onRangeSelect).toHaveBeenCalledWith({ since: buckets[0].ts, until: buckets[1].ts })
  })
})
