import { fireEvent, render, screen } from "@testing-library/react"
import { describe, it, expect, vi } from "vitest"
import { axe } from "vitest-axe"

import {
  EventVolumeBar,
  bucketEvents,
  bucketTotal,
  normalizeVolumeOutcome,
  type VolumeBucket,
} from "@/components/charts/event-volume-bar"
import { INTENT_COLOR_VARS } from "@/components/charts/sparkline"
import { statusFor } from "@/lib/status"

const T0 = Date.parse("2026-11-12T10:00:00.000Z")
const iso = (offsetMin: number) => new Date(T0 + offsetMin * 60_000).toISOString()

describe("normalizeVolumeOutcome", () => {
  it("folds raw decision strings onto the stacked series", () => {
    expect(normalizeVolumeOutcome("allow")).toBe("allowed")
    expect(normalizeVolumeOutcome("Permit")).toBe("allowed")
    expect(normalizeVolumeOutcome("denied")).toBe("blocked")
    expect(normalizeVolumeOutcome("forbid")).toBe("blocked")
    expect(normalizeVolumeOutcome("would-block")).toBe("would_block")
    expect(normalizeVolumeOutcome("flagged")).toBe("would_block")
    expect(normalizeVolumeOutcome("held")).toBe("pending")
    expect(normalizeVolumeOutcome("observed")).toBe("observed")
    expect(normalizeVolumeOutcome("something_new")).toBe("other")
    expect(normalizeVolumeOutcome("")).toBe("other")
    expect(normalizeVolumeOutcome(undefined)).toBe("other")
  })

  it("agrees with the status registry for compound and HITL outcomes", () => {
    expect(normalizeVolumeOutcome("escalated")).toBe("pending")
    expect(normalizeVolumeOutcome("require_hitl")).toBe("pending")
    expect(normalizeVolumeOutcome("Require-HITL")).toBe("pending")
    expect(normalizeVolumeOutcome("denied_by_policy")).toBe("blocked")
    expect(normalizeVolumeOutcome("error")).toBe("blocked")
    expect(normalizeVolumeOutcome("failed")).toBe("blocked")
    expect(normalizeVolumeOutcome("redacted")).toBe("would_block")
  })

  it("maps every registry intent onto the matching series", () => {
    const cases = [
      "allow",
      "deny",
      "would_block",
      "pending",
      "observed",
      "denied_by_policy",
      "escalated",
      "require_hitl",
      "error",
      "something_new",
    ]
    const seriesFor = {
      ok: "allowed",
      danger: "blocked",
      warn: "would_block",
      pending: "pending",
      info: "observed",
      neutral: "other",
    } as const
    for (const raw of cases) {
      expect(normalizeVolumeOutcome(raw)).toBe(seriesFor[statusFor("outcome", raw).intent])
    }
  })
})

describe("pending colour", () => {
  it("uses the warn palette everywhere, as lib/status.ts does", () => {
    expect(INTENT_COLOR_VARS.pending).toEqual(INTENT_COLOR_VARS.warn)
  })

  it("the tooltip keeps awaiting approval apart from would block with the clock icon", () => {
    const buckets: VolumeBucket[] = [
      { start: iso(0), end: iso(1), counts: { would_block: 1, pending: 2 } },
    ]
    render(<EventVolumeBar buckets={buckets} />)
    fireEvent.pointerMove(screen.getByTestId("event-volume-bar-bucket-0"))
    const tip = screen.getByTestId("event-volume-bar-tooltip")
    expect(tip).toHaveTextContent("Would block / flagged")
    expect(tip).toHaveTextContent("Awaiting approval")
    expect(screen.getByTestId("event-volume-bar-tooltip-pending-icon")).toBeInTheDocument()
  })
})

describe("bucketEvents", () => {
  it("returns [] for no events and no range", () => {
    expect(bucketEvents([])).toEqual([])
    expect(bucketEvents([{ ts: "not a date", outcome: "allow" }])).toEqual([])
  })

  it("defaults to 48 buckets spanning min..max, with the max in the last bucket", () => {
    const out = bucketEvents([
      { ts: iso(0), outcome: "allow" },
      { ts: iso(48), outcome: "deny" },
    ])
    expect(out).toHaveLength(48)
    expect(out[0].start).toBe(iso(0))
    expect(out[47].end).toBe(iso(48))
    expect(out[0].counts).toEqual({ allowed: 1 })
    expect(out[47].counts).toEqual({ blocked: 1 })
    expect(out.reduce((s, b) => s + bucketTotal(b), 0)).toBe(2)
  })

  it("buckets are contiguous and equal-width", () => {
    const out = bucketEvents(
      [
        { ts: iso(0), outcome: "allow" },
        { ts: iso(60), outcome: "allow" },
      ],
      4,
    )
    expect(out.map((b) => [b.start, b.end])).toEqual([
      [iso(0), iso(15)],
      [iso(15), iso(30)],
      [iso(30), iso(45)],
      [iso(45), iso(60)],
    ])
  })

  it("an event exactly on a boundary goes into the later bucket", () => {
    const out = bucketEvents(
      [
        { ts: iso(0), outcome: "allow" },
        { ts: iso(30), outcome: "deny" },
        { ts: iso(60), outcome: "allow" },
      ],
      2,
    )
    expect(out[0].counts).toEqual({ allowed: 1 })
    expect(out[1].counts).toEqual({ blocked: 1, allowed: 1 })
  })

  it("pads a single instant to ±30s so the width is never zero", () => {
    const out = bucketEvents(
      [
        { ts: iso(5), outcome: "deny" },
        { ts: iso(5), outcome: "deny" },
      ],
      3,
    )
    expect(out).toHaveLength(3)
    expect(Date.parse(out[2].end) - Date.parse(out[0].start)).toBe(60_000)
    expect(out.reduce((s, b) => s + (b.counts.blocked ?? 0), 0)).toBe(2)
  })

  it("an explicit range yields empty slices with no events and skips out-of-range rows", () => {
    const empty = bucketEvents([], 6, { from: iso(0), to: iso(60) })
    expect(empty).toHaveLength(6)
    expect(empty.every((b) => bucketTotal(b) === 0)).toBe(true)

    const out = bucketEvents(
      [
        { ts: iso(-5), outcome: "allow" },
        { ts: iso(10), outcome: "allow" },
        { ts: iso(65), outcome: "allow" },
      ],
      6,
      { from: iso(0), to: iso(60) },
    )
    expect(out.reduce((s, b) => s + bucketTotal(b), 0)).toBe(1)
    expect(out[1].counts).toEqual({ allowed: 1 })
  })

  it("an inverted or empty explicit range returns []", () => {
    expect(bucketEvents([], 4, { from: iso(10), to: iso(10) })).toEqual([])
    expect(bucketEvents([], 4, { from: iso(10), to: iso(0) })).toEqual([])
  })

  it("clamps the bucket count to at least 1 and falls back to 48 when non-finite", () => {
    const ev = [
      { ts: iso(0), outcome: "allow" },
      { ts: iso(10), outcome: "allow" },
    ]
    expect(bucketEvents(ev, 0)).toHaveLength(1)
    expect(bucketEvents(ev, -3)).toHaveLength(1)
    expect(bucketEvents(ev, 2.7)).toHaveLength(2)
    expect(bucketEvents(ev, Number.NaN)).toHaveLength(48)
    expect(bucketEvents(ev, 1)[0].counts).toEqual({ allowed: 2 })
  })

  it("skips unparseable timestamps but keeps the rest", () => {
    const out = bucketEvents(
      [
        { ts: iso(0), outcome: "allow" },
        { ts: "garbage", outcome: "deny" },
        { ts: iso(10), outcome: "observed" },
      ],
      2,
    )
    expect(out[0].counts).toEqual({ allowed: 1 })
    expect(out[1].counts).toEqual({ observed: 1 })
  })
})

function sample(): VolumeBucket[] {
  return bucketEvents(
    [
      { ts: iso(0), outcome: "allow" },
      { ts: iso(12), outcome: "deny" },
      { ts: iso(15), outcome: "deny" },
      { ts: iso(39), outcome: "allow" },
    ],
    4,
  )
}

describe("EventVolumeBar", () => {
  it("renders an empty state for no buckets and a skeleton while loading", () => {
    const { rerender } = render(<EventVolumeBar buckets={[]} />)
    expect(screen.getByTestId("event-volume-bar-empty")).toHaveTextContent(
      "No events in this range",
    )
    rerender(<EventVolumeBar buckets={[]} loading />)
    expect(screen.getByTestId("event-volume-bar-loading")).toBeInTheDocument()
  })

  it("without onBrush the cells are not focusable buttons", () => {
    render(<EventVolumeBar buckets={sample()} />)
    expect(screen.queryAllByRole("button")).toHaveLength(0)
    expect(screen.getByTestId("event-volume-bar-bucket-0").tagName).toBe("DIV")
  })

  it("shows a tooltip with the bucket counts on hover", () => {
    render(<EventVolumeBar buckets={sample()} />)
    fireEvent.pointerMove(screen.getByTestId("event-volume-bar-bucket-1"))
    const tip = screen.getByTestId("event-volume-bar-tooltip")
    expect(tip).toHaveTextContent("Blocked")
    expect(tip).toHaveTextContent("2")
    fireEvent.pointerLeave(screen.getByTestId("event-volume-bar-cells"))
    expect(screen.queryByTestId("event-volume-bar-tooltip")).toBeNull()
  })

  it("a click brushes one bucket; a drag brushes the span", () => {
    const onBrush = vi.fn()
    const buckets = sample()
    render(<EventVolumeBar buckets={buckets} onBrush={onBrush} />)

    fireEvent.pointerDown(screen.getByTestId("event-volume-bar-bucket-2"))
    fireEvent.pointerUp(window)
    expect(onBrush).toHaveBeenLastCalledWith(buckets[2].start, buckets[2].end)

    fireEvent.pointerDown(screen.getByTestId("event-volume-bar-bucket-3"))
    fireEvent.pointerMove(screen.getByTestId("event-volume-bar-bucket-1"))
    expect(screen.getByTestId("event-volume-bar-bucket-2")).toHaveAttribute("data-selected", "true")
    fireEvent.pointerUp(window)
    expect(onBrush).toHaveBeenLastCalledWith(buckets[1].start, buckets[3].end)
    expect(onBrush).toHaveBeenCalledTimes(2)
  })

  it("is one tab stop; arrows move, Shift extends, Enter applies", () => {
    const onBrush = vi.fn()
    const buckets = sample()
    render(<EventVolumeBar buckets={buckets} onBrush={onBrush} />)

    const cells = screen.getAllByRole("button")
    expect(cells).toHaveLength(4)
    expect(cells.filter((c) => c.tabIndex === 0)).toHaveLength(1)
    expect(cells[3].tabIndex).toBe(0)

    cells[3].focus()
    fireEvent.keyDown(cells[3], { key: "ArrowLeft" })
    expect(document.activeElement).toBe(cells[2])
    fireEvent.keyDown(cells[2], { key: "Enter" })
    expect(onBrush).toHaveBeenLastCalledWith(buckets[2].start, buckets[2].end)

    fireEvent.keyDown(cells[2], { key: "ArrowLeft", shiftKey: true })
    fireEvent.keyDown(cells[1], { key: "ArrowLeft", shiftKey: true })
    expect(document.activeElement).toBe(cells[0])
    fireEvent.keyDown(cells[0], { key: " " })
    expect(onBrush).toHaveBeenLastCalledWith(buckets[0].start, buckets[2].end)

    fireEvent.keyDown(cells[0], { key: "End" })
    expect(document.activeElement).toBe(cells[3])
    fireEvent.keyDown(cells[3], { key: "ArrowRight", shiftKey: false })
    fireEvent.keyDown(cells[3], { key: "Escape" })
    expect(onBrush).toHaveBeenCalledTimes(2)
  })

  it("labels each bucket with its counts and mirrors them in an sr-only table", async () => {
    const { container } = render(
      <EventVolumeBar buckets={sample()} onBrush={() => {}} label="Event volume, last hour" />,
    )
    expect(screen.getAllByRole("button")[1]).toHaveAccessibleName(/2 events: 2 blocked/)
    expect(screen.getByRole("table", { name: "Event volume, last hour" })).toBeInTheDocument()
    expect(await axe(container)).toHaveNoViolations()
  })
})
