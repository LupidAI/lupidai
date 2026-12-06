/**
 * MergedEventTimeline — primitive renderer tests.
 *
 * EV-FE-FIRING-DETAIL (A.5). Asserts the pure-presentational contract:
 *   - Empty state renders when `items.length === 0`.
 *   - Rows with `href` render as `<a>` (deep-linkable).
 *   - Rows without `href` render as `<div>` (non-interactive).
 *   - `data-testid` defaults to `merged-event-timeline` and is overridable.
 */
import { render, screen } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"

// next/link → a passthrough <a> so we don't need a router context.
vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

import {
  MergedEventTimeline,
  type MergedEventItem,
} from "@/components/observability/merged-event-timeline"

const item = (over: Partial<MergedEventItem>): MergedEventItem => ({
  id: "row-1",
  ts: new Date(Date.now() - 60_000).toISOString(),
  kind: "audit",
  title: "audit row",
  ...over,
})

describe("MergedEventTimeline", () => {
  it("renders the empty state when items is empty", () => {
    render(<MergedEventTimeline items={[]} emptyHint="nothing here" />)
    const empty = screen.getByTestId("merged-event-timeline-empty")
    expect(empty).toBeInTheDocument()
    expect(empty).toHaveTextContent("nothing here")
  })

  it("renders a row with href as an <a> element", () => {
    render(
      <MergedEventTimeline
        items={[item({ id: "linked", href: "/audit?event=abc" })]}
      />,
    )
    const row = screen.getByTestId("merged-event-row-linked")
    expect(row.tagName).toBe("A")
    expect(row).toHaveAttribute("href", "/audit?event=abc")
  })

  it("renders a row without href as a non-interactive <div>", () => {
    render(<MergedEventTimeline items={[item({ id: "static" })]} />)
    const row = screen.getByTestId("merged-event-row-static")
    expect(row.tagName).toBe("DIV")
    expect(row).not.toHaveAttribute("href")
  })

  it("honours a custom data-testid", () => {
    render(
      <MergedEventTimeline
        items={[]}
        emptyHint="empty"
        data-testid="my-timeline"
      />,
    )
    expect(screen.getByTestId("my-timeline-empty")).toBeInTheDocument()
  })

  it("uses the default data-testid when no override is provided", () => {
    render(<MergedEventTimeline items={[item({ id: "r1" })]} />)
    expect(screen.getByTestId("merged-event-timeline")).toBeInTheDocument()
  })

  it("preserves caller-supplied row order (no internal sort)", () => {
    const rows = [
      item({ id: "z" }),
      item({ id: "a" }),
      item({ id: "m" }),
    ]
    render(<MergedEventTimeline items={rows} />)
    const renderedIds = screen
      .getAllByTestId(/merged-event-row-/)
      .map((el) => el.getAttribute("data-testid"))
    expect(renderedIds).toEqual([
      "merged-event-row-z",
      "merged-event-row-a",
      "merged-event-row-m",
    ])
  })
})
