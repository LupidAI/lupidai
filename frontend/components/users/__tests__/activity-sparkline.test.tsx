/**
 * ActivitySparkline — ENT-3 screen-reader affordance tests.
 *
 * Covers:
 *   1. Renders a visually-hidden data table mirroring the per-day
 *      total_users series (one row per bucket).
 *   2. The rendered tree has no axe accessibility violations.
 *
 * useOutcomeColors reads CSS vars in an effect and returns null on the first
 * render (before which the sr-table is not drawn). Mock it to return resolved
 * colors so the chart + sr-table branch renders synchronously.
 */
import { render, screen } from "@testing-library/react"
import { describe, it, expect, vi } from "vitest"
import { axe } from "vitest-axe"

import { ActivitySparkline } from "@/components/users/activity-sparkline"
import type { UserAnalyticsBucket } from "@/lib/types"

vi.mock("@/hooks/use-outcome-colors", () => ({
  useOutcomeColors: () => ({ allow: "#3A7045", deny: "#A83828", flag: "#9A7020" }),
}))

function makeBuckets(count = 3): UserAnalyticsBucket[] {
  return Array.from({ length: count }, (_, i) => ({
    date: `2026-07-${String(i + 1).padStart(2, "0")}`,
    total_users: 10 + i,
    anonymous_users: 1,
    service_users: 2,
    human_users: 7 + i,
    total_sessions: 5,
    total_requests: 20,
    total_tool_calls: 3,
  }))
}

describe("ActivitySparkline — ENT-3 screen-reader affordances", () => {
  it("renders an sr-only table mirroring the per-day total_users series", () => {
    render(<ActivitySparkline buckets={makeBuckets(3)} />)

    const table = screen.getByTestId("activity-sparkline-sr-table")
    expect(table).toBeInTheDocument()
    // Header + one row per bucket.
    const rows = table.querySelectorAll("tbody tr")
    expect(rows).toHaveLength(3)
    // Numbers match the fixture.
    expect(rows[0]).toHaveTextContent("2026-07-01")
    expect(rows[0]).toHaveTextContent("10")
    expect(rows[2]).toHaveTextContent("12")

    // The role=img wrapper summarises the series for SR users.
    expect(screen.getByRole("img")).toHaveAttribute(
      "aria-label",
      expect.stringContaining("Total users over 3 days"),
    )
  })

  it("has no axe accessibility violations", async () => {
    const { container } = render(<ActivitySparkline buckets={makeBuckets(3)} />)
    expect(await axe(container)).toHaveNoViolations()
  })
})
