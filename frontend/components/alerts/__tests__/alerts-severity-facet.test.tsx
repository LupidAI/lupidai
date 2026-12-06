/**
 * EV-FE-ALERTS-LIST (A.4) — severity facet unit tests.
 */
import { render, screen, fireEvent } from "@testing-library/react"
import { describe, it, expect, vi } from "vitest"

import {
  AlertsSeverityFacet,
  type SeverityFilter,
} from "@/components/alerts/alerts-severity-facet"
import type { AlertSeverity } from "@/lib/types"

function counts(c: Partial<Record<AlertSeverity, number>> = {}): Record<
  AlertSeverity,
  number
> {
  return { critical: 0, warning: 0, info: 0, ...c }
}

describe("AlertsSeverityFacet", () => {
  it("renders all four facet buttons", () => {
    render(
      <AlertsSeverityFacet
        selected="all"
        counts={counts({ critical: 2, warning: 1, info: 0 })}
        onSelect={() => {}}
      />,
    )
    for (const sev of ["all", "critical", "warning", "info"] as const) {
      expect(
        screen.getByTestId(`alerts-severity-facet-${sev}`),
      ).toBeInTheDocument()
    }
  })

  it("renders per-severity counts and the 'all' total", () => {
    render(
      <AlertsSeverityFacet
        selected="all"
        counts={counts({ critical: 3, warning: 2, info: 1 })}
        onSelect={() => {}}
      />,
    )
    expect(
      screen.getByTestId("alerts-severity-facet-all-count"),
    ).toHaveTextContent("6")
    expect(
      screen.getByTestId("alerts-severity-facet-critical-count"),
    ).toHaveTextContent("3")
    expect(
      screen.getByTestId("alerts-severity-facet-warning-count"),
    ).toHaveTextContent("2")
    expect(
      screen.getByTestId("alerts-severity-facet-info-count"),
    ).toHaveTextContent("1")
  })

  it("marks the selected facet with aria-selected and data-active", () => {
    render(
      <AlertsSeverityFacet
        selected="critical"
        counts={counts({ critical: 1 })}
        onSelect={() => {}}
      />,
    )
    const critical = screen.getByTestId("alerts-severity-facet-critical")
    expect(critical).toHaveAttribute("aria-selected", "true")
    expect(critical).toHaveAttribute("data-active", "true")
    const all = screen.getByTestId("alerts-severity-facet-all")
    expect(all).toHaveAttribute("aria-selected", "false")
    expect(all).toHaveAttribute("data-active", "false")
  })

  it("calls onSelect with the clicked severity", async () => {
    const onSelect = vi.fn<(s: SeverityFilter) => void>()
    render(
      <AlertsSeverityFacet
        selected="all"
        counts={counts({ critical: 1 })}
        onSelect={onSelect}
      />,
    )
    fireEvent.click(screen.getByTestId("alerts-severity-facet-critical"))
    expect(onSelect).toHaveBeenCalledWith("critical")
  })
})
