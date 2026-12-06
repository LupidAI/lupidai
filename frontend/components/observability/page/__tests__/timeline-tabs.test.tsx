/**
 * TimelineTabs — Task 1.5 tests.
 *
 * Covers:
 *   1. Shows incidents content by default, displays "Incidents" label + count.
 *   2. onTabChange("signal") fires when the signal tab trigger is clicked.
 */
import { render, screen, fireEvent } from "@testing-library/react"
import { describe, it, expect, vi } from "vitest"
import { TimelineTabs } from "@/components/observability/page/timeline-tabs"

// ─── Tests ───────────────────────────────────────────────────────────────────

describe("TimelineTabs — default tab", () => {
  it("shows incidents content and displays Incidents label with count", () => {
    render(
      <TimelineTabs
        tab="incidents"
        onTabChange={vi.fn()}
        incidentsContent={<div data-testid="incidents-body">Incident list</div>}
        signalContent={<div data-testid="signal-body">Signal list</div>}
        allContent={<div data-testid="all-body">All events</div>}
        counts={{ incidents: 3, signal: 7, all: 10 }}
      />,
    )

    // Trigger renders with the count
    const trigger = screen.getByTestId("tab-trigger-incidents")
    expect(trigger).toBeInTheDocument()
    expect(trigger).toHaveTextContent("Incidents")
    expect(trigger).toHaveTextContent("3")

    // Incidents panel content is visible
    expect(screen.getByTestId("incidents-body")).toBeInTheDocument()
  })
})

describe("TimelineTabs — tab change interaction", () => {
  it("fires onTabChange('signal') when the signal tab trigger is clicked", () => {
    const onTabChange = vi.fn()

    render(
      <TimelineTabs
        tab="incidents"
        onTabChange={onTabChange}
        incidentsContent={<div>Incident list</div>}
        signalContent={<div>Signal list</div>}
        allContent={<div>All events</div>}
        counts={{ incidents: 3, signal: 7, all: 10 }}
      />,
    )

    fireEvent.click(screen.getByTestId("tab-trigger-signal"))

    expect(onTabChange).toHaveBeenCalledOnce()
    expect(onTabChange).toHaveBeenCalledWith("signal")
  })
})
