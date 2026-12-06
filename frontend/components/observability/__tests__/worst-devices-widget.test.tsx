/**
 * Phase 1 Task 1.1 — worst-devices widget tests.
 *
 * The widget is now a two-column container that composes
 * `<WorstDevicesList variant="lagging" />` and
 * `<WorstDevicesList variant="leading" />` — the underlying selectors
 * are covered by `worst-devices-list.test.tsx`. These tests lock the
 * widget's composition contract:
 *
 *  - both panels mount in the same render
 *  - the lagging panel shows the empty placeholder when there are no
 *    endpoint firings
 *  - the lagging panel renders rows (delegated to the list, which uses
 *    `worst-devices-list-row-<device_id>`)
 *  - the leading panel always renders its empty state until
 *    `posture.devices_health` is wired up in Phase 2
 */
import { render, screen } from "@testing-library/react"
import { describe, it, expect, vi } from "vitest"

import type { FiringSummary } from "@/lib/types"

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn() }),
}))

function firing(over: Partial<FiringSummary> = {}): FiringSummary {
  return {
    alert_id: "f1",
    rule_name: "Rule 1",
    project_id: "p1",
    project_name: "Proj 1",
    severity: "critical",
    status: "open",
    first_seen_at: "2026-06-01T11:00:00.000Z",
    last_seen_at: "2026-06-01T11:55:00.000Z",
    occurrence_count: 1,
    device_id: null,
    ...over,
  }
}

describe("WorstDevicesWidget", () => {
  it("titles the panels with glossary copy ('Most alerts', no 'firing') and a sans eyebrow", async () => {
    const { WorstDevicesWidget } = await import(
      "@/components/observability/worst-devices-widget"
    )
    render(<WorstDevicesWidget workspaceId="ws-1" firings={[firing()]} />)
    const lagging = screen.getByTestId("worst-devices-lagging-panel")
    expect(
      screen.getByRole("heading", { name: /most alerts/i }),
    ).toBeInTheDocument()
    expect(
      screen.getByRole("heading", { name: /trending suspicious/i }),
    ).toBeInTheDocument()
    // Widget-owned header copy must not say "fired"/"firing count".
    const headers = lagging.querySelectorAll("h2, h2 + span")
    for (const el of headers) expect(el.textContent).not.toMatch(/fir(ed|ing)/i)
    // Eyebrows are the design-system eyebrow, not mono.
    const eyebrow = screen.getByText(/by alert count/i)
    expect(eyebrow.className).toContain("font-sans")
    expect(eyebrow.className).not.toContain("font-mono")
  })

  it("renders both lagging and leading panels", async () => {
    const { WorstDevicesWidget } = await import(
      "@/components/observability/worst-devices-widget"
    )
    render(<WorstDevicesWidget workspaceId="ws-1" firings={[]} />)
    expect(
      screen.getByTestId("worst-devices-lagging-panel"),
    ).toBeInTheDocument()
    expect(
      screen.getByTestId("worst-devices-leading-panel"),
    ).toBeInTheDocument()
  })

  it("shows lagging empty state when firings is [] and leading empty state always (Phase 1)", async () => {
    const { WorstDevicesWidget } = await import(
      "@/components/observability/worst-devices-widget"
    )
    render(<WorstDevicesWidget workspaceId="ws-1" firings={[]} />)
    // Both panels render their own empty placeholder until Phase 2 lands.
    expect(
      screen.getAllByTestId("worst-devices-list-empty").length,
    ).toBeGreaterThanOrEqual(2)
    expect(
      screen.queryAllByTestId(/^worst-devices-list-row-/),
    ).toHaveLength(0)
  })

  it("delegates lagging rollup to the list (groups by device_id, excludes null)", async () => {
    const { WorstDevicesWidget } = await import(
      "@/components/observability/worst-devices-widget"
    )
    const firings: FiringSummary[] = [
      firing({
        alert_id: "a",
        device_id: "d1",
        project_id: "proj-1",
        severity: "critical",
        last_seen_at: "2026-06-02T00:00:00.000Z",
      }),
      firing({
        alert_id: "b",
        device_id: "d1",
        project_id: "proj-1",
        severity: "warning",
        last_seen_at: "2026-06-02T00:00:00.000Z",
      }),
      firing({
        alert_id: "c",
        device_id: "d2",
        project_id: "proj-2",
        severity: "critical",
        last_seen_at: "2026-06-02T00:00:00.000Z",
      }),
      // SDK-plane firing — must be filtered out (the widget is about endpoints).
      firing({
        alert_id: "d",
        device_id: null,
        project_id: "proj-3",
        severity: "critical",
        last_seen_at: "2026-06-02T00:00:00.000Z",
      }),
    ]

    render(<WorstDevicesWidget workspaceId="ws-1" firings={firings} />)

    const rows = screen.getAllByTestId(/^worst-devices-list-row-/)
    expect(rows).toHaveLength(2)
    expect(rows[0]).toHaveAttribute("data-testid", "worst-devices-list-row-d1")
    expect(rows[1]).toHaveAttribute("data-testid", "worst-devices-list-row-d2")
  })

  it("caps the rendered lagging list at the top 10 devices", async () => {
    const { WorstDevicesWidget } = await import(
      "@/components/observability/worst-devices-widget"
    )
    const firings: FiringSummary[] = Array.from({ length: 15 }, (_, i) =>
      firing({
        alert_id: `f${i}`,
        device_id: `device-${i}`,
        project_id: "proj-1",
      }),
    )

    render(<WorstDevicesWidget workspaceId="ws-1" firings={firings} />)

    const rows = screen.getAllByTestId(/^worst-devices-list-row-/)
    expect(rows).toHaveLength(10)
  })
})
