/**
 * MISSING-3 — EngineFleetRollup rendering.
 *
 * Guarantees:
 *   1. The fetched fleet-health counts render as tone-coded chips (total +
 *      in_sync / pending / stale / drifted / never_heartbeated).
 *   2. never_heartbeated is its OWN explicitly-labelled bucket.
 *   3. A non-zero stale/drifted count raises the fail-closed advisory banner.
 *   4. An all-in-sync fleet shows NO divergence banner.
 */
import { render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { afterEach, describe, expect, it, vi } from "vitest"

import type { EngineFleetHealth } from "@/lib/types"

const fleetMock = vi.fn<() => Promise<EngineFleetHealth>>()
vi.mock("@/lib/api", () => ({
  api: {
    agents: {
      engineFleetHealth: () => fleetMock(),
    },
  },
}))

import { EngineFleetRollup } from "@/components/engine-fleet-rollup"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const DIVERGING: EngineFleetHealth = {
  total: 10,
  in_sync: 5,
  pending: 1,
  stale: 2,
  drifted: 1,
  never_heartbeated: 1,
}

const HEALTHY: EngineFleetHealth = {
  total: 4,
  in_sync: 4,
  pending: 0,
  stale: 0,
  drifted: 0,
  never_heartbeated: 0,
}

describe("EngineFleetRollup", () => {
  afterEach(() => fleetMock.mockReset())

  it("renders all sync-state buckets including never_heartbeated", async () => {
    fleetMock.mockResolvedValue(DIVERGING)
    render(wrap(<EngineFleetRollup />))

    await waitFor(() => expect(screen.getByTestId("engine-fleet-total")).toBeInTheDocument())

    expect(screen.getByTestId("engine-fleet-total").textContent).toContain("10")
    expect(screen.getByTestId("engine-fleet-in-sync").textContent).toContain("5")
    expect(screen.getByTestId("engine-fleet-pending").textContent).toContain("1")
    expect(screen.getByTestId("engine-fleet-stale").textContent).toContain("2")
    expect(screen.getByTestId("engine-fleet-drifted").textContent).toContain("1")

    const never = screen.getByTestId("engine-fleet-never-heartbeated")
    expect(never.textContent).toContain("1")
    // Its OWN explicitly-labelled bucket, in plain words.
    expect(never.textContent?.toLowerCase()).toContain("never connected")
  })

  it("raises the fail-closed banner when engines are stale/drifted", async () => {
    fleetMock.mockResolvedValue(DIVERGING)
    render(wrap(<EngineFleetRollup />))

    // stale(2) + drifted(1) = 3 diverging.
    const banner = await screen.findByTestId("engine-fleet-banner")
    expect(banner.textContent).toContain("3 enforcement points")
  })

  it("O-1: counts offline devices in their own neutral bucket, outside the danger banner", async () => {
    fleetMock.mockResolvedValue({ ...HEALTHY, total: 6, offline: 2 })
    render(wrap(<EngineFleetRollup />))
    const offline = await screen.findByTestId("engine-fleet-offline")
    expect(offline.textContent).toContain("2")
    expect(offline.textContent?.toLowerCase()).toContain("offline")
    expect(screen.queryByTestId("engine-fleet-banner")).toBeNull()
    // The card covers endpoint devices too, not only web/PDP engines.
    expect(screen.getByTestId("engine-fleet-rollup").textContent).toMatch(/enrolled devices/i)
  })

  it("O-1: an empty fleet says so instead of a row of zeros", async () => {
    fleetMock.mockResolvedValue({ total: 0, in_sync: 0, pending: 0, stale: 0, drifted: 0, never_heartbeated: 0, offline: 0 })
    render(wrap(<EngineFleetRollup />))
    expect(await screen.findByTestId("engine-fleet-empty")).toBeInTheDocument()
    expect(screen.queryByTestId("engine-fleet-in-sync")).toBeNull()
  })

  it("shows no divergence banner for an all-in-sync fleet", async () => {
    fleetMock.mockResolvedValue(HEALTHY)
    render(wrap(<EngineFleetRollup />))

    await waitFor(() => expect(screen.getByTestId("engine-fleet-total")).toBeInTheDocument())
    expect(screen.queryByTestId("engine-fleet-banner")).toBeNull()
  })

  it("W6P-T5: zero buckets are neutral, non-zero buckets keep their tone", async () => {
    fleetMock.mockResolvedValue({ ...HEALTHY, total: 6, in_sync: 4, stale: 0, drifted: 2, offline: 0 })
    render(wrap(<EngineFleetRollup />))
    const drifted = await screen.findByTestId("engine-fleet-drifted")
    expect(drifted).toHaveAttribute("data-tone", "danger")
    expect(screen.getByTestId("engine-fleet-stale")).toHaveAttribute("data-tone", "neutral")
    expect(screen.getByTestId("engine-fleet-pending")).toHaveAttribute("data-tone", "neutral")
    expect(screen.getByTestId("engine-fleet-never-heartbeated")).toHaveAttribute("data-tone", "neutral")
    expect(screen.getByTestId("engine-fleet-in-sync")).toHaveAttribute("data-tone", "ok")
    // Each bucket says what it counts.
    expect(screen.getByTestId("engine-fleet-stale").getAttribute("title")).toBeTruthy()
  })

  it("W6P-T5: an all-zero row never shows red or amber", async () => {
    fleetMock.mockResolvedValue({ ...HEALTHY, total: 1, in_sync: 1, offline: 0 })
    render(wrap(<EngineFleetRollup />))
    await screen.findByTestId("engine-fleet-stale")
    for (const id of ["engine-fleet-stale", "engine-fleet-drifted", "engine-fleet-never-heartbeated", "engine-fleet-pending"]) {
      expect(screen.getByTestId(id)).toHaveAttribute("data-tone", "neutral")
    }
    expect(screen.queryByTestId("engine-fleet-unreachable-note")).toBeNull()
  })

  it("W6P-T5: offline / never-connected points point at Posture without claiming the counts match", async () => {
    fleetMock.mockResolvedValue({ ...HEALTHY, total: 2, in_sync: 1, never_heartbeated: 1, offline: 0 })
    render(wrap(<EngineFleetRollup />))
    const note = await screen.findByTestId("engine-fleet-unreachable-note")
    // never_heartbeated also counts policy engines, so the note says
    // "enforcement point", not "device".
    expect(note.textContent).toContain("1 enforcement point is offline or has never connected")
    expect(note.textContent).not.toMatch(/\bdevices? (is|are) offline/)
    // Posture's tile is devices-only and keyed on 24 h; the note scopes the
    // pointer to that rule instead of saying Posture counts these.
    expect(note.textContent).toContain("Devices with no check-in for 24 hours show under Posture → Policy out of date")
    expect(note.textContent).not.toMatch(/Posture counts (it|them)/)
  })

  it("W6P-T5: the unreachable note pluralises and sums offline + never connected", async () => {
    fleetMock.mockResolvedValue({ ...HEALTHY, total: 5, in_sync: 2, never_heartbeated: 1, offline: 2 })
    render(wrap(<EngineFleetRollup />))
    const note = await screen.findByTestId("engine-fleet-unreachable-note")
    expect(note.textContent).toContain("3 enforcement points are offline or have never connected")
  })

  it("W6P-T5: the Stale hint states the 2-minute threshold, not a time window", async () => {
    fleetMock.mockResolvedValue({ ...HEALTHY, total: 2, in_sync: 1, stale: 1, offline: 0 })
    render(wrap(<EngineFleetRollup />))
    const stale = await screen.findByTestId("engine-fleet-stale")
    expect(stale.getAttribute("title")).toBe("No check-in for over 2 minutes, so its policy can't be confirmed")
  })
})
