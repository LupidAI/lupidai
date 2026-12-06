import { describe, expect, it } from "vitest"
import { render, screen } from "@testing-library/react"

import { LiveStatus, liveState } from "@/components/alerts/threat-monitor/live-status"

describe("liveState (W6-T9)", () => {
  it("separates a first connect from a drop", () => {
    expect(liveState(true)).toBe("live")
    expect(liveState(false, false, false)).toBe("connecting")
    expect(liveState(false, false, true)).toBe("reconnecting")
    expect(liveState(false, true, false)).toBe("paused")
    expect(liveState(false, true, true)).toBe("paused")
    // Two-argument callers keep the old mapping.
    expect(liveState(false)).toBe("reconnecting")
  })
})

describe("LiveStatus", () => {
  it("shows Connecting… until the stream first opens", () => {
    render(<LiveStatus connected={false} />)
    const s = screen.getByTestId("alerts-live-status")
    expect(s).toHaveTextContent("Connecting…")
    expect(s).toHaveAttribute("data-live-state", "connecting")
  })

  it("shows Reconnecting… only after the stream was live", () => {
    const { rerender } = render(<LiveStatus connected />)
    expect(screen.getByTestId("alerts-live-status")).toHaveAttribute("data-live-state", "live")
    rerender(<LiveStatus connected={false} />)
    const s = screen.getByTestId("alerts-live-status")
    expect(s).toHaveTextContent("Reconnecting…")
    expect(s).toHaveAttribute("data-live-state", "reconnecting")
  })

  it("settles on 'Live updates unavailable' once the page stops retrying", () => {
    render(<LiveStatus connected={false} paused />)
    const s = screen.getByTestId("alerts-live-status")
    expect(s).toHaveTextContent("Live updates unavailable — refresh to update")
    expect(s).toHaveAttribute("data-live-state", "paused")
    expect(s.querySelector(".animate-spin")).toBeNull()
  })
})
