/**
 * M7 — useSessionIdle must keep sliding the server-side idle clock for an
 * ACTIVE user even though useSession()'s `update` changes identity on every
 * session refetch (previously each change re-ran the effect and reset the
 * clocks, so the bump rarely fired and active users hit the 30-min cutoff).
 */
import { act, renderHook } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

const sessionState: { status: string; update: () => Promise<unknown> } = {
  status: "authenticated",
  update: vi.fn(async () => null),
}
vi.mock("next-auth/react", () => ({
  useSession: () => sessionState,
}))

// N18: route changes count as activity. Controlled via a mutable pathname.
const navState: { pathname: string | null } = { pathname: "/a" }
vi.mock("next/navigation", () => ({
  usePathname: () => navState.pathname,
}))

import { useSessionIdle } from "@/hooks/use-session-idle"

beforeEach(() => {
  vi.useFakeTimers()
})
afterEach(() => {
  vi.useRealTimers()
})

describe("useSessionIdle", () => {
  it("bumps on the first tick after real activity following mount", () => {
    const update = vi.fn(async () => null)
    sessionState.update = update
    renderHook(() => useSessionIdle())

    act(() => {
      window.dispatchEvent(new Event("click"))
      vi.advanceTimersByTime(60_000)
    })
    expect(update).toHaveBeenCalledTimes(1)
  })

  it("does not bump without interaction", () => {
    const update = vi.fn(async () => null)
    sessionState.update = update
    renderHook(() => useSessionIdle())
    act(() => {
      vi.advanceTimersByTime(20 * 60_000)
    })
    expect(update).not.toHaveBeenCalled()
  })

  it("N18: a client-side route change counts as activity and bumps on the next tick", () => {
    const update = vi.fn(async () => null)
    sessionState.update = update
    navState.pathname = "/workspaces/a"
    const { rerender } = renderHook(() => useSessionIdle())
    // No DOM interaction at all — only a navigation (automation / link click
    // handled by Next's router without a window-level event we listen to).
    navState.pathname = "/workspaces/a/projects/b"
    rerender()
    act(() => {
      vi.advanceTimersByTime(60_000)
    })
    expect(update).toHaveBeenCalledTimes(1)
    navState.pathname = "/a"
  })

  it("keeps bumping for an active user even when `update` changes identity every refetch", () => {
    const calls: number[] = []
    const { rerender } = renderHook(() => useSessionIdle())
    // Simulate 25 minutes: a SessionProvider refetch (new `update` identity)
    // every 5 minutes, and user activity every minute.
    for (let minute = 1; minute <= 25; minute++) {
      if (minute % 5 === 0) {
        sessionState.update = vi.fn(async () => {
          calls.push(minute)
          return null
        })
        rerender()
      }
      act(() => {
        window.dispatchEvent(new Event("mousemove"))
        vi.advanceTimersByTime(60_000)
      })
    }
    // At least one bump per 5-minute window after the first refetch.
    expect(calls.length).toBeGreaterThanOrEqual(4)
  })
})
