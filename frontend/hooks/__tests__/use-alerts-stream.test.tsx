/**
 * EV-FE-ALERTS-LIST (A.4) — useAlertsStream isolated unit tests.
 *
 * Asserts the canonical reconnect pattern (close + setTimeout on a hard
 * CLOSED onerror) so a future refactor that drops the reconnect can't
 * ship silently and re-introduce the SSE-freeze symptom called out in
 * `frontend/CLAUDE.md`.
 *
 * As of DATA-5 the hook delegates its EventSource lifecycle to the
 * canonical `useSseStream`, which listens via `addEventListener("message")`,
 * flips connected on `onopen`, and only reconnects when the errored source
 * is in `readyState === EventSource.CLOSED`. The mock mirrors that
 * contract.
 */
import { renderHook, act } from "@testing-library/react"
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"
import {
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query"
import type { ReactNode } from "react"

import { useAlertsStream } from "@/hooks/use-alerts-stream"

type Listener = (event: Event) => void

class FakeEventSource {
  static CLOSED = 2
  static CONNECTING = 0
  static OPEN = 1

  url: string
  withCredentials: boolean
  // Start CLOSED so a fired onerror takes the reconnect path unless a
  // test overrides it (matches the hard-close scenario we self-heal).
  readyState = FakeEventSource.CLOSED
  onopen: (() => void) | null = null
  onerror: ((event: Event) => void) | null = null
  close = vi.fn()
  private listeners = new Map<string, Set<Listener>>()

  constructor(url: string, init?: EventSourceInit) {
    this.url = url
    this.withCredentials = init?.withCredentials ?? false
    constructed.push(this)
  }

  addEventListener(type: string, cb: Listener): void {
    const set = this.listeners.get(type) ?? new Set<Listener>()
    set.add(cb)
    this.listeners.set(type, set)
  }

  emit(type: string, data = ""): void {
    const event = new MessageEvent(type, { data })
    for (const cb of this.listeners.get(type) ?? []) cb(event)
  }
}

let constructed: FakeEventSource[]

function wrapper({ children }: { children: ReactNode }) {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false },
    },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

beforeEach(() => {
  constructed = []
  ;(
    globalThis as unknown as { EventSource: typeof FakeEventSource }
  ).EventSource = FakeEventSource
})

afterEach(() => {
  vi.useRealTimers()
})

describe("useAlertsStream", () => {
  it("opens an EventSource pointing at the workspace-scoped /alerts/events", () => {
    renderHook(
      () => useAlertsStream({ workspaceId: "ws", projectId: "p" }),
      { wrapper },
    )
    expect(constructed).toHaveLength(1)
    expect(constructed[0].url).toBe("/api/v1/workspaces/ws/alerts/events")
  })

  it("reports connected=true after onopen, false after onerror", () => {
    const { result } = renderHook(
      () => useAlertsStream({ workspaceId: "ws", projectId: "p" }),
      { wrapper },
    )
    expect(result.current.connected).toBe(false)
    act(() => {
      constructed[0].onopen?.()
    })
    expect(result.current.connected).toBe(true)
    act(() => {
      constructed[0].onerror?.({} as Event)
    })
    expect(result.current.connected).toBe(false)
  })

  it("closes and schedules a reconnect on onerror (NOT synchronous)", () => {
    vi.useFakeTimers()
    renderHook(
      () => useAlertsStream({ workspaceId: "ws", projectId: "p" }),
      { wrapper },
    )

    expect(constructed).toHaveLength(1)
    const firstEs = constructed[0]
    act(() => {
      firstEs.onerror?.({} as Event)
    })
    expect(firstEs.close).toHaveBeenCalled()
    // Synchronously: still only one constructed.
    expect(constructed).toHaveLength(1)

    // Advance past the 4s reconnect delay.
    act(() => {
      vi.advanceTimersByTime(4_000)
    })
    expect(constructed).toHaveLength(2)
    // Fresh EventSource instance (i.e. not the closed one).
    expect(constructed[1]).not.toBe(firstEs)
  })

  it("closes the EventSource on unmount and does not reconnect", () => {
    vi.useFakeTimers()
    const { unmount } = renderHook(
      () => useAlertsStream({ workspaceId: "ws", projectId: "p" }),
      { wrapper },
    )
    const es = constructed[0]
    unmount()
    expect(es.close).toHaveBeenCalled()
    // A pending reconnect after unmount must NOT fire.
    act(() => {
      es.onerror?.({} as Event)
      vi.advanceTimersByTime(10_000)
    })
    expect(constructed).toHaveLength(1)
  })

  it("does not open an EventSource when enabled=false", () => {
    renderHook(
      () =>
        useAlertsStream({
          workspaceId: "ws",
          projectId: "p",
          enabled: false,
        }),
      { wrapper },
    )
    expect(constructed).toHaveLength(0)
  })
})
