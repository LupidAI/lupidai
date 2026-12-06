/**
 * HITL-FE-B — useHitlSse isolated unit tests.
 *
 * Mirrors `use-alerts-stream.test.tsx`. Asserts:
 *   - opens a project-scoped `/hitl/events` EventSource with credentials,
 *   - invalidates `hitlKeys.root(ws, p)` on a message,
 *   - close + setTimeout reconnect on a hard (CLOSED) onerror,
 *   - closes on unmount and does not reconnect,
 *   - opens nothing when `enabled=false`.
 */
import { renderHook, act } from "@testing-library/react"
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"

import { useHitlSse } from "@/hooks/use-hitl-sse"
import { hitlKeys } from "@/lib/query-keys"

type Listener = (event: Event) => void

interface FakeEventSource {
  url: string
  withCredentials: boolean
  onerror: ((event: Event) => void) | null
  onopen: (() => void) | null
  readyState: number
  close: () => void
  addEventListener: (type: string, cb: Listener) => void
  /** Test helper: dispatch a default `message` frame. */
  emitMessage: () => void
}

let lastEventSource: FakeEventSource | null = null
let eventSourceConstructed = 0

function MockEventSource(
  this: void,
  url: string,
  init?: EventSourceInit,
): FakeEventSource {
  const listeners = new Map<string, Set<Listener>>()
  const es: FakeEventSource = {
    url,
    withCredentials: init?.withCredentials ?? false,
    onerror: null,
    onopen: null,
    // 2 === EventSource.CLOSED — the reconnect path keys off this.
    readyState: 2,
    close: vi.fn(),
    addEventListener: (type, cb) => {
      const set = listeners.get(type) ?? new Set<Listener>()
      set.add(cb)
      listeners.set(type, set)
    },
    emitMessage: () => {
      const event = new MessageEvent("message", { data: "" })
      for (const cb of listeners.get("message") ?? []) cb(event)
    },
  }
  eventSourceConstructed += 1
  lastEventSource = es
  return es
}

let qc: QueryClient

function wrapper({ children }: { children: ReactNode }) {
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

beforeEach(() => {
  lastEventSource = null
  eventSourceConstructed = 0
  qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
  })
  ;(
    globalThis as unknown as {
      EventSource: new (url: string, init?: EventSourceInit) => FakeEventSource
    }
  ).EventSource = MockEventSource as unknown as new (
    url: string,
    init?: EventSourceInit,
  ) => FakeEventSource
  ;(
    globalThis as unknown as { EventSource: { CLOSED: number } }
  ).EventSource.CLOSED = 2
})

afterEach(() => {
  vi.useRealTimers()
})

describe("useHitlSse", () => {
  it("opens a project-scoped /hitl/events EventSource with credentials", () => {
    renderHook(() => useHitlSse({ workspaceId: "ws", projectId: "p" }), {
      wrapper,
    })
    expect(eventSourceConstructed).toBe(1)
    expect(lastEventSource?.url).toBe(
      "/api/v1/workspaces/ws/projects/p/hitl/events",
    )
    expect(lastEventSource?.withCredentials).toBe(true)
  })

  it("invalidates the HITL root prefix on a message", () => {
    const invalidateSpy = vi.spyOn(qc, "invalidateQueries")
    renderHook(() => useHitlSse({ workspaceId: "ws", projectId: "p" }), {
      wrapper,
    })
    act(() => {
      lastEventSource?.emitMessage()
    })
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: hitlKeys.root("ws", "p"),
    })
  })

  it("closes and schedules a reconnect on a CLOSED onerror (NOT synchronous)", () => {
    vi.useFakeTimers()
    renderHook(() => useHitlSse({ workspaceId: "ws", projectId: "p" }), {
      wrapper,
    })
    const firstEs = lastEventSource
    act(() => {
      firstEs?.onerror?.(new Event("error"))
    })
    expect(firstEs?.close).toHaveBeenCalled()
    expect(eventSourceConstructed).toBe(1)
    act(() => {
      vi.advanceTimersByTime(5_000)
    })
    expect(eventSourceConstructed).toBe(2)
    expect(lastEventSource).not.toBe(firstEs)
  })

  it("closes on unmount and does not reconnect", () => {
    vi.useFakeTimers()
    const { unmount } = renderHook(
      () => useHitlSse({ workspaceId: "ws", projectId: "p" }),
      { wrapper },
    )
    const es = lastEventSource
    unmount()
    expect(es?.close).toHaveBeenCalled()
    act(() => {
      es?.onerror?.(new Event("error"))
      vi.advanceTimersByTime(10_000)
    })
    expect(eventSourceConstructed).toBe(1)
  })

  it("does not open an EventSource when enabled=false", () => {
    renderHook(
      () => useHitlSse({ workspaceId: "ws", projectId: "p", enabled: false }),
      { wrapper },
    )
    expect(eventSourceConstructed).toBe(0)
  })
})
