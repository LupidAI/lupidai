/**
 * DATA-5 — useSseStream canonical SSE-hook unit tests.
 *
 * Mocks `globalThis.EventSource` with a tiny stub (addEventListener / close +
 * an emit helper). Asserts:
 *   - opens on enabled + url,
 *   - invokes onEvent for a named event AND the default `message` event,
 *   - closes on unmount,
 *   - does NOT open when enabled=false,
 *   - does NOT open when url is falsy,
 *   - self-heals a hard (CLOSED) onerror via a bounded reconnect.
 */
import { renderHook, act } from "@testing-library/react"
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"

import { useSseStream } from "@/hooks/use-sse-stream"

type Listener = (event: Event) => void

class FakeEventSource {
  static CLOSED = 2
  static CONNECTING = 0
  static OPEN = 1

  url: string
  withCredentials: boolean
  readyState = FakeEventSource.CONNECTING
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

  /** Test helper: dispatch a frame of `type` carrying `data`. */
  emit(type: string, data = ""): void {
    const event = new MessageEvent(type, { data })
    for (const cb of this.listeners.get(type) ?? []) cb(event)
  }
}

let constructed: FakeEventSource[]

beforeEach(() => {
  constructed = []
  ;(
    globalThis as unknown as {
      EventSource: typeof FakeEventSource
    }
  ).EventSource = FakeEventSource
})

afterEach(() => {
  vi.useRealTimers()
})

describe("useSseStream", () => {
  it("opens an EventSource with credentials when enabled + url present", () => {
    renderHook(() =>
      useSseStream({ url: "/api/v1/x/events", onEvent: vi.fn() }),
    )
    expect(constructed).toHaveLength(1)
    expect(constructed[0].url).toBe("/api/v1/x/events")
    expect(constructed[0].withCredentials).toBe(true)
  })

  it("invokes onEvent for the default message event", () => {
    const onEvent = vi.fn()
    renderHook(() => useSseStream({ url: "/api/v1/x/events", onEvent }))
    act(() => constructed[0].emit("message", "hello"))
    expect(onEvent).toHaveBeenCalledTimes(1)
    const [event, name] = onEvent.mock.calls[0]
    expect(name).toBe("message")
    expect((event as MessageEvent).data).toBe("hello")
  })

  it("invokes onEvent for a named event", () => {
    const onEvent = vi.fn()
    renderHook(() =>
      useSseStream({
        url: "/api/v1/x/events",
        onEvent,
        events: ["changed"],
      }),
    )
    act(() => constructed[0].emit("changed", "42"))
    expect(onEvent).toHaveBeenCalledTimes(1)
    const [event, name] = onEvent.mock.calls[0]
    expect(name).toBe("changed")
    expect((event as MessageEvent).data).toBe("42")
  })

  it("closes on unmount", () => {
    const { unmount } = renderHook(() =>
      useSseStream({ url: "/api/v1/x/events", onEvent: vi.fn() }),
    )
    const es = constructed[0]
    unmount()
    expect(es.close).toHaveBeenCalled()
  })

  it("does not open an EventSource when enabled=false", () => {
    renderHook(() =>
      useSseStream({
        url: "/api/v1/x/events",
        enabled: false,
        onEvent: vi.fn(),
      }),
    )
    expect(constructed).toHaveLength(0)
  })

  it("does not open an EventSource when url is falsy", () => {
    renderHook(() => useSseStream({ url: null, onEvent: vi.fn() }))
    expect(constructed).toHaveLength(0)
  })

  it("closes and schedules a bounded reconnect on a CLOSED onerror", () => {
    vi.useFakeTimers()
    renderHook(() => useSseStream({ url: "/api/v1/x/events", onEvent: vi.fn() }))
    const first = constructed[0]
    act(() => {
      first.readyState = FakeEventSource.CLOSED
      first.onerror?.(new Event("error"))
    })
    expect(first.close).toHaveBeenCalled()
    // Reconnect is deferred, not synchronous.
    expect(constructed).toHaveLength(1)
    act(() => vi.advanceTimersByTime(5_000))
    expect(constructed).toHaveLength(2)
    expect(constructed[1]).not.toBe(first)
  })

  it("does not reconnect on a CONNECTING onerror (native auto-retry)", () => {
    vi.useFakeTimers()
    renderHook(() => useSseStream({ url: "/api/v1/x/events", onEvent: vi.fn() }))
    const first = constructed[0]
    act(() => {
      first.readyState = FakeEventSource.CONNECTING
      first.onerror?.(new Event("error"))
    })
    act(() => vi.advanceTimersByTime(30_000))
    expect(constructed).toHaveLength(1)
    expect(first.close).not.toHaveBeenCalled()
  })
})
