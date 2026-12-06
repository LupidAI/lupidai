/**
 * useObservabilityState — Task 1.1 tests.
 *
 * Covers:
 *   1. Defaults (since=24h, tab=incidents, trend=stacked) when URL + localStorage are empty.
 *   2. URL param reading (since, tab, trend, fleet multi-value, panel encoding).
 *   3. addChip — multivalued types append; project replaces.
 *   4. removeChip — removes the targeted chip, leaves others intact.
 *   5. setSince — writes URL, persists to localStorage, clears `until`.
 */
import { renderHook, act } from "@testing-library/react"
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"

// ─── Mocks ──────────────────────────────────────────────────────────────────

const replaceMock = vi.fn()
let paramsBag: Record<string, string | string[]> = {}

/**
 * Build a minimal URLSearchParams-like object from `paramsBag`.
 * `get` returns a single string; `getAll` returns an array.
 */
function buildParams(bag: Record<string, string | string[]>) {
  return {
    get(key: string): string | null {
      const v = bag[key]
      if (v === undefined) return null
      return Array.isArray(v) ? v[0] : v
    },
    getAll(key: string): string[] {
      const v = bag[key]
      if (v === undefined) return []
      return Array.isArray(v) ? v : [v]
    },
    toString() {
      const p = new URLSearchParams()
      for (const [k, v] of Object.entries(bag)) {
        if (Array.isArray(v)) {
          for (const item of v) p.append(k, item)
        } else {
          p.set(k, v)
        }
      }
      return p.toString()
    },
  }
}

vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: replaceMock }),
  usePathname: () => "/ws/test-ws/observability",
  useSearchParams: () => buildParams(paramsBag),
}))

// Import AFTER mock registration (vitest hoists vi.mock to top).
import {
  useObservabilityState,
  type Chip,
} from "@/components/observability/page/use-observability-state"

// ─── Helpers ─────────────────────────────────────────────────────────────────

/** Read a key from the vitest jsdom localStorage. */
function localGet(key: string): string | null {
  return window.localStorage.getItem(key)
}

// ─── Setup ───────────────────────────────────────────────────────────────────

beforeEach(() => {
  paramsBag = {}
  replaceMock.mockReset()
  window.localStorage.clear()
})

afterEach(() => {
  vi.restoreAllMocks()
})

// ─── Tests ───────────────────────────────────────────────────────────────────

describe("useObservabilityState — defaults", () => {
  it("returns hardcoded defaults when URL and localStorage are empty", () => {
    const { result } = renderHook(() => useObservabilityState())
    const { state } = result.current

    expect(state.since).toBe("24h")
    expect(state.tab).toBe("incidents")
    expect(state.trend).toBe("stacked")
    expect(state.until).toBeNull()
    expect(state.project).toBeNull()
    expect(state.fleet).toEqual([])
    expect(state.endpoint).toEqual([])
    expect(state.kind).toEqual([])
    expect(state.panel).toBeNull()
  })
})

describe("useObservabilityState — URL reading", () => {
  it("prefers URL values over defaults", () => {
    paramsBag = {
      since: "7d",
      tab: "signal",
      trend: "multiline",
      fleet: ["fleet-a", "fleet-b"],
      panel: "firing:abc-123",
    }

    const { result } = renderHook(() => useObservabilityState())
    const { state } = result.current

    expect(state.since).toBe("7d")
    expect(state.tab).toBe("signal")
    expect(state.trend).toBe("multiline")
    expect(state.fleet).toEqual(["fleet-a", "fleet-b"])
    expect(state.panel).toEqual({ kind: "firing", id: "abc-123" })
  })

  it("parses endpoint panel reference correctly", () => {
    paramsBag = { panel: "endpoint:dev-999" }

    const { result } = renderHook(() => useObservabilityState())
    expect(result.current.state.panel).toEqual({ kind: "endpoint", id: "dev-999" })
  })

  it("falls back to localStorage sticky when URL param is absent", () => {
    window.localStorage.setItem("observability:lastHorizon", "1h")
    window.localStorage.setItem("observability:lastTrend", "multiline")
    window.localStorage.setItem("observability:lastTab", "all")

    const { result } = renderHook(() => useObservabilityState())
    const { state } = result.current

    expect(state.since).toBe("1h")
    expect(state.trend).toBe("multiline")
    expect(state.tab).toBe("all")
  })
})

describe("useObservabilityState — addChip", () => {
  it("appends a fleet chip and updates URL", () => {
    const { result } = renderHook(() => useObservabilityState())

    act(() => {
      result.current.addChip({ type: "fleet", value: "fleet-x" })
    })

    expect(replaceMock).toHaveBeenCalledOnce()
    const url: string = replaceMock.mock.calls[0][0]
    expect(url).toContain("fleet=fleet-x")
  })

  it("deduplicates when the same chip is added twice", () => {
    paramsBag = { fleet: "fleet-x" }
    const { result } = renderHook(() => useObservabilityState())

    act(() => {
      result.current.addChip({ type: "fleet", value: "fleet-x" })
    })

    const url: string = replaceMock.mock.calls[0][0]
    const hits = (url.match(/fleet=fleet-x/g) ?? []).length
    expect(hits).toBe(1)
  })

  it("replaces project (single-value) when addChip is called again", () => {
    paramsBag = { project: "proj-old" }
    const { result } = renderHook(() => useObservabilityState())

    act(() => {
      result.current.addChip({ type: "project", value: "proj-new" })
    })

    const url: string = replaceMock.mock.calls[0][0]
    expect(url).toContain("project=proj-new")
    expect(url).not.toContain("proj-old")
  })
})

describe("useObservabilityState — removeChip", () => {
  it("removes the targeted fleet chip, leaving others intact", () => {
    paramsBag = { fleet: ["fleet-a", "fleet-b", "fleet-c"] }
    const { result } = renderHook(() => useObservabilityState())

    act(() => {
      result.current.removeChip({ type: "fleet", value: "fleet-b" })
    })

    const url: string = replaceMock.mock.calls[0][0]
    expect(url).toContain("fleet=fleet-a")
    expect(url).toContain("fleet=fleet-c")
    expect(url).not.toContain("fleet-b")
  })

  it("removes the project chip entirely", () => {
    paramsBag = { project: "proj-123" }
    const { result } = renderHook(() => useObservabilityState())

    act(() => {
      result.current.removeChip({ type: "project", value: "proj-123" })
    })

    const url: string = replaceMock.mock.calls[0][0]
    expect(url).not.toContain("project")
  })
})

describe("useObservabilityState — setSince", () => {
  it("writes the new horizon to URL and persists to localStorage", () => {
    const { result } = renderHook(() => useObservabilityState())

    act(() => {
      result.current.setSince("7d")
    })

    expect(replaceMock).toHaveBeenCalledOnce()
    const url: string = replaceMock.mock.calls[0][0]
    expect(url).toContain("since=7d")
    expect(localGet("observability:lastHorizon")).toBe("7d")
  })

  it("clears `until` when setSince is called (range mode ended)", () => {
    paramsBag = { since: "24h", until: "2026-06-05T12:00:00Z" }
    const { result } = renderHook(() => useObservabilityState())

    act(() => {
      result.current.setSince("1h")
    })

    const url: string = replaceMock.mock.calls[0][0]
    expect(url).not.toContain("until=")
  })
})

describe("useObservabilityState — setTab / setTrend", () => {
  it("setTab writes URL and persists sticky", () => {
    const { result } = renderHook(() => useObservabilityState())

    act(() => {
      result.current.setTab("all")
    })

    const url: string = replaceMock.mock.calls[0][0]
    expect(url).toContain("tab=all")
    expect(localGet("observability:lastTab")).toBe("all")
  })

  it("setTrend writes URL and persists sticky", () => {
    const { result } = renderHook(() => useObservabilityState())

    act(() => {
      result.current.setTrend("multiline")
    })

    const url: string = replaceMock.mock.calls[0][0]
    expect(url).toContain("trend=multiline")
    expect(localGet("observability:lastTrend")).toBe("multiline")
  })
})

describe("useObservabilityState — openPanel / closePanel", () => {
  it("openPanel encodes firing panel into URL", () => {
    const { result } = renderHook(() => useObservabilityState())

    act(() => {
      result.current.openPanel({ kind: "firing", id: "evt-456" })
    })

    const url: string = replaceMock.mock.calls[0][0]
    expect(url).toContain("panel=firing%3Aevt-456")
  })

  it("closePanel removes the panel param", () => {
    paramsBag = { panel: "firing:evt-456" }
    const { result } = renderHook(() => useObservabilityState())

    act(() => {
      result.current.closePanel()
    })

    const url: string = replaceMock.mock.calls[0][0]
    expect(url).not.toContain("panel")
  })
})

describe("useObservabilityState — setRange", () => {
  it("sets both since and until in URL, clears sticky until (no sticky for until)", () => {
    const { result } = renderHook(() => useObservabilityState())

    act(() => {
      result.current.setRange("2026-06-01T00:00:00Z", "2026-06-05T00:00:00Z")
    })

    const url: string = replaceMock.mock.calls[0][0]
    expect(url).toContain("since=2026-06-01T00")
    expect(url).toContain("until=2026-06-05T00")
  })
})
