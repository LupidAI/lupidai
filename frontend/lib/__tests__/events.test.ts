/**
 * R12c (issue #4 WS6) — the client half of the unified events API: query
 * building, live merge, CSV export (incl. formula-injection guard), export
 * paging, window helpers and Zod response validation.
 */
import { describe, expect, it, vi } from "vitest"

import {
  CSV_COLUMNS,
  EMPTY_FILTERS,
  buildEventsQuery,
  collapseBursts,
  collectForExport,
  eventIconKind,
  eventsPath,
  eventsToCsv,
  filtersFromSearchParams,
  firingWindow,
  hasActiveFilters,
  horizonFilters,
  mergeLive,
  outcomeTone,
  unifiedPageSchema,
  type UnifiedEvent,
  type UnifiedPage,
} from "@/lib/events"

const NOW = Date.parse("2026-06-01T12:00:00.000Z")

function ev(id: string, over: Partial<UnifiedEvent> = {}): UnifiedEvent {
  return {
    id,
    ts: "2026-06-01T11:00:00.000Z",
    plane: "sdk",
    event_type: "tool_use_denied",
    summary: `event ${id}`,
    outcome: "denied",
    raw: {},
    cursor: `1_${id}`,
    ...over,
  }
}

describe("eventsPath", () => {
  it("addresses the three scopes", () => {
    expect(eventsPath({ kind: "project", workspaceId: "w", projectId: "p" })).toBe("/workspaces/w/projects/p/events")
    expect(eventsPath({ kind: "workspace", workspaceId: "w" })).toBe("/workspaces/w/events")
    expect(eventsPath({ kind: "tenant" })).toBe("/tenant/events")
  })
})

describe("buildEventsQuery", () => {
  it("sends every filter to the server, lists comma-joined", () => {
    const p = buildEventsQuery(
      {
        ...EMPTY_FILTERS,
        planes: ["sdk", "endpoint"],
        eventTypes: ["a", "b"],
        outcomes: ["denied"],
        agents: ["ag"],
        devices: ["d1", "d2"],
        fleets: ["f1"],
        severities: ["high"],
        q: "  rm -rf  ",
        sessionId: "s1",
        dims: { customer: "acme" },
        includeSimulated: true,
      },
      { before: "c1", limit: 25, facets: true, now: NOW },
    )
    expect(p.get("plane")).toBe("sdk,endpoint")
    expect(p.get("event_type")).toBe("a,b")
    expect(p.get("outcome")).toBe("denied")
    expect(p.get("agent_id")).toBe("ag")
    expect(p.get("device_id")).toBe("d1,d2")
    expect(p.get("fleet_id")).toBe("f1")
    expect(p.get("severity")).toBe("high")
    expect(p.get("q")).toBe("rm -rf")
    expect(p.get("session_id")).toBe("s1")
    expect(p.get("dim[customer]")).toBe("acme")
    expect(p.get("include_simulated")).toBe("true")
    expect(p.get("before")).toBe("c1")
    expect(p.get("limit")).toBe("25")
    expect(p.get("facets")).toBe("true")
    // Default 7d window resolved against `now`.
    expect(p.get("from")).toBe("2026-05-25T12:00:00.000Z")
  })

  it("omits empty filters; explicit from/to beat the relative range; all = no lower bound", () => {
    const empty = buildEventsQuery({ ...EMPTY_FILTERS, range: "all" }, { now: NOW })
    expect([...empty.keys()]).toEqual(["limit"])
    const win = buildEventsQuery(
      { ...EMPTY_FILTERS, from: "2026-01-01T00:00:00.000Z", to: "2026-01-02T00:00:00.000Z" },
      { after: "h1", now: NOW },
    )
    expect(win.get("from")).toBe("2026-01-01T00:00:00.000Z")
    expect(win.get("to")).toBe("2026-01-02T00:00:00.000Z")
    expect(win.get("after")).toBe("h1")
    expect(win.has("facets")).toBe(false)
  })
})

describe("hasActiveFilters", () => {
  it("ignores the time window but sees every narrowing", () => {
    expect(hasActiveFilters(EMPTY_FILTERS)).toBe(false)
    expect(hasActiveFilters({ ...EMPTY_FILTERS, range: "1h" })).toBe(false)
    expect(hasActiveFilters({ ...EMPTY_FILTERS, fleets: ["f"] })).toBe(true)
    expect(hasActiveFilters({ ...EMPTY_FILTERS, q: "x" })).toBe(true)
    expect(hasActiveFilters({ ...EMPTY_FILTERS, dims: { k: "v" } })).toBe(true)
  })
})

describe("mergeLive", () => {
  it("prepends only unseen events, keeping order", () => {
    const merged = mergeLive([ev("b"), ev("a")], [ev("d"), ev("c"), ev("b")])
    expect(merged.map((e) => e.id)).toEqual(["d", "c", "b", "a"])
  })
})

describe("outcomeTone", () => {
  it("maps the normalised outcomes", () => {
    expect(outcomeTone("denied")).toBe("danger")
    expect(outcomeTone("would_block")).toBe("warn")
    expect(outcomeTone("redacted")).toBe("warn")
    expect(outcomeTone("allowed")).toBe("ok")
    expect(outcomeTone("observed")).toBe("info")
    expect(outcomeTone("")).toBe("muted")
  })

  it("delegates to the status registry, so compound and pending outcomes agree with StatusBadge", () => {
    expect(outcomeTone("denied_by_policy")).toBe("danger")
    expect(outcomeTone("require_hitl")).toBe("warn")
    expect(outcomeTone("pending")).toBe("warn")
    expect(outcomeTone("Allowed")).toBe("ok")
    expect(outcomeTone("something_else")).toBe("muted")
  })
})

describe("collapseBursts", () => {
  it("collapses consecutive rows with the same type + summary + device into one burst with a time range", () => {
    const same = (id: string, ts: string) =>
      ev(id, { ts, event_type: "endpoint_identity_unresolved", summary: "unidentified agent process", device_id: "d1" })
    const rows = [
      ev("top", { ts: "2026-06-01T12:00:00.000Z" }),
      ...Array.from({ length: 18 }, (_, i) => same(`b${i}`, `2026-06-01T11:${String(59 - i).padStart(2, "0")}:00.000Z`)),
      { ...same("od", "2026-06-01T11:30:00.000Z"), device_id: "d2" },
      ev("tail", { ts: "2026-06-01T11:00:00.000Z" }),
    ]
    const bursts = collapseBursts(rows)
    expect(bursts.map((b) => b.events.length)).toEqual([1, 18, 1, 1])
    expect(bursts[1].head.id).toBe("b0")
    expect(bursts[1].newest).toBe("2026-06-01T11:59:00.000Z")
    expect(bursts[1].oldest).toBe("2026-06-01T11:42:00.000Z")
    // A different device breaks the run even when the text matches.
    expect(bursts[2].head.id).toBe("od")
  })

  it("keeps non-consecutive duplicates apart and handles an empty list", () => {
    expect(collapseBursts([])).toEqual([])
    const rows = [ev("a", { summary: "x" }), ev("b", { summary: "y" }), ev("c", { summary: "x" })]
    expect(collapseBursts(rows).map((b) => b.events.length)).toEqual([1, 1, 1])
  })
})

describe("eventIconKind", () => {
  it("picks a category from the type, tool or plane", () => {
    expect(eventIconKind({ plane: "endpoint", event_type: "shell_command_blocked", tool: null })).toBe("shell")
    expect(eventIconKind({ plane: "sdk", event_type: "tool_invoked", tool: "mcp.tool.call" })).toBe("mcp")
    expect(eventIconKind({ plane: "proxy", event_type: "llm_call", tool: null })).toBe("llm")
    expect(eventIconKind({ plane: "sdk", event_type: "api_key_minted", tool: null })).toBe("identity")
    expect(eventIconKind({ plane: "sdk", event_type: "chain_break", tool: null })).toBe("policy_decision")
    expect(eventIconKind({ plane: "endpoint", event_type: "something", tool: null })).toBe("endpoint")
  })
})

describe("eventsToCsv", () => {
  it("writes a header + RFC 4180-quoted rows", () => {
    const csv = eventsToCsv([ev("1", { summary: 'said "hi", left', agent_name: "Bot" })])
    const [header, row] = csv.trimEnd().split("\r\n")
    expect(header).toBe(CSV_COLUMNS.join(","))
    expect(row).toContain('"said ""hi"", left"')
    expect(row).toContain("Bot")
  })

  it("neutralises spreadsheet formula injection", () => {
    const csv = eventsToCsv([ev("1", { summary: "=HYPERLINK(\"http://x\")", tool: "+cmd", reason: "-1", resource: "@SUM(A1)" })])
    expect(csv).not.toMatch(/,=HYPERLINK/)
    expect(csv).toContain(`"'=HYPERLINK(""http://x"")"`)
    expect(csv).toContain(",'+cmd,")
    expect(csv).toContain(",'-1,")
    expect(csv).toContain("'@SUM(A1)")
  })
})

describe("collectForExport", () => {
  const page = (ids: string[], next: string | null): UnifiedPage => ({
    events: ids.map((i) => ev(i)),
    next_cursor: next,
    head_cursor: null,
    total: 99,
    facets: null,
  })

  it("follows next_cursor to the end with the same window", async () => {
    const fetchPage = vi
      .fn<(p: URLSearchParams) => Promise<UnifiedPage>>()
      .mockResolvedValueOnce(page(["1", "2"], "c2"))
      .mockResolvedValueOnce(page(["3"], null))
    const out = await collectForExport(fetchPage, EMPTY_FILTERS, 100, NOW)
    expect(out.events.map((e) => e.id)).toEqual(["1", "2", "3"])
    expect(out.truncated).toBe(false)
    const [first, second] = fetchPage.mock.calls.map((c) => c[0])
    expect(first.get("before")).toBeNull()
    expect(second.get("before")).toBe("c2")
    expect(first.get("from")).toBe(second.get("from"))
    expect(first.get("limit")).toBe("500")
  })

  it("stops at the cap and says so", async () => {
    const fetchPage = vi.fn().mockResolvedValue(page(["1", "2", "3"], "more"))
    const out = await collectForExport(fetchPage, EMPTY_FILTERS, 2, NOW)
    expect(out.events).toHaveLength(2)
    expect(out.truncated).toBe(true)
    expect(fetchPage).toHaveBeenCalledTimes(1)
  })
})

describe("window helpers", () => {
  it("pads an alert firing ± 5 min and falls back to all time", () => {
    expect(firingWindow("2026-06-01T10:00:00.000Z", "2026-06-01T11:00:00.000Z")).toEqual({
      from: "2026-06-01T09:55:00.000Z",
      to: "2026-06-01T11:05:00.000Z",
    })
    expect(firingWindow("2026-06-01T10:00:00.000Z", null)).toEqual({ from: "2026-06-01T09:55:00.000Z", to: undefined })
    expect(firingWindow(null, null)).toEqual({ range: "all" })
  })

  it("maps observability horizons", () => {
    expect(horizonFilters("24h")).toEqual({ range: "24h" })
    expect(horizonFilters("2026-06-01T00:00:00Z", "2026-06-02T00:00:00Z")).toEqual({
      from: "2026-06-01T00:00:00.000Z",
      to: "2026-06-02T00:00:00Z",
    })
    expect(horizonFilters("garbage")).toEqual({ range: "7d" })
  })
})

describe("unifiedPageSchema", () => {
  it("accepts a real page and rejects shape drift", () => {
    const ok = unifiedPageSchema.safeParse({
      events: [ev("1", { plane: "endpoint", device_name: "laptop", project_name: "P" })],
      next_cursor: null,
      head_cursor: "1_1",
      total: 1,
      facets: { plane: [{ value: "endpoint", count: 1 }], event_type: [], outcome: [], agent: [], device: [], severity: [] },
    })
    expect(ok.success).toBe(true)
    expect(unifiedPageSchema.safeParse({ events: [ev("1", { plane: "cloud" as never })], total: 1 }).success).toBe(false)
    expect(unifiedPageSchema.safeParse({ events: [], total: "1" }).success).toBe(false)
  })
})

describe("filtersFromSearchParams", () => {
  it("maps the deep links other pages build", () => {
    const f = filtersFromSearchParams(
      new URLSearchParams("agent=a1&agent_id=a2&device_id=d1&event_type=x,y&plane=endpoint,cloud&from=2026-06-01T00:00:00Z&to=2026-06-02T00:00:00Z&q=boom"),
    )
    expect(f).toEqual({
      agents: ["a1", "a2"],
      devices: ["d1"],
      eventTypes: ["x", "y"],
      planes: ["endpoint"],
      q: "boom",
      from: "2026-06-01T00:00:00.000Z",
      to: "2026-06-02T00:00:00.000Z",
    })
  })

  it("accepts the legacy ?anomaly= alias of ?event_type= (old chain-break bookmarks)", () => {
    expect(filtersFromSearchParams(new URLSearchParams("anomaly=chain_break"))).toEqual({ eventTypes: ["chain_break"] })
    expect(filtersFromSearchParams(new URLSearchParams("event_type=chain_break&anomaly=chain_break"))).toEqual({
      eventTypes: ["chain_break"],
    })
    expect(filtersFromSearchParams(new URLSearchParams("event_type=a&anomaly=b"))).toEqual({ eventTypes: ["a", "b"] })
  })

  it("an event / session link widens to all time; garbage dates are ignored", () => {
    expect(filtersFromSearchParams(new URLSearchParams("event=e1"))).toEqual({ eventIds: ["e1"], range: "all" })
    expect(filtersFromSearchParams(new URLSearchParams("session_id=s1&after=nope"))).toEqual({ sessionId: "s1", range: "all" })
    expect(filtersFromSearchParams(new URLSearchParams("agent_user_id=u1"))).toEqual({ q: "u1" })
    expect(filtersFromSearchParams(null)).toEqual({})
  })
})
