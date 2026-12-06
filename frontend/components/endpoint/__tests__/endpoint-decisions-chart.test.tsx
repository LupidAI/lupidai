/**
 * Issue #27 — the endpoint home's allow-vs-deny chart must read the same
 * source and window as "Recent conversations" and "Blocked commands · 24h".
 * It used to query the cloud `policy_allow`/`policy_deny`/`llm_call` stream
 * for one agent over 12 h, which devices never write to, so it said
 * "No policy decisions in the last 12h" next to 14 listed decisions.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { EndpointDurableEvent, EndpointEventPayload } from "@/lib/types"

const projectAuditEvents = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    workspaces: {
      projectAuditEvents: (...a: unknown[]) => projectAuditEvents(...a),
    },
  },
}))
vi.mock("@/hooks/use-outcome-colors", () => ({
  useOutcomeColors: () => ({ allow: "#0a0", deny: "#a00", flag: "#aa0" }),
}))
// ResponsiveContainer measures 0×0 in jsdom; the SR table and subtitle are
// what these tests pin, not the SVG.
vi.mock("recharts", async (orig) => {
  const mod = await orig<typeof import("recharts")>()
  return { ...mod, ResponsiveContainer: () => <div data-testid="mock-recharts" /> }
})

import {
  DECISIONS_WINDOW_HOURS,
  EndpointDecisionsChart,
  bucketDecisions,
  decisionsSubtitle,
  endpointVerdict,
} from "../endpoint-decisions-chart"

let seq = 0

/**
 * An endpoint row exactly as the project audit route returns it: `payload`
 * is the whole stored `AuditEvent` (`merged_payload` →
 * `serde_json::to_value(ev)`), so the typed body sits under `payload.kind`.
 */
function endpointEvent(
  occurredAt: string,
  kind: string,
  body: Record<string, unknown>,
): EndpointDurableEvent {
  seq += 1
  const eventId = `e-${seq}`
  return {
    tenant_id: "t1",
    device_id: "d1",
    agent_id: "a1",
    event_id: eventId,
    occurred_at: occurredAt,
    kind,
    severity: "info",
    pii_kinds: [],
    segment_id: "s1",
    // `EndpointEventPayload` (lib/types.ts) still describes the flat body;
    // the wire carries the whole event, so cast to the declared type.
    payload: {
      event_id: eventId,
      tenant_id: "t1",
      device_id: "d1",
      agent_id: "a1",
      occurred_at: occurredAt,
      kind: { type: kind, ...body },
    } as unknown as EndpointEventPayload,
  }
}

function decision(
  occurredAt: string,
  decisionValue: string,
  detail: Record<string, unknown> = {},
): EndpointDurableEvent {
  return endpointEvent(occurredAt, "decision_emitted", {
    decision: decisionValue,
    matched_policy_ids: [],
    detail,
  })
}

function execBlocked(occurredAt: string, killed: boolean): EndpointDurableEvent {
  return endpointEvent(occurredAt, "process_exec_blocked", {
    pid: 4242,
    exe_pattern: "*/bash",
    argv_pattern: null,
    alert_label: null,
    alert: false,
    killed,
  })
}

/** Route the mocked audit call by `event_type`, like the server does. */
function byKind(pages: Record<string, EndpointDurableEvent[]>, totals: Record<string, number> = {}) {
  return async (_ws: string, _p: string, params: { event_type?: string }) => {
    const kind = params.event_type ?? ""
    const events = pages[kind] ?? []
    return { project_id: "p1", kind: "endpoint", total: totals[kind] ?? events.length, events }
  }
}

function wrap(node: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>)
}

describe("endpointVerdict", () => {
  it("maps endpoint decisions to allow / deny / observe and ignores other kinds", () => {
    const t = "2026-11-19T10:00:00Z"
    expect(endpointVerdict(decision(t, "deny"))).toBe("deny")
    expect(endpointVerdict(decision(t, "allow"))).toBe("allow")
    expect(endpointVerdict(decision(t, "transform"))).toBe("allow")
    expect(endpointVerdict(decision(t, "allow", { would_block: true }))).toBe("observe")
    expect(endpointVerdict(decision(t, "deny", { would_block: true }))).toBe("observe")
    expect(endpointVerdict(endpointEvent(t, "process_exec", { pid: 1 }))).toBeNull()
    expect(endpointVerdict({ kind: "decision_emitted", payload: null })).toBeNull()
  })

  it("reads the decision from payload.kind, the shape the API returns", () => {
    const e = decision("2026-11-19T10:00:00Z", "deny")
    const payload = e.payload as Record<string, unknown>
    // Nothing at the top level: a reader of `payload.decision` sees undefined.
    expect(payload.decision).toBeUndefined()
    expect(payload.type).toBeUndefined()
    expect(endpointVerdict(e)).toBe("deny")
  })

  it("still accepts a flat payload", () => {
    expect(
      endpointVerdict({ kind: "decision_emitted", payload: { type: "decision_emitted", decision: "deny" } }),
    ).toBe("deny")
  })

  it("counts a process-exec kill as a block and a warn-only rule as would-block, like the cloud mirror", () => {
    const t = "2026-11-19T10:00:00Z"
    expect(endpointVerdict(execBlocked(t, true))).toBe("deny")
    expect(endpointVerdict(execBlocked(t, false))).toBe("observe")
  })
})

describe("bucketDecisions", () => {
  it("counts every decision inside the window and drops older ones", () => {
    const end = Date.parse("2026-11-19T12:00:00Z")
    const start = end - 24 * 3_600_000
    const s = bucketDecisions(
      [
        ...Array.from({ length: 14 }, (_, i) =>
          decision(new Date(end - 90 * 60_000 + i * 1000).toISOString(), "deny"),
        ),
        decision(new Date(end - 3_600_000).toISOString(), "allow"),
        decision(new Date(end - 3_600_000).toISOString(), "allow", { would_block: true }),
        decision(new Date(start - 1000).toISOString(), "deny"),
      ],
      start,
      end,
    )
    expect(s.deny).toBe(14)
    expect(s.allow).toBe(1)
    expect(s.observe).toBe(1)
    expect(s.buckets).toHaveLength(48)
    expect(s.peak).toBe(14)
    expect(s.buckets.reduce((n, b) => n + b.deny, 0)).toBe(14)
  })

  it("counts denies from real-shaped endpoint events (payload.kind)", () => {
    const end = Date.parse("2026-11-19T12:00:00Z")
    const start = end - 24 * 3_600_000
    const at = new Date(end - 3_600_000).toISOString()
    const s = bucketDecisions(
      [decision(at, "deny"), decision(at, "deny"), decision(at, "allow"), execBlocked(at, true)],
      start,
      end,
    )
    expect(s.deny).toBe(3)
    expect(s.allow).toBe(1)
    expect(s.deny).toBeGreaterThan(0)
  })

  it("labels the series in the Blocked tile's words", () => {
    expect(
      decisionsSubtitle({ buckets: [], allow: 3, deny: 14, observe: 0, peak: 14 }),
    ).toBe("14 blocked · 3 allowed · all devices")
    expect(
      decisionsSubtitle({ buckets: [], allow: 0, deny: 1, observe: 2, peak: 2 }),
    ).toBe("1 blocked · 0 allowed · 2 would block (Observe) · all devices")
  })
})

describe("EndpointDecisionsChart", () => {
  beforeEach(() => {
    projectAuditEvents.mockReset()
  })

  it("reads project-wide endpoint verdicts over 24h, not one agent's cloud audit over 12h", async () => {
    const now = Date.now()
    projectAuditEvents.mockImplementation(
      byKind({
        decision_emitted: Array.from({ length: 12 }, (_, i) =>
          decision(new Date(now - 30 * 60_000 + i * 1000).toISOString(), "deny"),
        ),
        process_exec_blocked: [
          execBlocked(new Date(now - 20 * 60_000).toISOString(), true),
          execBlocked(new Date(now - 10 * 60_000).toISOString(), true),
        ],
      }),
    )
    wrap(<EndpointDecisionsChart wsId="w1" projectId="p1" />)

    // 12 deny decisions + 2 process-exec kills = the Blocked tile's 14.
    await waitFor(() =>
      expect(screen.getByTestId("endpoint-decisions-subtitle")).toHaveTextContent(
        "14 blocked · 0 allowed · all devices",
      ),
    )
    expect(screen.queryByText(/No policy decisions/)).toBeNull()
    expect(screen.getByText(`Allow vs deny · ${DECISIONS_WINDOW_HOURS}h`)).toBeInTheDocument()

    expect(projectAuditEvents).toHaveBeenCalledTimes(2)
    const calls = projectAuditEvents.mock.calls as [string, string, Record<string, unknown>][]
    expect(calls.map(([, , params]) => params.event_type).sort()).toEqual([
      "decision_emitted",
      "process_exec_blocked",
    ])
    for (const [ws, p, params] of calls) {
      expect(ws).toBe("w1")
      expect(p).toBe("p1")
      expect(params).not.toHaveProperty("agent_id")
      const fromMs = Date.parse(String(params.from))
      expect(now - fromMs).toBeGreaterThan(23.9 * 3_600_000)
      expect(now - fromMs).toBeLessThan(24.1 * 3_600_000)
    }
  })

  it("shows a neutral empty state when no device made a decision", async () => {
    projectAuditEvents.mockImplementation(byKind({}))
    wrap(<EndpointDecisionsChart wsId="w1" projectId="p1" />)
    expect(
      await screen.findByText("No policy decisions from any device in the last 24 hours."),
    ).toBeInTheDocument()
  })

  it("says the data is unavailable instead of claiming zero decisions on error", async () => {
    projectAuditEvents.mockRejectedValue(new Error("boom"))
    wrap(<EndpointDecisionsChart wsId="w1" projectId="p1" />)
    expect(await screen.findByText("Decisions are unavailable right now.")).toBeInTheDocument()
    expect(screen.queryByText(/No policy decisions/)).toBeNull()
  })

  it("labels a truncated page rather than presenting it as the whole window", async () => {
    const now = Date.now()
    projectAuditEvents.mockImplementation(
      byKind(
        { decision_emitted: [decision(new Date(now - 60_000).toISOString(), "deny")] },
        { decision_emitted: 900 },
      ),
    )
    wrap(<EndpointDecisionsChart wsId="w1" projectId="p1" />)
    await waitFor(() =>
      expect(screen.getByTestId("endpoint-decisions-subtitle")).toHaveTextContent(
        "chart shows the latest 1 of 900",
      ),
    )
  })
})
