/**
 * GOVERNED-CAPABILITY-LIFECYCLE Phase 1 — `api.agents.declaredToolsCandidates`
 * + `api.agents.promoteDeclaredTools` contract.
 *
 * Pins the two BFF wrappers to the backend handlers
 * `list_declared_tool_candidates_scoped` /
 * `promote_declared_tools_scoped` (`crates/agentum-api/src/routes/agents.rs`):
 *
 *   GET  /workspaces/:ws/projects/:p/agents/:id/declared-tools/candidates
 *   POST /workspaces/:ws/projects/:p/agents/:id/declared-tools/promote
 *        body { tools: string[] } → { declared_tools, promoted, revision }
 *
 * `revision` is the `ProposalOutcome` envelope (applied-live OR
 * queued-awaiting-approval) so the panel can branch on the two-person outcome.
 */
import { afterEach, describe, expect, it, vi } from "vitest"

import { api } from "@/lib/api"

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  })
}

function stubFetch(body: unknown, status = 200) {
  const fetchMock = vi.fn(async (_url: string, _init: RequestInit) =>
    jsonResponse(body, status),
  )
  vi.stubGlobal("fetch", fetchMock)
  return fetchMock
}

const CANDIDATES = {
  agent_id: "agent-abc",
  declared_tools: ["search"],
  candidates: [
    {
      tool: "search",
      event_count: 12,
      denied_count: 0,
      distinct_sessions: 3,
      last_seen_at: "2026-06-22T00:00:00Z",
      already_declared: true,
      drift: false,
    },
    {
      tool: "exfiltrate_data",
      event_count: 2,
      denied_count: 2,
      distinct_sessions: 1,
      last_seen_at: "2026-06-22T01:00:00Z",
      already_declared: false,
      drift: true,
    },
  ],
  drift_count: 1,
}

describe("api.agents.declaredToolsCandidates (GOVERNED-CAPABILITY-LIFECYCLE)", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it("GETs the scoped candidates path and passes the envelope through", async () => {
    const fetchMock = stubFetch(CANDIDATES)
    const resp = await api.agents.declaredToolsCandidates("ws-1", "proj-1", "agent-abc")

    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe(
      "/api/v1/workspaces/ws-1/projects/proj-1/agents/agent-abc/declared-tools/candidates",
    )
    // No method override → GET.
    expect(init?.method).toBeUndefined()

    expect(resp.drift_count).toBe(1)
    expect(resp.candidates).toHaveLength(2)
    expect(resp.candidates[0].already_declared).toBe(true)
    expect(resp.candidates[0].drift).toBe(false)
    expect(resp.candidates[1].drift).toBe(true)
    expect(resp.declared_tools).toEqual(["search"])
  })
})

describe("api.agents.promoteDeclaredTools (GOVERNED-CAPABILITY-LIFECYCLE)", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it("POSTs { tools } to the promote path and returns the applied-live envelope", async () => {
    const fetchMock = stubFetch({
      agent_id: "agent-abc",
      declared_tools: ["exfiltrate_data", "search"],
      promoted: ["exfiltrate_data"],
      revision: { outcome: "applied_live", revision_id: "rev-1234abcd" },
    })
    const resp = await api.agents.promoteDeclaredTools("ws-1", "proj-1", "agent-abc", [
      "exfiltrate_data",
    ])

    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe(
      "/api/v1/workspaces/ws-1/projects/proj-1/agents/agent-abc/declared-tools/promote",
    )
    expect(init?.method).toBe("POST")
    expect(JSON.parse(String(init?.body))).toEqual({ tools: ["exfiltrate_data"] })

    expect(resp.promoted).toEqual(["exfiltrate_data"])
    expect(resp.declared_tools).toContain("exfiltrate_data")
    expect(resp.revision?.outcome).toBe("applied_live")
  })

  it("surfaces the queued-awaiting-approval outcome for two-person control", async () => {
    stubFetch({
      agent_id: "agent-abc",
      declared_tools: ["exfiltrate_data", "search"],
      promoted: ["exfiltrate_data"],
      revision: { outcome: "queued_awaiting_approval", revision_id: "rev-9999zzzz" },
    })
    const resp = await api.agents.promoteDeclaredTools("ws-1", "proj-1", "agent-abc", [
      "exfiltrate_data",
    ])
    expect(resp.revision?.outcome).toBe("queued_awaiting_approval")
  })
})
