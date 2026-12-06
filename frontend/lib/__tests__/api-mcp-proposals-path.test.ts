/**
 * R95-4 — the MCP proposal / catalog routes are mounted flat
 * (`/api/v1/agents/:agent_id/...`, `routes/mcp_access.rs::router`) and return
 * bare arrays. The client used `/workspaces/:ws/projects/:p/...` (404) and
 * expected `{ proposals }` / `{ servers }` envelopes.
 */
import { afterEach, describe, expect, it, vi } from "vitest"
import { api } from "@/lib/api"

function ok(body: unknown) {
  return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(body) } as Response)
}

afterEach(() => vi.restoreAllMocks())

describe("R95-4 api.mcp flat routes", () => {
  it("proposals hits /agents/:id/mcp-proposals and accepts a bare array with null columns", async () => {
    const spy = vi.spyOn(globalThis, "fetch").mockImplementation(() =>
      ok([
        {
          proposal_id: "p1",
          server_name: "notion",
          server_url: null,
          scope_dimension: null,
          scope_value: null,
          requested_tools: "[]",
          source: "observed",
          status: "pending",
          proposer: null,
          created_at: "2026-10-01T00:00:00Z",
        },
      ]),
    )
    const res = await api.mcp.proposals("ws", "p", "agent-1")
    expect(String(spy.mock.calls[0][0])).toBe("/api/v1/agents/agent-1/mcp-proposals?status=pending")
    expect(res.proposals).toHaveLength(1)
    expect(res.proposals[0].server_url).toBe("")
  })

  it("approve / deny / catalog use the flat agent paths", async () => {
    const spy = vi.spyOn(globalThis, "fetch").mockImplementation((input) =>
      String(input).includes("mcp-catalog")
        ? ok([{ server_id: "s1", name: "n", url: "u", status: "active", selected_for_scope: false, scope_allowed_tools: [] }])
        : ok({ proposal_id: "p1", status: "approved" }),
    )
    await api.mcp.approveProposal("ws", "p", "agent-1", "p1")
    await api.mcp.denyProposal("ws", "p", "agent-1", "p1")
    const cat = await api.mcp.catalog("ws", "p", "agent-1", { scope_dimension: "customer", scope_value: "acme" })
    const urls = spy.mock.calls.map((c) => String(c[0]))
    expect(urls[0]).toBe("/api/v1/agents/agent-1/mcp-proposals/p1/approve")
    expect(urls[1]).toBe("/api/v1/agents/agent-1/mcp-proposals/p1/deny")
    expect(urls[2]).toMatch(/^\/api\/v1\/agents\/agent-1\/mcp-catalog\?/)
    expect(cat.servers[0].server_id).toBe("s1")
  })
})
