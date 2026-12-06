/**
 * MCP-SEE-2 — `api.mcp.servers.listDeclared` contract + Zod boundary parse.
 *
 * Pins the BFF wrapper to the backend handler `list_declared_servers`
 * (`crates/agentum-api/src/routes/mcp_servers.rs`), which returns
 * `{ declared: DeclaredMcpServer[], total }`. The `DeclaredMcpServer` shape is
 * the `server_store.rs` struct: snake_case `server_name / transport / upstream /
 * tools / discovered_at / enforcement_state`.
 *
 * The payload is Zod-parsed at the client boundary (OPEN-47 lesson): a
 * malformed envelope must THROW here rather than leak a half-typed object into
 * the reach-view renderer.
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

const GRANTED = {
  server_name: "declared-http",
  transport: "http",
  upstream: "https://mcp.example.com",
  tools: ["search_mcp_declared-http"],
  discovered_at: "2026-06-14T00:00:00Z",
  enforcement_state: "granted",
}
// A stdio MCP with NO url and no grant — the SEE-gap headline.
const UNGOVERNED_STDIO = {
  server_name: "firecrawl",
  transport: "stdio",
  upstream: "",
  tools: [],
  discovered_at: "2026-06-14T00:00:00Z",
  enforcement_state: "observed-ungoverned",
}
const REVOKED = {
  server_name: "context7",
  transport: "stdio",
  upstream: "",
  tools: ["resolve_mcp_context7"],
  discovered_at: "2026-06-14T00:00:00Z",
  enforcement_state: "revoked",
}

describe("api.mcp.servers.listDeclared (MCP-SEE-2)", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it("GETs /mcp/agents/:id/declared and parses the reconciled rows", async () => {
    const fetchMock = stubFetch({
      declared: [GRANTED, UNGOVERNED_STDIO, REVOKED],
      total: 3,
    })
    const resp = await api.mcp.servers.listDeclared("agent-abc")

    const [url] = fetchMock.mock.calls[0]
    expect(url).toBe("/api/v1/mcp/agents/agent-abc/declared")

    expect(resp.total).toBe(3)
    expect(resp.declared).toHaveLength(3)
    expect(resp.declared[0].enforcement_state).toBe("granted")
    expect(resp.declared[1].enforcement_state).toBe("observed-ungoverned")
    expect(resp.declared[2].enforcement_state).toBe("revoked")
    // stdio server with no URL survives the parse.
    expect(resp.declared[1].upstream).toBe("")
    expect(resp.declared[1].transport).toBe("stdio")
  })

  it("collapses an unknown enforcement_state to 'unknown' rather than failing", async () => {
    stubFetch({
      declared: [{ ...GRANTED, enforcement_state: "some-future-verdict" }],
      total: 1,
    })
    const resp = await api.mcp.servers.listDeclared("agent-abc")
    expect(resp.declared[0].enforcement_state).toBe("unknown")
  })

  it("throws when the envelope is malformed (Zod boundary parse)", async () => {
    // `declared` is not an array — the schema must reject the whole payload.
    stubFetch({ declared: "not-an-array", total: 0 })
    await expect(api.mcp.servers.listDeclared("agent-abc")).rejects.toThrow()
  })

  it("throws when a row is missing a required field", async () => {
    stubFetch({ declared: [{ server_name: "x" }], total: 1 })
    await expect(api.mcp.servers.listDeclared("agent-abc")).rejects.toThrow()
  })
})
