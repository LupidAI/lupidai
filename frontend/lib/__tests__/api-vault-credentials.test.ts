/**
 * VAULT-CONSOLE-CREDENTIALS #1 — the tab must query the stored-credentials
 * table, not just leases. Pins `api.vault.credentials()` to the scoped backend
 * route + the `agent_id` filter so a stored-but-unleased credential is fetchable
 * and surfaces in the rail.
 */
import { afterEach, describe, expect, it, vi } from "vitest"

import { api } from "@/lib/api"

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  })
}

function stubFetch(body: unknown = {}, status = 200) {
  const fetchMock = vi.fn(async (_url: string, _init: RequestInit) =>
    jsonResponse(body, status),
  )
  vi.stubGlobal("fetch", fetchMock)
  return fetchMock
}

describe("api.vault.credentials (VAULT-CONSOLE-CREDENTIALS #1)", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it("GETs the scoped vault/credentials route with the agent_id filter", async () => {
    const fetchMock = stubFetch({
      credentials: [
        {
          cred_id: "87209c23",
          agent_id: "agent-1",
          service_name: "deepseek",
          cred_type: "api_key",
          last_rotated: "2026-06-21T00:00:00Z",
          status: "active",
        },
      ],
      total: 1,
    })

    const resp = await api.vault.credentials("ws1", "p1", { agent_id: "agent-1" })

    const [url] = fetchMock.mock.calls[0]
    expect(url).toBe(
      "/api/v1/workspaces/ws1/projects/p1/vault/credentials?agent_id=agent-1",
    )
    expect(resp.total).toBe(1)
    expect(resp.credentials[0].service_name).toBe("deepseek")
  })

  it("omits the query string when no params are passed", async () => {
    const fetchMock = stubFetch({ credentials: [], total: 0 })
    await api.vault.credentials("ws1", "p1")
    const [url] = fetchMock.mock.calls[0]
    expect(url).toBe("/api/v1/workspaces/ws1/projects/p1/vault/credentials")
  })
})
