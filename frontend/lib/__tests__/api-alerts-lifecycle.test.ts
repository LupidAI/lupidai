/**
 * R35 — alerts lifecycle / suppress / bulk-transition route shapes.
 *
 * These assertions pin the BFF wrappers to the *scoped* backend routes
 * (`/workspaces/:ws/...`) so the flat→scoped migration can't regress and
 * reintroduce the silent 404 that the old `/alerts/:id/suppress` path hit.
 */
import { afterEach, describe, expect, it, vi } from "vitest"

import { api } from "@/lib/api"

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  })
}

/** Capture the (url, init) the wrapper passed to fetch. */
function stubFetch(body: unknown = {}, status = 200) {
  // Typed with the (url, init) shape lib/api.ts always passes, so
  // `mock.calls[0]` is a real `[string, RequestInit]` tuple — no casts.
  const fetchMock = vi.fn(async (_url: string, _init: RequestInit) =>
    jsonResponse(body, status),
  )
  vi.stubGlobal("fetch", fetchMock)
  return fetchMock
}

describe("api.alerts lifecycle wrappers (R35)", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it("suppress() PATCHes the scoped alert with status=suppressed (not the deleted flat path)", async () => {
    const fetchMock = stubFetch({ alert_id: "a1", updated: true })
    await api.alerts.suppress("ws1", "p1", "a1")

    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe("/api/v1/workspaces/ws1/projects/p1/alerts/a1")
    expect(url).not.toContain("/alerts/a1/suppress")
    expect(init.method).toBe("PATCH")
    expect(JSON.parse(init.body as string)).toEqual({ status: "suppressed" })
  })

  it("transition() PATCHes the scoped alert with the chosen status + assignee", async () => {
    const fetchMock = stubFetch({ alert_id: "a2", updated: true })
    await api.alerts.transition("ws1", "p1", "a2", {
      status: "investigating",
      assigned_to: "op@example.com",
    })

    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe("/api/v1/workspaces/ws1/projects/p1/alerts/a2")
    expect(init.method).toBe("PATCH")
    expect(JSON.parse(init.body as string)).toEqual({
      status: "investigating",
      assigned_to: "op@example.com",
    })
  })

  it("bulkTransition() POSTs the workspace-scoped bulk route", async () => {
    const fetchMock = stubFetch({ updated: 2, requested: 2 })
    await api.alerts.bulkTransition("ws1", {
      alert_ids: ["a1", "a2"],
      status: "resolved",
    })

    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe("/api/v1/workspaces/ws1/alerts/bulk-transition")
    expect(init.method).toBe("POST")
    expect(JSON.parse(init.body as string)).toEqual({
      alert_ids: ["a1", "a2"],
      status: "resolved",
    })
  })
})
