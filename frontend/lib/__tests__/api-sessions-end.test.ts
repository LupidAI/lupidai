/**
 * USER-SESSION-FIXES #1 — force-end session route shape.
 *
 * The console used to call `POST /sessions/:id/end`, but the backend route is
 * `DELETE /workspaces/{ws}/projects/{p}/sessions/{id}` (no `/end` sub-path).
 * The POST hit a 404 and force-end was dead from the dashboard. These
 * assertions pin the BFF wrapper to the DELETE verb + the no-`/end` path so the
 * verb/path can't silently regress.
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

describe("api.sessions.end (USER-SESSION-FIXES #1)", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it("DELETEs the scoped session and does NOT append /end", async () => {
    const fetchMock = stubFetch({ session_id: "s1", ended: true })
    await api.sessions.end("ws1", "p1", "s1")

    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe("/api/v1/workspaces/ws1/projects/p1/sessions/s1")
    expect(url).not.toContain("/end")
    expect(init.method).toBe("DELETE")
  })

  it("uses DELETE (not the dead POST verb)", async () => {
    const fetchMock = stubFetch({ session_id: "s2", ended: true })
    await api.sessions.end("ws1", "p1", "s2")
    const [, init] = fetchMock.mock.calls[0]
    expect(init.method).not.toBe("POST")
  })
})
