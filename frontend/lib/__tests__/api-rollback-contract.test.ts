/**
 * POLR-1 — revert-as-forward rollback contract.
 *
 * Pins the BFF wrappers (`api.revisions.rollback` /
 * `api.revisions.emergencyRollback`) to the backend handlers mounted at
 * `crates/agentum-api/src/routes/revisions.rs`:
 *   - `POST /api/v1/revisions/:id/rollback`           (revision id in PATH)
 *   - `POST /api/v1/revisions/emergency-rollback`     (verb-only; id in BODY)
 * Both return the `RollbackResponse` envelope with `new_revision_id`.
 */
import { afterEach, describe, expect, it, vi } from "vitest"

import { api } from "@/lib/api"
import type { RollbackResponse } from "@/lib/types"

const ROLLBACK_RESP: RollbackResponse = {
  new_revision_id: "rev-new-9999",
  status: "live",
  rolled_back_from_revision_id: "rev-from-1111",
  reverted_to_revision_id: "rev-parent-2222",
}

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

describe("api.revisions rollback contract (POLR-1)", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it("rollback() POSTs the id-in-path route with an optional reason body", async () => {
    const fetchMock = stubFetch(ROLLBACK_RESP)
    const resp = await api.revisions.rollback("ws1", "p1", "rev-from-1111", "drift")

    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe("/api/v1/revisions/rev-from-1111/rollback")
    expect(init.method).toBe("POST")
    expect(JSON.parse(init.body as string)).toEqual({ reason: "drift" })
    // The wrapper surfaces the new revert revision id.
    expect(resp.new_revision_id).toBe("rev-new-9999")
    expect(resp.status).toBe("live")
  })

  it("emergencyRollback() POSTs the VERB-ONLY route with revision_id in the BODY", async () => {
    const fetchMock = stubFetch(ROLLBACK_RESP)
    const resp = await api.revisions.emergencyRollback(
      "ws1",
      "p1",
      "rev-from-1111",
      "incident-42",
    )

    const [url, init] = fetchMock.mock.calls[0]
    // Verb-only — NOT workspace/project-scoped, NOT id-in-path.
    expect(url).toBe("/api/v1/revisions/emergency-rollback")
    expect(url).not.toContain("/workspaces/")
    expect(url).not.toContain("/rev-from-1111/")
    expect(init.method).toBe("POST")
    expect(JSON.parse(init.body as string)).toEqual({
      revision_id: "rev-from-1111",
      reason: "incident-42",
    })
    expect(resp.new_revision_id).toBe("rev-new-9999")
  })
})
