/**
 * R28 / G25 — non-throwing tenant-audit variants.
 *
 * `byTraceSafe` / `captureStatusSafe` swallow ONLY a 403 (the
 * tenant-cross-workspace RBAC boundary) so the audit detail panel can degrade
 * gracefully instead of tripping the global `<AccessDeniedBoundary>`. Non-403
 * errors must still propagate.
 */
import { afterEach, describe, expect, it, vi } from "vitest"

import { api } from "@/lib/api"

function jsonResponse(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  })
}

describe("api.tenant.audit.byTraceSafe / captureStatusSafe (R28)", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it("byTraceSafe swallows a 403 into a restricted result", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse({ reason: "permission denied" }, 403)),
    )
    const r = await api.tenant.audit.byTraceSafe("trace-1")
    expect(r.restricted).toBe(true)
    expect(r.events).toEqual([])
    expect(r.count).toBe(0)
  })

  it("byTraceSafe returns the live result (restricted=false) on success", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({ trace_id: "trace-1", events: [], count: 0 }, 200),
      ),
    )
    const r = await api.tenant.audit.byTraceSafe("trace-1")
    expect(r.restricted).toBe(false)
  })

  it("byTraceSafe rethrows non-403 errors", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse({ error: "boom" }, 500)),
    )
    await expect(api.tenant.audit.byTraceSafe("trace-1")).rejects.toThrow()
  })

  it("captureStatusSafe swallows a 403 into an empty result", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse({ reason: "permission denied" }, 403)),
    )
    const r = await api.tenant.audit.captureStatusSafe("sess-1")
    expect(r.triggers).toEqual([])
    expect(r.count).toBe(0)
  })

  it("captureStatusSafe rethrows non-403 errors", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse({ error: "boom" }, 500)),
    )
    await expect(api.tenant.audit.captureStatusSafe("sess-1")).rejects.toThrow()
  })
})
