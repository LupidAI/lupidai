/**
 * Task 1.3 — api.posture.series + api.alerts.snooze
 *
 * Tests that the new methods build the correct URL paths and pass the
 * right bodies. Uses a lightweight fetch spy rather than nock (nock is
 * not installed in the frontend test suite; the canonical pattern here
 * is to stub `globalThis.fetch`).
 *
 * Covered:
 *   1. posture.series — workspace-scope URL (no projectId).
 *   2. posture.series — project-scope URL (with projectId).
 *   3. posture.series — repeatable fleet/endpoint/kind query params.
 *   4. posture.series — optional `until` param included when provided.
 *   5. alerts.snooze  — POST /firings/:id/snooze with body.
 *   6. alerts.snooze  — response shape forwarded to caller.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"
import { api } from "@/lib/api"

// ─── Fetch stub helpers ────────────────────────────────────────────────────────

type FakeResponse = {
  ok: boolean
  status: number
  json: () => Promise<unknown>
}

function makeOkResponse(body: unknown): FakeResponse {
  return {
    ok: true,
    status: 200,
    json: () => Promise.resolve(body),
  }
}

// ─── Setup / teardown ─────────────────────────────────────────────────────────

let fetchSpy: ReturnType<typeof vi.spyOn>

beforeEach(() => {
  fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    (_input, _init) => Promise.resolve(makeOkResponse({}) as Response),
  )
})

afterEach(() => {
  vi.restoreAllMocks()
})

// ─── Fixtures ─────────────────────────────────────────────────────────────────

const POSTURE_SERIES_RESPONSE = {
  bucket_seconds: 3600,
  buckets: [
    { ts: "2026-06-05T00:00:00Z", deny: 2, anom: 1, hitl: 0, ok: 10 },
    { ts: "2026-06-05T01:00:00Z", deny: 0, anom: 0, hitl: 1, ok: 15 },
  ],
}

const SNOOZE_RESPONSE = {
  firing_id: "firing-abc-123",
  snoozed_until: "2026-06-05T02:00:00Z",
}

// ─── api.posture.series ────────────────────────────────────────────────────────

describe("api.posture.series — URL construction", () => {
  it("calls workspace-scope URL when projectId is absent", async () => {
    fetchSpy.mockResolvedValueOnce(makeOkResponse(POSTURE_SERIES_RESPONSE) as Response)

    await api.posture.series({
      workspaceId: "ws-1",
      since: "24h",
    })

    expect(fetchSpy).toHaveBeenCalledOnce()
    const [url] = fetchSpy.mock.calls[0] as [string, ...unknown[]]
    expect(url).toMatch(/\/api\/v1\/workspaces\/ws-1\/posture\/series/)
    expect(url).not.toMatch(/projects/)
    expect(url).toContain("since=24h")
  })

  it("calls project-scope URL when projectId is provided", async () => {
    fetchSpy.mockResolvedValueOnce(makeOkResponse(POSTURE_SERIES_RESPONSE) as Response)

    await api.posture.series({
      workspaceId: "ws-1",
      projectId: "proj-99",
      since: "7d",
    })

    const [url] = fetchSpy.mock.calls[0] as [string, ...unknown[]]
    expect(url).toMatch(/\/api\/v1\/workspaces\/ws-1\/projects\/proj-99\/posture\/series/)
    expect(url).toContain("since=7d")
  })

  it("appends repeatable fleet, endpoint, and kind query params", async () => {
    fetchSpy.mockResolvedValueOnce(makeOkResponse(POSTURE_SERIES_RESPONSE) as Response)

    await api.posture.series({
      workspaceId: "ws-2",
      since: "1h",
      fleet: ["fleet-a", "fleet-b"],
      endpoint: ["dev-1"],
      kind: ["deny", "anom"],
    })

    const [url] = fetchSpy.mock.calls[0] as [string, ...unknown[]]
    expect(url).toContain("fleet=fleet-a")
    expect(url).toContain("fleet=fleet-b")
    expect(url).toContain("endpoint=dev-1")
    expect(url).toContain("kind=deny")
    expect(url).toContain("kind=anom")
  })

  it("includes `until` when provided", async () => {
    fetchSpy.mockResolvedValueOnce(makeOkResponse(POSTURE_SERIES_RESPONSE) as Response)

    await api.posture.series({
      workspaceId: "ws-3",
      since: "2026-06-01T00:00:00Z",
      until: "2026-06-05T00:00:00Z",
    })

    const [url] = fetchSpy.mock.calls[0] as [string, ...unknown[]]
    expect(url).toContain("since=")
    expect(url).toContain("until=")
  })

  it("returns the PostureSeries shape from the response", async () => {
    fetchSpy.mockResolvedValueOnce(makeOkResponse(POSTURE_SERIES_RESPONSE) as Response)

    const result = await api.posture.series({ workspaceId: "ws-4", since: "24h" })

    expect(result.bucket_seconds).toBe(3600)
    expect(result.buckets).toHaveLength(2)
    expect(result.buckets[0].deny).toBe(2)
    expect(result.buckets[1].hitl).toBe(1)
  })
})

// ─── api.alerts.snooze ────────────────────────────────────────────────────────

describe("api.alerts.snooze — URL and body", () => {
  it("posts to /firings/:id/snooze with the correct body", async () => {
    fetchSpy.mockResolvedValueOnce(makeOkResponse(SNOOZE_RESPONSE) as Response)

    await api.alerts.snooze("firing-abc-123", 60)

    expect(fetchSpy).toHaveBeenCalledOnce()
    const [url, init] = fetchSpy.mock.calls[0] as [string, RequestInit]
    expect(url).toMatch(/\/api\/v1\/firings\/firing-abc-123\/snooze/)
    expect(init.method).toBe("POST")
    expect(JSON.parse(init.body as string)).toEqual({ duration_minutes: 60 })
  })

  it("URL-encodes the firing id", async () => {
    fetchSpy.mockResolvedValueOnce(makeOkResponse(SNOOZE_RESPONSE) as Response)

    await api.alerts.snooze("firing/with/slashes", 30)

    const [url] = fetchSpy.mock.calls[0] as [string, ...unknown[]]
    expect(url).toContain("firing%2Fwith%2Fslashes")
  })

  it("returns the FiringSnoozeResponse shape", async () => {
    fetchSpy.mockResolvedValueOnce(makeOkResponse(SNOOZE_RESPONSE) as Response)

    const result = await api.alerts.snooze("firing-abc-123", 60)

    expect(result.firing_id).toBe("firing-abc-123")
    expect(result.snoozed_until).toBe("2026-06-05T02:00:00Z")
  })
})
