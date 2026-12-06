/**
 * Task 2.1 — api.observability.risk client.
 *
 * Tests that the four `api.observability.risk.*` methods build the correct
 * URL paths and return the parsed `RiskResponse` shape. Uses a lightweight
 * fetch spy (nock is not installed in the frontend test suite; the canonical
 * pattern here is to stub `globalThis.fetch` — see
 * `frontend/lib/__tests__/api-posture-series.test.ts`).
 *
 * Covered:
 *   1. risk.tenant()                  — GET /api/v1/tenant/risk
 *   2. risk.workspace(wsId)           — GET /api/v1/workspaces/:ws/risk
 *   3. risk.project(wsId, pId)        — GET /api/v1/workspaces/:ws/projects/:p/risk
 *   4. risk.fleet(wsId, pId, fId)     — GET /api/v1/workspaces/:ws/projects/:p/fleets/:f/risk
 *   5. Parsed response forwards `self.band` to caller.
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

const RISK_RESPONSE = {
  self: {
    band: "ok",
    breakdown: {
      shield: { band: "ok", counts: {} },
      alerts: { band: "ok", counts: {} },
      anomaly: { band: "ok", counts: {} },
      hitl: { band: "ok", counts: {} },
    },
    band_changed_at: null,
    sparkline_24h: [],
  },
  children: [],
}

// ─── api.observability.risk ────────────────────────────────────────────────────

describe("api.observability.risk — URL construction", () => {
  it("risk.tenant() calls /api/v1/tenant/risk", async () => {
    fetchSpy.mockResolvedValueOnce(makeOkResponse(RISK_RESPONSE) as Response)

    const result = await api.observability.risk.tenant()

    expect(fetchSpy).toHaveBeenCalledOnce()
    const [url] = fetchSpy.mock.calls[0] as [string, ...unknown[]]
    expect(url).toBe("/api/v1/tenant/risk")
    expect(result.self.band).toBe("ok")
  })

  it("risk.workspace(wsId) calls /api/v1/workspaces/:ws/risk", async () => {
    fetchSpy.mockResolvedValueOnce(makeOkResponse(RISK_RESPONSE) as Response)

    const result = await api.observability.risk.workspace("ws-xyz")

    const [url] = fetchSpy.mock.calls[0] as [string, ...unknown[]]
    expect(url).toBe("/api/v1/workspaces/ws-xyz/risk")
    expect(result.self.band).toBe("ok")
  })

  it("risk.project(wsId, pId) calls /api/v1/workspaces/:ws/projects/:p/risk", async () => {
    fetchSpy.mockResolvedValueOnce(makeOkResponse(RISK_RESPONSE) as Response)

    const result = await api.observability.risk.project("ws-xyz", "proj-42")

    const [url] = fetchSpy.mock.calls[0] as [string, ...unknown[]]
    expect(url).toBe("/api/v1/workspaces/ws-xyz/projects/proj-42/risk")
    expect(result.self.band).toBe("ok")
  })

  it("risk.fleet(wsId, pId, fId) calls /api/v1/workspaces/:ws/projects/:p/fleets/:f/risk", async () => {
    fetchSpy.mockResolvedValueOnce(makeOkResponse(RISK_RESPONSE) as Response)

    const result = await api.observability.risk.fleet(
      "ws-xyz",
      "proj-42",
      "fleet-1",
    )

    const [url] = fetchSpy.mock.calls[0] as [string, ...unknown[]]
    expect(url).toBe(
      "/api/v1/workspaces/ws-xyz/projects/proj-42/fleets/fleet-1/risk",
    )
    expect(result.self.band).toBe("ok")
  })
})
