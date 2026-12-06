/**
 * VG-16 — api.devices.setFleet.
 *
 * Verifies the client PATCHes `/devices/:id` with the `{ fleet_id }` body
 * (both the move and the clear-to-Individual cases) and that a 404
 * (foreign-project fleet) surfaces as a thrown Error carrying the backend
 * message.
 *
 * Uses a `globalThis.fetch` spy — the frontend suite does not bundle nock;
 * the canonical pattern (see `api-posture-series.test.ts`) is to stub fetch.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"
import { api } from "@/lib/api"

type FakeResponse = {
  ok: boolean
  status: number
  json: () => Promise<unknown>
}

function okResponse(body: unknown): FakeResponse {
  return { ok: true, status: 200, json: () => Promise.resolve(body) }
}

function errResponse(status: number, body: unknown): FakeResponse {
  return { ok: false, status, json: () => Promise.resolve(body) }
}

let fetchSpy: ReturnType<typeof vi.spyOn>

beforeEach(() => {
  fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    (_input, _init) => Promise.resolve(okResponse({}) as Response),
  )
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe("api.devices.setFleet", () => {
  it("PATCHes /devices/:id with the target fleet_id", async () => {
    fetchSpy.mockResolvedValueOnce(
      okResponse({ device_id: "dev-1", fleet_id: "fleet-9" }) as Response,
    )

    const res = await api.devices.setFleet("dev-1", "fleet-9")

    expect(fetchSpy).toHaveBeenCalledOnce()
    const [url, init] = fetchSpy.mock.calls[0] as [string, RequestInit]
    expect(url).toBe("/api/v1/devices/dev-1")
    expect(init.method).toBe("PATCH")
    expect(JSON.parse(init.body as string)).toEqual({ fleet_id: "fleet-9" })
    expect(res).toEqual({ device_id: "dev-1", fleet_id: "fleet-9" })
  })

  it("PATCHes fleet_id: null to clear a device back to Individual", async () => {
    fetchSpy.mockResolvedValueOnce(
      okResponse({ device_id: "dev-2", fleet_id: null }) as Response,
    )

    await api.devices.setFleet("dev-2", null)

    const [url, init] = fetchSpy.mock.calls[0] as [string, RequestInit]
    expect(url).toBe("/api/v1/devices/dev-2")
    expect(init.method).toBe("PATCH")
    expect(JSON.parse(init.body as string)).toEqual({ fleet_id: null })
  })

  it("throws the backend error message on a 404 foreign-project fleet", async () => {
    fetchSpy.mockResolvedValueOnce(
      errResponse(404, { error: "fleet 11111111-2222-3333-4444-555555555555" }) as Response,
    )

    await expect(api.devices.setFleet("dev-3", "foreign-fleet")).rejects.toThrow(
      /fleet 11111111-2222-3333-4444-555555555555/,
    )
  })
})
