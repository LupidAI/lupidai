/**
 * U1 fix round 1 — `Device.enforcement` drives a trust-bearing "the device
 * fetched the live policy" line, so it is shape-validated at the API
 * boundary. A malformed block must never read as "current": it degrades to
 * `null` (the card then says "unavailable") while the rest of the device
 * page still loads.
 */
import { afterEach, describe, expect, it, vi } from "vitest"

import { api } from "@/lib/api"

function stub(body: unknown) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () =>
      new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } }),
    ),
  )
}

const DEVICE = {
  device_id: "dev-1",
  machine_hostname: "host-1",
  platform: "linux",
  installed_agents: [],
  status: "active",
  enrolled_at: "2026-10-01T00:00:00Z",
  last_heartbeat_at: null,
  policy_version: "v0",
}

const GOOD = {
  agent_id: "a-1",
  agent_name: "device:host-1",
  governance_posture: null,
  has_policy: true,
  policy_hash: "a".repeat(64),
  bundle_fetched_at: "2026-10-09T00:00:00Z",
  bundle_policy_hash: "a".repeat(64),
  fetched_current: true,
  live_revision: { revision_id: "r-1", seq: 3, state_changed_at: "2026-10-09T00:00:00Z" },
}

describe("api.devices.get — enforcement validation", () => {
  afterEach(() => vi.unstubAllGlobals())

  it("passes a well-formed enforcement block through", async () => {
    stub({ ...DEVICE, enforcement: GOOD })
    const d = await api.devices.get("dev-1")
    expect(d.enforcement).toEqual(GOOD)
  })

  it("keeps null / absent as is", async () => {
    stub({ ...DEVICE, enforcement: null })
    expect((await api.devices.get("dev-1")).enforcement).toBeNull()
    stub(DEVICE)
    expect((await api.devices.get("dev-1")).enforcement).toBeUndefined()
  })

  it("degrades a malformed block to null instead of trusting it", async () => {
    stub({ ...DEVICE, enforcement: { ...GOOD, fetched_current: "yes" } })
    const d = await api.devices.get("dev-1")
    expect(d.enforcement).toBeNull()
    expect(d.device_id).toBe("dev-1")
  })
})
