/**
 * DATA-1 — enforcement-critical response shapes are runtime-validated via
 * parsed<T>. A drift throws the typed ResponseShapeError (→ the scope
 * boundary's "data format changed" state), never a confidently-wrong success.
 */
import { afterEach, describe, expect, it, vi } from "vitest";

import { api } from "@/lib/api";
import { isResponseShapeError } from "@/lib/errors";

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status });
}
afterEach(() => vi.restoreAllMocks());

describe("DATA-1 capability-toggle validation", () => {
  it("accepts a valid applied-live outcome", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      json({ new_effective_set: ["cap.a"], from_state: "off", to_state: "on", side_effects: {} }),
    );
    const r = await api.capabilities.toggle("t", "agent", "customer_id", "acme", "cap.a", true);
    expect((r as { to_state: string }).to_state).toBe("on");
  });

  it("accepts a valid queued outcome", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      json({ outcome: "queued_awaiting_approval", revision_id: "rev1" }, 202),
    );
    const r = await api.capabilities.toggle("t", "agent", "customer_id", "acme", "cap.a", true);
    expect((r as { outcome: string }).outcome).toBe("queued_awaiting_approval");
  });

  it("throws ResponseShapeError on a malformed toggle payload", async () => {
    // Neither a valid applied (no new_effective_set) nor a valid queued (no revision_id).
    vi.spyOn(globalThis, "fetch").mockResolvedValue(json({ from_state: "off" }));
    await api.capabilities
      .toggle("t", "agent", "customer_id", "acme", "cap.a", true)
      .then(() => { throw new Error("should have thrown") })
      .catch((e: unknown) => expect(isResponseShapeError(e)).toBe(true));
  });
});

describe("DATA-1 engine-health validation", () => {
  it("throws ResponseShapeError on an invalid sync_state", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(json({ agent_id: "a1", sync_state: "bogus" }));
    await api.agents
      .engineHealth("a1")
      .then(() => { throw new Error("should have thrown") })
      .catch((e: unknown) => expect(isResponseShapeError(e)).toBe(true));
  });

  it("accepts a valid engine-health payload", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      json({ agent_id: "a1", sync_state: "in_sync", applied_bundle_hash: "h", desired_bundle_hash: "h" }),
    );
    const r = await api.agents.engineHealth("a1");
    expect(r.sync_state).toBe("in_sync");
  });
});
