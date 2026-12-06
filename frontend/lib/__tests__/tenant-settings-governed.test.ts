/**
 * GOV-2 — api.tenantSettings.upsertGoverned must normalize the backend's
 * HTTP status into the { outcome, revision_id } envelope Foundation B detects,
 * because the 202/200 body is a plain TenantSettingsRecord (no outcome field).
 * Also covers the promptBlocklist client wire shape.
 */
import { afterEach, describe, expect, it, vi } from "vitest";

import { api } from "@/lib/api";

const REC = { tenant_id: "t1", allow_scoped_admin: null };

function jsonResponse(status: number, headers?: Record<string, string>) {
  return new Response(JSON.stringify(REC), { status, headers });
}

afterEach(() => vi.restoreAllMocks());

describe("api.tenantSettings.upsertGoverned", () => {
  it("normalizes a 202 + X-Agentum-Revision-Id into a queued envelope", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(jsonResponse(202, { "X-Agentum-Revision-Id": "abcd1234ef567890" }));

    const res = await api.tenantSettings.upsertGoverned("t1", {
      require_two_person: true,
    });

    expect(res.outcome).toBe("queued_awaiting_approval");
    expect(res.revision_id).toBe("abcd1234ef567890");
    // Sent ONLY the one critical field (mixed PUTs are rejected 400).
    const init = fetchMock.mock.calls[0][1] as RequestInit;
    expect(init.method).toBe("PUT");
    expect(JSON.parse(init.body as string)).toEqual({ require_two_person: true });
  });

  it("normalizes a 200 into applied_live with no revision id", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResponse(200));

    const res = await api.tenantSettings.upsertGoverned("t1", {
      mcp_fence_enabled: false,
    });

    expect(res.outcome).toBe("applied_live");
    expect(res.revision_id).toBeUndefined();
  });

  it("throws on a non-ok status", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ error: "mixed critical PUT" }), { status: 400 }),
    );
    await expect(
      api.tenantSettings.upsertGoverned("t1", { require_two_person: true }),
    ).rejects.toThrow(/mixed critical PUT/);
  });
});

describe("api.promptBlocklist", () => {
  it("add POSTs { hash, reason } to /tenant/prompt-blocklist", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response(JSON.stringify({ ok: true, hash: "deadbeef" }), { status: 200 }));

    await api.promptBlocklist.add("deadbeef", "known jailbreak");

    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toContain("/api/v1/tenant/prompt-blocklist");
    expect((init as RequestInit).method).toBe("POST");
    expect(JSON.parse((init as RequestInit).body as string)).toEqual({
      hash: "deadbeef",
      reason: "known jailbreak",
    });
  });

  it("remove DELETEs the hash-scoped path", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response(JSON.stringify({ ok: true }), { status: 200 }));

    await api.promptBlocklist.remove("deadbeef");

    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toContain("/tenant/prompt-blocklist/deadbeef");
    expect((init as RequestInit).method).toBe("DELETE");
  });
});
