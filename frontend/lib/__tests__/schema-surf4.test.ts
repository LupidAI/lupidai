/**
 * SURF-4 — api client for the schema cedar-preview / history / repair endpoints.
 * Verifies each hits the right path/method so the panel's authoritative-preview
 * swap + history tab + Admin repair are wired to the real backend routes.
 */
import { afterEach, describe, expect, it, vi } from "vitest";

import { api } from "@/lib/api";

afterEach(() => vi.restoreAllMocks());

function ok(body: unknown) {
  return new Response(JSON.stringify(body), { status: 200 });
}

describe("api.agents SURF-4 schema methods", () => {
  it("cedarPreview GETs /agents/:id/schema/cedar-preview", async () => {
    const f = vi.spyOn(globalThis, "fetch").mockResolvedValue(ok({ cedar: "# printer_version: 2\n", version: 2 }));
    const r = await api.agents.cedarPreview("a1");
    expect(String(f.mock.calls[0][0])).toContain("/agents/a1/schema/cedar-preview");
    expect(r.version).toBe(2);
    expect(r.cedar).toContain("printer_version");
  });

  it("schemaHistory GETs /agents/:id/schema/history", async () => {
    const f = vi.spyOn(globalThis, "fetch").mockResolvedValue(ok({ entries: [{ version: 2, created_at: "x" }] }));
    const r = await api.agents.schemaHistory("a1");
    expect(String(f.mock.calls[0][0])).toContain("/agents/a1/schema/history");
    expect(r.entries).toHaveLength(1);
  });

  it("repairSchema POSTs /agents/:id/schema/repair", async () => {
    const f = vi.spyOn(globalThis, "fetch").mockResolvedValue(ok({ version: 2, added_columns: ["dim_x"], reconciled_columns: [] }));
    const r = await api.agents.repairSchema("a1");
    const [url, init] = f.mock.calls[0];
    expect(String(url)).toContain("/agents/a1/schema/repair");
    expect((init as RequestInit).method).toBe("POST");
    expect(r.added_columns).toEqual(["dim_x"]);
  });
});
