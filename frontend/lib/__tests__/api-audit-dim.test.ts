/**
 * V01b — assert the three audit-list builders bracket-encode `dim` per the
 * V01a backend contract.
 *
 * Wire shape (single source of truth: `parse_dim_filters` at
 * `crates/agentum-api/src/routes/audit.rs:172`):
 *
 *   ?dim[account_id]=acme&dim[user_class]=paying
 *
 * The default axum extractor (`Query<T>` via `serde_urlencoded`) does NOT
 * support bracket-map decoding; the backend walks the raw query string.
 * That contract is fragile — drop the bracket pair shape and the dimension
 * filter silently no-ops. This suite pins it.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { api } from "@/lib/api"

type CapturedRequest = { url: string; init?: RequestInit }
let captured: CapturedRequest[] = []

beforeEach(() => {
  captured = []
  // Capture every fetch call the api helpers make. Returning a minimal
  // success Response keeps the api wrapper's 401/403 paths cold.
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
      captured.push({ url: String(url), init })
      return new Response(
        JSON.stringify({ events: [], total: 0, offset: 0 }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      )
    }),
  )
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

function urlOf(): URL {
  expect(captured).toHaveLength(1)
  // `URLSearchParams` decodes brackets on parse — assert against the
  // raw URL string AND the parsed map so a future shape regression
  // (e.g. `dim%5Baccount_id%5D=acme`) still fails the bracket assertion.
  return new URL(captured[0].url, "http://localhost")
}

describe("V01b — audit list builders bracket-encode `dim`", () => {
  it("api.audit.list emits `?dim[<k>]=<v>` for project scope", async () => {
    await api.audit.list("ws-1", "p-1", {
      agent_id: "a-1",
      dim: { account_id: "acme", user_class: "paying" },
    })
    const url = urlOf()
    // Path is rewritten via /api/v1 in `req()`.
    expect(url.pathname).toBe("/api/v1/workspaces/ws-1/projects/p-1/audit")
    // Raw query must carry the bracket literals — search the unencoded
    // form `URL.search` exposes after WHATWG URL normalisation.
    expect(url.search).toContain("dim%5Baccount_id%5D=acme")
    expect(url.search).toContain("dim%5Buser_class%5D=paying")
    // Cross-check via the params map — `URLSearchParams.get("dim[<k>]")`
    // works because WHATWG URL decodes percent escapes on access.
    expect(url.searchParams.get("dim[account_id]")).toBe("acme")
    expect(url.searchParams.get("dim[user_class]")).toBe("paying")
    // Flat scalars stay in their non-bracket shape.
    expect(url.searchParams.get("agent_id")).toBe("a-1")
    // Sanity: no `dim=[object Object]` leakage from the flatten path.
    expect(url.searchParams.get("dim")).toBeNull()
  })

  it("api.workspaces.auditEvents emits `?dim[<k>]=<v>` for workspace scope", async () => {
    await api.workspaces.auditEvents("ws-1", {
      dim: { account_id: "acme" },
      limit: 50,
    })
    const url = urlOf()
    expect(url.pathname).toBe("/api/v1/workspaces/ws-1/audit/events")
    expect(url.searchParams.get("dim[account_id]")).toBe("acme")
    expect(url.searchParams.get("limit")).toBe("50")
  })

  it("api.tenant.audit.events emits `?dim[<k>]=<v>` for cross-workspace scope", async () => {
    await api.tenant.audit.events({
      workspace_id: "ws-1",
      dim: { region: "us_east" },
    })
    const url = urlOf()
    expect(url.pathname).toBe("/api/v1/tenant/audit/events")
    expect(url.searchParams.get("dim[region]")).toBe("us_east")
    expect(url.searchParams.get("workspace_id")).toBe("ws-1")
  })

  it("omits `dim[<k>]=` when the value is empty (spec § Risk: no empty params)", async () => {
    await api.audit.list("ws-1", "p-1", {
      agent_id: "a-1",
      dim: { account_id: "", user_class: "paying" },
    })
    const url = urlOf()
    expect(url.searchParams.has("dim[account_id]")).toBe(false)
    expect(url.searchParams.get("dim[user_class]")).toBe("paying")
  })

  it("emits no `dim`-shaped params when the dim map is undefined (regression: clean URL)", async () => {
    await api.audit.list("ws-1", "p-1", { agent_id: "a-1" })
    const url = urlOf()
    // No bracket-encoded dim keys.
    expect(url.search.includes("dim%5B")).toBe(false)
    // And no rogue `dim=` from a flatten path.
    expect(url.searchParams.has("dim")).toBe(false)
  })

  it("percent-escapes the value (preserves whitespace and other reserved chars)", async () => {
    await api.audit.list("ws-1", "p-1", {
      dim: { plan: "Acme Premium" },
    })
    const url = urlOf()
    // URLSearchParams encodes spaces as `+`; the V01a parser's
    // `url_decode` accepts both `+` and `%20` per HTML form semantics.
    const search = url.search
    expect(
      search.includes("dim%5Bplan%5D=Acme+Premium")
        || search.includes("dim%5Bplan%5D=Acme%20Premium"),
    ).toBe(true)
    expect(url.searchParams.get("dim[plan]")).toBe("Acme Premium")
  })
})
