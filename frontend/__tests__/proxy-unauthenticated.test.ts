// @vitest-environment node
//
// M7 — an expired / missing dashboard session must surface to API callers as
// a JSON 401 (so fetch / TanStack Query can detect auth loss), while page
// navigations keep the 302/307 → /login?from=… redirect.
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"
import { NextRequest } from "next/server"

vi.mock("next-auth/jwt", () => ({ getToken: vi.fn() }))

async function getMocks() {
  const { getToken } = await import("next-auth/jwt")
  const proxy = (await import("@/proxy")).default
  return { getToken: getToken as ReturnType<typeof vi.fn>, proxy }
}

beforeEach(() => {
  vi.stubEnv("NEXTAUTH_SECRET", "test-secret")
  vi.stubEnv("AGENTUM_OPERATOR_SECRET", "0123456789abcdef".repeat(4)) // 64 hex chars
})

afterEach(() => {
  vi.unstubAllEnvs()
  vi.clearAllMocks()
})

describe("proxy M7 — unauthenticated API calls get JSON 401", () => {
  it("returns JSON 401 (not a /login redirect) for /api/v1/* with no session", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue(null)

    const res = await proxy(new NextRequest("http://localhost:3000/api/v1/agents?limit=5"))

    expect(res.status).toBe(401)
    expect(res.headers.get("location")).toBeNull()
    expect(res.headers.get("content-type")).toContain("application/json")
    expect(res.headers.get("cache-control")).toBe("no-store")
    const body = await res.json()
    expect(body.error).toBe("unauthenticated")
    // No operator header was injected.
    expect(res.headers.get("x-middleware-request-x-agentum-operator")).toBeNull()
  })

  it("returns JSON 401 when the session is flagged RefreshTokenError (idle / refresh failure)", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({
      email: "op@x.io",
      role: "operator",
      tenant_id: "00000000-0000-0000-0000-0000000000aa",
      error: "RefreshTokenError",
    })

    const res = await proxy(new NextRequest("http://localhost:3000/api/v1/workspaces"))

    expect(res.status).toBe(401)
    expect((await res.json()).error).toBe("unauthenticated")
  })

  it("N18: a session flagged idle by jwt() gets a 401 with reason=idle", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({
      email: "op@x.io",
      role: "operator",
      tenant_id: "00000000-0000-0000-0000-0000000000aa",
      error: "RefreshTokenError",
      errorReason: "idle",
      lastActivityAt: Math.floor(Date.now() / 1000) - 40 * 60,
    })
    const res = await proxy(new NextRequest("http://localhost:3000/api/v1/workspaces"))
    expect(res.status).toBe(401)
    const body = await res.json()
    expect(body.error).toBe("unauthenticated")
    expect(body.reason).toBe("idle")
    expect(body.message).toMatch(/30 minutes of inactivity/)
  })

  it("N18: an activity clock past 30 min denies even when the cookie was never re-flagged", async () => {
    // getToken decodes the cookie without running jwt(); a tab that made no
    // session refetch after the cut-off has no `error` flag yet.
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({
      email: "op@x.io",
      role: "operator",
      tenant_id: "00000000-0000-0000-0000-0000000000aa",
      lastActivityAt: Math.floor(Date.now() / 1000) - 31 * 60,
    })
    const res = await proxy(new NextRequest("http://localhost:3000/api/v1/workspaces"))
    expect(res.status).toBe(401)
    expect((await res.json()).reason).toBe("idle")
  })

  it("N18: a 29-minute-old activity clock is still authenticated", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({
      email: "op@x.io",
      role: "operator",
      tenant_id: "00000000-0000-0000-0000-0000000000aa",
      lastActivityAt: Math.floor(Date.now() / 1000) - 29 * 60,
    })
    const res = await proxy(new NextRequest("http://localhost:3000/api/v1/workspaces"))
    expect(res.status).not.toBe(401)
  })

  it("N18: idle page navigation redirects to /login?from=…&reason=idle", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({
      email: "op@x.io",
      role: "operator",
      tenant_id: "00000000-0000-0000-0000-0000000000aa",
      error: "RefreshTokenError",
      errorReason: "idle",
    })
    const res = await proxy(new NextRequest("http://localhost:3000/workspaces/a/projects/b/audit"))
    expect([302, 307]).toContain(res.status)
    const loc = new URL(res.headers.get("location") ?? "")
    expect(loc.pathname).toBe("/login")
    expect(loc.searchParams.get("from")).toBe("/workspaces/a/projects/b/audit")
    expect(loc.searchParams.get("reason")).toBe("idle")
  })

  it("N18: a plain missing session redirects WITHOUT a reason param", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue(null)
    const res = await proxy(new NextRequest("http://localhost:3000/workspaces"))
    const loc = new URL(res.headers.get("location") ?? "")
    expect(loc.searchParams.get("reason")).toBeNull()
  })

  it("returns JSON 401 for non-versioned BFF /api/* routes too", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue(null)

    const res = await proxy(new NextRequest("http://localhost:3000/api/some-bff-route"))

    expect(res.status).toBe(401)
    expect(res.headers.get("location")).toBeNull()
  })

  it("still redirects page navigations to /login?from=… with no session", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue(null)

    const res = await proxy(new NextRequest("http://localhost:3000/workspaces/ws-1"))

    expect([302, 307, 308]).toContain(res.status)
    const loc = new URL(res.headers.get("location") ?? "")
    expect(loc.pathname).toBe("/login")
    expect(loc.searchParams.get("from")).toBe("/workspaces/ws-1")
  })

  it("leaves public API paths (/api/auth/*, /api/v1/health) untouched", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue(null)

    for (const p of ["/api/auth/session", "/api/v1/health"]) {
      const res = await proxy(new NextRequest(`http://localhost:3000${p}`))
      expect(res.status).not.toBe(401)
      expect(res.headers.get("x-middleware-next")).toBe("1")
    }
  })
})
