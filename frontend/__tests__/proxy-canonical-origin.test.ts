// @vitest-environment node
//
// NEW-1 — opening the console on a host different from the configured
// canonical origin (NEXTAUTH_URL / AUTH_URL — e.g. 127.0.0.1:13000 vs
// localhost:13000) breaks Zitadel OIDC: the PKCE cookie NextAuth sets lands
// on the request host, but the IdP redirects back to the canonical
// `redirect_uri` derived from NEXTAUTH_URL, which is on a different host —
// so the callback never sees the cookie and fails with error=Configuration.
//
// Fix: redirect to the canonical origin (preserving path + query) whenever
// one is configured and the request host doesn't match it — except for
// health-probe traffic, which must never be redirected (kubelet does not
// follow redirects the way a browser does, and `/api/v1/health` is a public,
// unauthenticated path other tooling also depends on).
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { NextRequest } from "next/server"

vi.mock("next-auth/jwt", () => ({ getToken: vi.fn() }))

async function getMocks() {
  const { getToken } = await import("next-auth/jwt")
  const proxy = (await import("@/proxy")).default
  return { getToken: getToken as ReturnType<typeof vi.fn>, proxy }
}

beforeEach(() => {
  vi.stubEnv("NEXTAUTH_SECRET", "test-secret")
  vi.stubEnv("AGENTUM_OPERATOR_SECRET", "0123456789abcdef".repeat(4))
})

afterEach(() => {
  vi.unstubAllEnvs()
  vi.clearAllMocks()
})

describe("proxy NEW-1 — canonical-origin redirect", () => {
  it("redirects a mismatched host to the canonical NEXTAUTH_URL origin, preserving path + query", async () => {
    vi.stubEnv("NEXTAUTH_URL", "http://localhost:13000")
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue(null)

    const res = await proxy(
      new NextRequest("http://127.0.0.1:13000/login?from=%2Fworkspaces", {
        headers: { host: "127.0.0.1:13000" },
      }),
    )

    expect([301, 302, 307, 308]).toContain(res.status)
    const loc = new URL(res.headers.get("location") ?? "")
    expect(loc.origin).toBe("http://localhost:13000")
    expect(loc.pathname).toBe("/login")
    expect(loc.searchParams.get("from")).toBe("/workspaces")
  })

  it("falls back to AUTH_URL when NEXTAUTH_URL is unset", async () => {
    vi.stubEnv("AUTH_URL", "http://localhost:13000")
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue(null)

    const res = await proxy(
      new NextRequest("http://127.0.0.1:13000/login", {
        headers: { host: "127.0.0.1:13000" },
      }),
    )

    expect([301, 302, 307, 308]).toContain(res.status)
    const loc = new URL(res.headers.get("location") ?? "")
    expect(loc.host).toBe("localhost:13000")
  })

  it("does not redirect when the request host already matches canonical", async () => {
    vi.stubEnv("NEXTAUTH_URL", "http://localhost:13000")
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue(null)

    const res = await proxy(
      new NextRequest("http://localhost:13000/login", {
        headers: { host: "localhost:13000" },
      }),
    )
    expect(res.headers.get("x-middleware-next")).toBe("1")
  })

  it("does not redirect when no canonical origin is configured", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue(null)

    const res = await proxy(
      new NextRequest("http://127.0.0.1:13000/login", {
        headers: { host: "127.0.0.1:13000" },
      }),
    )
    expect(res.headers.get("x-middleware-next")).toBe("1")
  })

  it("never redirects the health-probe path, even on a mismatched host", async () => {
    vi.stubEnv("NEXTAUTH_URL", "http://localhost:13000")
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue(null)

    const res = await proxy(
      new NextRequest("http://127.0.0.1:13000/api/v1/health", {
        headers: { host: "127.0.0.1:13000" },
      }),
    )
    expect(res.status).not.toBe(307)
    expect(res.status).not.toBe(308)
    expect(res.headers.get("location")).toBeNull()
  })

  it("never redirects a kube-probe liveness/readiness request to the canonical origin", async () => {
    vi.stubEnv("NEXTAUTH_URL", "http://localhost:13000")
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue(null)

    const res = await proxy(
      new NextRequest("http://10.0.0.5:13000/", {
        headers: { host: "10.0.0.5:13000", "user-agent": "kube-probe/1.29" },
      }),
    )
    // Unauthenticated page nav still bounces to /login (unrelated, normal
    // behavior) — the point is it must NOT be rehosted onto the canonical
    // origin along the way.
    const loc = res.headers.get("location")
    if (loc) expect(new URL(loc).host).toBe("10.0.0.5:13000")
  })
})

describe("proxy — open-redirect guard (canonical-origin redirect)", () => {
  // `new URL(pathname + search, canonical)` treats a pathname starting with
  // "//" as a network-path reference, so it resolves against a DIFFERENT
  // host than `canonical` — redirecting the user off-origin. The fix must
  // always land on `canonical`'s own origin.
  it.each([
    ["//evil.com/x", "//evil.com/x"],
    ["/\\evil.com", "/\\evil.com"],
    ["/%2F%2Fevil.com", "/%2F%2Fevil.com"],
  ])("never redirects off the canonical origin for path %s", async (rawPath) => {
    vi.stubEnv("NEXTAUTH_URL", "http://localhost:13000")
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue(null)

    const res = await proxy(
      new NextRequest(`http://127.0.0.1:13000${rawPath}`, {
        headers: { host: "127.0.0.1:13000" },
      }),
    )

    const loc = res.headers.get("location")
    if (loc) {
      expect(new URL(loc).origin).toBe("http://localhost:13000")
    } else {
      // No redirect at all is also an acceptable, safe outcome.
      expect(loc).toBeNull()
    }
  })

  it("still redirects normal paths + query strings to the canonical origin", async () => {
    vi.stubEnv("NEXTAUTH_URL", "http://localhost:13000")
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue(null)

    const res = await proxy(
      new NextRequest("http://127.0.0.1:13000/workspaces/ws1?tab=audit", {
        headers: { host: "127.0.0.1:13000" },
      }),
    )

    expect([301, 302, 307, 308]).toContain(res.status)
    const loc = new URL(res.headers.get("location") ?? "")
    expect(loc.origin).toBe("http://localhost:13000")
    expect(loc.pathname).toBe("/workspaces/ws1")
    expect(loc.searchParams.get("tab")).toBe("audit")
  })
})
