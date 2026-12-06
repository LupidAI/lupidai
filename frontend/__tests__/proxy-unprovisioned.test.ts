// @vitest-environment node
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"
import { NextRequest } from "next/server"

vi.mock("next-auth/jwt", () => ({ getToken: vi.fn() }))

const SYSTEM_TENANT_ID = "00000000-0000-0000-0000-000000000001"

// Resolved lazily inside each test so the env stubs are in place first.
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

describe("proxy GR-14F fail-closed", () => {
  it("returns a structured 403 for API routes when the session has no tenant", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({ email: "u@x.io", role: "operator" })

    const res = await proxy(new NextRequest("http://localhost:3000/api/v1/agents"))

    expect(res.status).toBe(403)
    const body = await res.json()
    expect(body.error).toBe("account_not_provisioned")
    expect(typeof body.message).toBe("string")
    expect(body.message.length).toBeGreaterThan(0)
    // No operator header was injected.
    expect(res.headers.get("x-middleware-request-x-agentum-operator")).toBeNull()
  })

  it("redirects page navigations to /unprovisioned when the session has no tenant", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({ email: "u@x.io", role: "operator" })

    const res = await proxy(new NextRequest("http://localhost:3000/agents"))

    expect([307, 308]).toContain(res.status)
    expect(res.headers.get("location")?.endsWith("/unprovisioned")).toBe(true)
  })

  it("passes the holding page through without redirect or 403", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({ email: "u@x.io", role: "operator" })

    const res = await proxy(new NextRequest("http://localhost:3000/unprovisioned"))

    expect(res.status).not.toBe(403)
    expect(res.headers.get("location")).toBeNull()
    expect(res.headers.get("x-middleware-next")).toBe("1")
  })

  it("escape hatch coerces an unprovisioned session to the system tenant", async () => {
    vi.stubEnv("LUPID_DEV_ALLOW_SYSTEM_TENANT_FALLBACK", "true")
    vi.spyOn(console, "warn").mockImplementation(() => {})
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({ email: "u@x.io", role: "operator" })

    const res = await proxy(new NextRequest("http://localhost:3000/api/v1/agents"))

    expect(res.status).not.toBe(403)
    expect(res.headers.get("x-middleware-request-x-tenant-id")).toBe(SYSTEM_TENANT_ID)
    expect(res.headers.get("x-middleware-request-x-agentum-operator")).not.toBeNull()
  })

  it("leaves an explicit system-tenant superadmin unaffected", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({
      email: "admin@x.io",
      role: "superadmin",
      tenant_id: SYSTEM_TENANT_ID,
    })

    const res = await proxy(new NextRequest("http://localhost:3000/api/v1/agents"))

    expect(res.status).not.toBe(403)
    expect(res.headers.get("x-middleware-request-x-tenant-id")).toBe(SYSTEM_TENANT_ID)
  })

  it("treats an empty-string tenant (auth.ts sentinel) as unprovisioned", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({ email: "u@x.io", role: "operator", tenant_id: "" })

    const res = await proxy(new NextRequest("http://localhost:3000/api/v1/agents"))

    expect(res.status).toBe(403)
  })
})
