// @vitest-environment node
//
// G2 — super-admin/support tenant-context switcher (proxy.ts override).
// Verifies the `lupid_acting_tenant` cookie overrides the HMAC tenant for
// platform roles only; non-platform roles are always pinned to home tenant.
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"
import { NextRequest } from "next/server"

vi.mock("next-auth/jwt", () => ({ getToken: vi.fn() }))

const HOME_TENANT = "00000000-0000-0000-0000-0000000000aa"
const ACTING_TENANT = "b0d99826-0000-4000-8000-000000000000"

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

/**
 * Build a request to an API route carrying the acting-tenant cookie.
 * NextRequest reads cookies from the standard Cookie header.
 */
function apiReqWithCookie(cookie?: string): NextRequest {
  const headers: Record<string, string> = {}
  if (cookie) headers["cookie"] = cookie
  return new NextRequest("http://localhost:3000/api/v1/agents", { headers })
}

/**
 * The injected operator header is exposed by NextResponse.next({ request }) as
 * `x-middleware-request-x-agentum-operator`. Format:
 *   `<email>|<role>|<tenant_id>|<window>.<hmac>`. Extract the tenant field.
 */
function tenantFromResponse(res: Response): string | null {
  const op = res.headers.get("x-middleware-request-x-agentum-operator")
  if (!op) return null
  // Payload is everything before the FINAL dot (the `.<hmac>` separator).
  // Split on lastIndexOf so an email containing dots (e.g. r@x.io) stays intact.
  const payload = op.slice(0, op.lastIndexOf("."))
  const parts = payload.split("|")
  return parts[2] ?? null
}

describe("proxy G2 acting-tenant override", () => {
  it("super-admin + cookie → HMAC tenant = acting tenant", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({ email: "root@x.io", role: "superadmin", tenant_id: HOME_TENANT })

    const res = await proxy(apiReqWithCookie(`lupid_acting_tenant=${ACTING_TENANT}`))

    expect(tenantFromResponse(res)).toBe(ACTING_TENANT)
    expect(res.headers.get("x-middleware-request-x-tenant-id")).toBe(ACTING_TENANT)
  })

  it("support role + cookie → HMAC tenant = acting tenant", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({ email: "support@x.io", role: "support", tenant_id: HOME_TENANT })

    const res = await proxy(apiReqWithCookie(`lupid_acting_tenant=${ACTING_TENANT}`))

    expect(tenantFromResponse(res)).toBe(ACTING_TENANT)
  })

  it("auditor role + cookie → HMAC tenant = acting tenant (RBAC-03c)", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({ email: "auditor@x.io", role: "auditor", tenant_id: HOME_TENANT })

    const res = await proxy(apiReqWithCookie(`lupid_acting_tenant=${ACTING_TENANT}`))

    expect(tenantFromResponse(res)).toBe(ACTING_TENANT)
    expect(res.headers.get("x-middleware-request-x-tenant-id")).toBe(ACTING_TENANT)
  })

  it("non-platform role + cookie → home tenant (override ignored)", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({ email: "op@x.io", role: "operator", tenant_id: HOME_TENANT })

    const res = await proxy(apiReqWithCookie(`lupid_acting_tenant=${ACTING_TENANT}`))

    expect(tenantFromResponse(res)).toBe(HOME_TENANT)
    expect(res.headers.get("x-middleware-request-x-tenant-id")).toBe(HOME_TENANT)
  })

  it("admin role + cookie → home tenant (admin is not a platform role)", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({ email: "admin@x.io", role: "admin", tenant_id: HOME_TENANT })

    const res = await proxy(apiReqWithCookie(`lupid_acting_tenant=${ACTING_TENANT}`))

    expect(tenantFromResponse(res)).toBe(HOME_TENANT)
  })

  it("super-admin with no cookie → home tenant", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({ email: "root@x.io", role: "superadmin", tenant_id: HOME_TENANT })

    const res = await proxy(apiReqWithCookie())

    expect(tenantFromResponse(res)).toBe(HOME_TENANT)
  })

  it("super-admin + malformed (non-UUID) cookie → home tenant (rejected)", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({ email: "root@x.io", role: "superadmin", tenant_id: HOME_TENANT })

    const res = await proxy(apiReqWithCookie("lupid_acting_tenant=not-a-uuid"))

    expect(tenantFromResponse(res)).toBe(HOME_TENANT)
  })
})
