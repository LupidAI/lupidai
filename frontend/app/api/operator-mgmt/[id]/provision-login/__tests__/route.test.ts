/**
 * TENANCY-GAP — POST /api/operator-mgmt/:id/provision-login
 *
 * Verifies the "approve + provision Zitadel login" flow:
 *   1. Happy path approves the pending Rust operator AND creates the Zitadel
 *      user with the right args, returning 201 { ok, email, tenant_id }.
 *   2. A Zitadel 409 (login already exists) is idempotent success, not a hard fail.
 *   3. Non-admins are rejected.
 */
import { describe, it, expect, vi, beforeEach } from "vitest"
import { NextRequest } from "next/server"

// ── Mock the session ──────────────────────────────────────────────────────────
const authMock = vi.fn()
vi.mock("@/auth", () => ({ auth: () => authMock() }))

// ── Mock the reusable Zitadel primitive ──────────────────────────────────────
const createZitadelUserMock = vi.fn()
vi.mock("@/lib/zitadel", () => ({
  createZitadelUser: (...args: unknown[]) => createZitadelUserMock(...args),
}))

// ── Mock the Rust approve call (node http) ────────────────────────────────────
interface HttpCall { path: string; method: string }
let httpCalls: HttpCall[] = []
let approveStatus = 200
vi.mock("http", () => ({
  default: {
    request: (opts: { path: string; method: string }, cb: (res: unknown) => void) => {
      httpCalls.push({ path: opts.path, method: opts.method })
      const res = { statusCode: approveStatus, resume: () => {} }
      queueMicrotask(() => cb(res))
      return { on: () => {}, write: () => {}, end: () => {} }
    },
  },
}))

import { POST } from "../route"

function makeReq(body: unknown): NextRequest {
  return new NextRequest("http://localhost/api/operator-mgmt/op-1/provision-login", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  })
}

const VALID_BODY = {
  email: "admin@tenant.example.com",
  full_name: "Tenant Admin",
  tenant_id: "tenant-x",
  password: "Str0ng!Pass9",
}

beforeEach(() => {
  httpCalls = []
  approveStatus = 200
  authMock.mockReset()
  createZitadelUserMock.mockReset()
  authMock.mockResolvedValue({ user: { email: "caller@sys", role: "admin", tenant_id: "tenant-x" } })
})

describe("POST /api/operator-mgmt/:id/provision-login", () => {
  it("approves the pending Rust operator AND creates the Zitadel login", async () => {
    createZitadelUserMock.mockResolvedValue({ user_id: "z-1" })

    const res = await POST(makeReq(VALID_BODY), { params: Promise.resolve({ id: "op-1" }) })

    expect(res.status).toBe(201)
    expect(await res.json()).toMatchObject({ ok: true, email: VALID_BODY.email, tenant_id: "tenant-x" })

    // Rust approve was called at the correct path — not a second operator create.
    expect(httpCalls).toHaveLength(1)
    expect(httpCalls[0]).toEqual({ path: "/api/v1/tenant/operators/op-1/approve", method: "POST" })

    // Zitadel primitive reused with (fullName, email, password, role, tenantId).
    expect(createZitadelUserMock).toHaveBeenCalledWith(
      "Tenant Admin",
      "admin@tenant.example.com",
      "Str0ng!Pass9",
      "admin",
      "tenant-x",
    )
  })

  it("treats a Zitadel 409 (already exists) as idempotent success", async () => {
    createZitadelUserMock.mockRejectedValue(new Error("A user with this email already exists"))

    const res = await POST(makeReq(VALID_BODY), { params: Promise.resolve({ id: "op-1" }) })

    expect(res.status).toBe(200)
    expect(await res.json()).toMatchObject({ ok: true, already_provisioned: true, tenant_id: "tenant-x" })
    expect(createZitadelUserMock).toHaveBeenCalledTimes(1)
  })

  it("skips the Rust approve for the by-email sentinel but still provisions the login", async () => {
    createZitadelUserMock.mockResolvedValue({ user_id: "z-2" })

    const req = new NextRequest("http://localhost/api/operator-mgmt/by-email/provision-login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(VALID_BODY),
    })
    const res = await POST(req, { params: Promise.resolve({ id: "by-email" }) })

    expect(res.status).toBe(201)
    expect(httpCalls).toHaveLength(0)
    expect(createZitadelUserMock).toHaveBeenCalledTimes(1)
  })

  it("rejects non-admin callers with 403", async () => {
    authMock.mockResolvedValue({ user: { email: "v@sys", role: "viewer", tenant_id: "tenant-x" } })

    const res = await POST(makeReq(VALID_BODY), { params: Promise.resolve({ id: "op-1" }) })

    expect(res.status).toBe(403)
    expect(createZitadelUserMock).not.toHaveBeenCalled()
    expect(httpCalls).toHaveLength(0)
  })
})
