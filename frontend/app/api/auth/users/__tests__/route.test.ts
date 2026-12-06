/**
 * W2P-T6 — GET /api/auth/users error classification.
 *
 * The tenant overview's Operators card has to tell "the identity provider is
 * not reachable" apart from "it answered with an error", so the BFF tags the
 * 502 with a `code`. The upstream host never reaches the response body.
 */
import { describe, it, expect, vi, beforeEach } from "vitest"

const authMock = vi.fn()
vi.mock("@/auth", () => ({ auth: () => authMock() }))

const listZitadelUsersMock = vi.fn()
vi.mock("@/lib/zitadel", () => ({
  listZitadelUsers: (...args: unknown[]) => listZitadelUsersMock(...args),
  createZitadelUser: vi.fn(),
}))

import { GET } from "../route"

function connError(code: string): Error {
  return Object.assign(new Error(`connect ${code} 127.0.0.1:8080`), { code })
}

beforeEach(() => {
  authMock.mockReset()
  listZitadelUsersMock.mockReset()
  authMock.mockResolvedValue({ user: { email: "a@t", role: "admin", tenant_id: "tenant-x" } })
  vi.spyOn(console, "error").mockImplementation(() => {})
})

describe("GET /api/auth/users", () => {
  it("returns the tenant's users on success", async () => {
    listZitadelUsersMock.mockResolvedValue([
      { user_id: "u1", role: "admin", tenant_id: "tenant-x" },
      { user_id: "u2", role: "superadmin", tenant_id: "tenant-x" },
    ])
    const res = await GET()
    expect(res.status).toBe(200)
    const body = await res.json()
    // Admins never see superadmin accounts.
    expect(body.users.map((u: { user_id: string }) => u.user_id)).toEqual(["u1"])
    expect(listZitadelUsersMock).toHaveBeenCalledWith("tenant-x")
  })

  it("tags a refused connection as idp_unreachable without leaking the host", async () => {
    listZitadelUsersMock.mockRejectedValue(connError("ECONNREFUSED"))
    const res = await GET()
    expect(res.status).toBe(502)
    const body = await res.json()
    expect(body.code).toBe("idp_unreachable")
    expect(body.error).toBe("Can't reach the identity provider")
    expect(JSON.stringify(body)).not.toContain("127.0.0.1")
  })

  it("detects an unreachable IdP inside an AggregateError (dual-stack connect)", async () => {
    listZitadelUsersMock.mockRejectedValue(
      new AggregateError([connError("ECONNREFUSED"), connError("ECONNREFUSED")], "connect failed"),
    )
    const res = await GET()
    expect((await res.json()).code).toBe("idp_unreachable")
  })

  it("tags an IdP-side error response as idp_error", async () => {
    listZitadelUsersMock.mockRejectedValue(new Error("Zitadel listUsers failed (401)"))
    const res = await GET()
    expect(res.status).toBe(502)
    const body = await res.json()
    expect(body.code).toBe("idp_error")
    expect(body.error).toBe("Failed to list users from Zitadel")
  })

  it("rejects non-admin callers before touching the IdP", async () => {
    authMock.mockResolvedValue({ user: { email: "v@t", role: "viewer", tenant_id: "tenant-x" } })
    const res = await GET()
    expect(res.status).toBe(403)
    expect(listZitadelUsersMock).not.toHaveBeenCalled()
  })
})
