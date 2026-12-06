// @vitest-environment node
//
// RBAC-03d (GR-45) — BFF OIDC token-forward.
// Verifies proxy.ts forwards the Zitadel access token as the
// X-Agentum-Oidc-Token header when the session carries one (OIDC sessions),
// and omits the header entirely when absent (Credentials/password sessions,
// where auth.ts sets accessToken="").
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"
import { NextRequest } from "next/server"

vi.mock("next-auth/jwt", () => ({ getToken: vi.fn() }))

const HOME_TENANT = "00000000-0000-0000-0000-0000000000aa"
const ACCESS_TOKEN = "zitadel-access-token-abc123"
const ID_TOKEN = "zitadel-id-token-xyz789"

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

function apiReq(): NextRequest {
  return new NextRequest("http://localhost:3000/api/v1/agents")
}

/** Injected request headers surface as `x-middleware-request-<header>`. */
function oidcFromResponse(res: Response): string | null {
  return res.headers.get("x-middleware-request-x-agentum-oidc-token")
}

describe("proxy RBAC-03d X-Agentum-Oidc-Token forward", () => {
  it("OIDC session with access token → forwards X-Agentum-Oidc-Token", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({
      email: "op@x.io",
      role: "operator",
      tenant_id: HOME_TENANT,
      accessToken: ACCESS_TOKEN,
    })

    const res = await proxy(apiReq())

    expect(oidcFromResponse(res)).toBe(ACCESS_TOKEN)
    // The HMAC header is still set — the OIDC header is purely additive.
    expect(res.headers.get("x-middleware-request-x-agentum-operator")).toBeTruthy()
  })

  it("Credentials session (empty access token) → omits X-Agentum-Oidc-Token", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({
      email: "pw@x.io",
      role: "operator",
      tenant_id: HOME_TENANT,
      accessToken: "",
    })

    const res = await proxy(apiReq())

    expect(oidcFromResponse(res)).toBeNull()
    expect(res.headers.get("x-middleware-request-x-agentum-operator")).toBeTruthy()
  })

  it("session with no accessToken field → omits X-Agentum-Oidc-Token", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({
      email: "pw@x.io",
      role: "operator",
      tenant_id: HOME_TENANT,
    })

    const res = await proxy(apiReq())

    expect(oidcFromResponse(res)).toBeNull()
  })

  it("AGENTUM_FORWARD_OIDC_TOKEN=false → omits the header even for OIDC sessions", async () => {
    vi.stubEnv("AGENTUM_FORWARD_OIDC_TOKEN", "false")
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({
      email: "op@x.io",
      role: "operator",
      tenant_id: HOME_TENANT,
      accessToken: ACCESS_TOKEN,
    })

    const res = await proxy(apiReq())

    expect(oidcFromResponse(res)).toBeNull()
    expect(res.headers.get("x-middleware-request-x-agentum-operator")).toBeTruthy()
  })

  it("any other AGENTUM_FORWARD_OIDC_TOKEN value keeps the forward on", async () => {
    vi.stubEnv("AGENTUM_FORWARD_OIDC_TOKEN", "0")
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({
      email: "op@x.io",
      role: "operator",
      tenant_id: HOME_TENANT,
      accessToken: ACCESS_TOKEN,
    })

    const res = await proxy(apiReq())

    expect(oidcFromResponse(res)).toBe(ACCESS_TOKEN)
  })

  it("Task K: OIDC session with an ID token → forwards the ID token, not the access token", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({
      email: "op@x.io",
      role: "operator",
      tenant_id: HOME_TENANT,
      accessToken: ACCESS_TOKEN,
      idToken: ID_TOKEN,
    })

    const res = await proxy(apiReq())

    expect(oidcFromResponse(res)).toBe(ID_TOKEN)
  })

  it("Task K: empty ID token (pre-upgrade session) falls back to the access token", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({
      email: "op@x.io",
      role: "operator",
      tenant_id: HOME_TENANT,
      accessToken: ACCESS_TOKEN,
      idToken: "",
    })

    const res = await proxy(apiReq())

    expect(oidcFromResponse(res)).toBe(ACCESS_TOKEN)
  })

  it("Task K: AGENTUM_FORWARD_OIDC_TOKEN=false also suppresses the ID token", async () => {
    vi.stubEnv("AGENTUM_FORWARD_OIDC_TOKEN", "false")
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({
      email: "op@x.io",
      role: "operator",
      tenant_id: HOME_TENANT,
      accessToken: ACCESS_TOKEN,
      idToken: ID_TOKEN,
    })

    const res = await proxy(apiReq())

    expect(oidcFromResponse(res)).toBeNull()
  })

  it("strips a client-sent X-Agentum-Oidc-Token on Credentials sessions", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({
      email: "pw@x.io",
      role: "operator",
      tenant_id: HOME_TENANT,
      accessToken: "",
    })
    const req = new NextRequest("http://localhost:3000/api/v1/agents", {
      headers: { "X-Agentum-Oidc-Token": "attacker-forged-token" },
    })

    const res = await proxy(req)

    expect(oidcFromResponse(res)).toBeNull()
  })

  it("strips a client-sent X-Agentum-Oidc-Token when forwarding is disabled", async () => {
    vi.stubEnv("AGENTUM_FORWARD_OIDC_TOKEN", "false")
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({
      email: "op@x.io",
      role: "operator",
      tenant_id: HOME_TENANT,
      accessToken: ACCESS_TOKEN,
    })
    const req = new NextRequest("http://localhost:3000/api/v1/agents", {
      headers: { "X-Agentum-Oidc-Token": "attacker-forged-token" },
    })

    const res = await proxy(req)

    expect(oidcFromResponse(res)).toBeNull()
  })

  it("replaces a client-sent X-Agentum-Oidc-Token with the session token", async () => {
    const { getToken, proxy } = await getMocks()
    getToken.mockResolvedValue({
      email: "op@x.io",
      role: "operator",
      tenant_id: HOME_TENANT,
      accessToken: ACCESS_TOKEN,
    })
    const req = new NextRequest("http://localhost:3000/api/v1/agents", {
      headers: { "X-Agentum-Oidc-Token": "attacker-forged-token" },
    })

    const res = await proxy(req)

    expect(oidcFromResponse(res)).toBe(ACCESS_TOKEN)
  })
})
