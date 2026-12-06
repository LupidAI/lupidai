import { describe, it, expect, vi, afterEach } from "vitest"
import {
  SYSTEM_TENANT_ID,
  resolveSessionTenant,
  devAllowSystemTenantFallback,
  zitadelOidcScope,
  ZITADEL_USER_METADATA_SCOPE,
} from "@/lib/provisioning"

afterEach(() => {
  vi.unstubAllEnvs()
  vi.restoreAllMocks()
})

describe("resolveSessionTenant", () => {
  it("returns an explicit tenant unchanged and provisioned", () => {
    expect(resolveSessionTenant("tenant-abc", "auth")).toEqual({
      tenant_id: "tenant-abc",
      unprovisioned: false,
    })
  })

  it("treats an explicit system-tenant UUID (superadmin) as provisioned", () => {
    // A real superadmin whose metadata explicitly contains the system tenant
    // must round-trip unaffected — only ABSENT metadata triggers unprovisioned.
    expect(resolveSessionTenant(SYSTEM_TENANT_ID, "auth")).toEqual({
      tenant_id: SYSTEM_TENANT_ID,
      unprovisioned: false,
    })
  })

  it("fails closed on undefined with env unset", () => {
    expect(resolveSessionTenant(undefined, "auth")).toEqual({
      tenant_id: "",
      unprovisioned: true,
    })
  })

  it("fails closed on null with env unset", () => {
    expect(resolveSessionTenant(null, "proxy")).toEqual({
      tenant_id: "",
      unprovisioned: true,
    })
  })

  it("fails closed on empty string with env unset", () => {
    expect(resolveSessionTenant("", "auth")).toEqual({
      tenant_id: "",
      unprovisioned: true,
    })
  })

  it("escape hatch coerces to system tenant and warns when set to 'true'", () => {
    vi.stubEnv("LUPID_DEV_ALLOW_SYSTEM_TENANT_FALLBACK", "true")
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {})
    expect(resolveSessionTenant(undefined, "proxy")).toEqual({
      tenant_id: SYSTEM_TENANT_ID,
      unprovisioned: false,
    })
    expect(warn).toHaveBeenCalledTimes(1)
    expect(warn.mock.calls[0][0]).toContain("[proxy]")
  })

  it("escape hatch is strict — 'false' does not enable it", () => {
    vi.stubEnv("LUPID_DEV_ALLOW_SYSTEM_TENANT_FALLBACK", "false")
    expect(resolveSessionTenant(undefined, "auth")).toEqual({
      tenant_id: "",
      unprovisioned: true,
    })
  })

  it("escape hatch is strict — '1' does not enable it", () => {
    vi.stubEnv("LUPID_DEV_ALLOW_SYSTEM_TENANT_FALLBACK", "1")
    expect(resolveSessionTenant(undefined, "auth").unprovisioned).toBe(true)
  })

  it("escape hatch is strict — 'TRUE' does not enable it", () => {
    vi.stubEnv("LUPID_DEV_ALLOW_SYSTEM_TENANT_FALLBACK", "TRUE")
    expect(resolveSessionTenant(undefined, "auth").unprovisioned).toBe(true)
  })
})

describe("devAllowSystemTenantFallback", () => {
  it("is false when unset", () => {
    expect(devAllowSystemTenantFallback()).toBe(false)
  })

  it("is true only for exact 'true'", () => {
    vi.stubEnv("LUPID_DEV_ALLOW_SYSTEM_TENANT_FALLBACK", "true")
    expect(devAllowSystemTenantFallback()).toBe(true)
  })
})

describe("zitadelOidcScope", () => {
  it("requests the user-metadata scope so the tenant claim is emitted", () => {
    const scopes = zitadelOidcScope("123").split(" ")
    expect(scopes).toContain(ZITADEL_USER_METADATA_SCOPE)
    expect(ZITADEL_USER_METADATA_SCOPE).toBe("urn:zitadel:iam:user:metadata")
  })

  it("keeps openid, refresh-token and project-role audience scopes", () => {
    expect(zitadelOidcScope("123").split(" ")).toEqual(
      expect.arrayContaining([
        "openid",
        "profile",
        "email",
        "offline_access",
        "urn:zitadel:iam:org:project:id:123:aud",
      ]),
    )
  })
})
