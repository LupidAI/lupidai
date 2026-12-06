/**
 * G-4 (re-homed in W2-T2) — tenant Settings must be reachable from the
 * sidebar, and Governance must be reachable from the Settings sub-nav.
 *
 * The pre-W2 shell carried its own `MODULES` list; W2 replaced it with the
 * single nav config (`lib/nav/config.ts`). These assertions now read
 * TENANT_NAV / SETTINGS_NAV directly — the sidebar renders TENANT_NAV on
 * `/tenant/*` and the settings layout renders SETTINGS_NAV.
 */
import { describe, expect, it } from "vitest"

import { SETTINGS_NAV, TENANT_NAV } from "@/lib/nav/config"

const ctx = { ws: "", p: "" }

describe("Tenant settings nav config (G-4, W2-T2)", () => {
  it("TENANT_NAV carries a Settings entry pointing at /tenant/settings", () => {
    const settings = TENANT_NAV.flatMap(s => s.items).find(i => i.id === "settings")
    expect(settings).toBeDefined()
    expect(settings?.href(ctx)).toBe("/tenant/settings")
    expect(settings?.label).toBe("Settings")
  })

  it("SETTINGS_NAV has a Governance entry pointing at the governance page", () => {
    const governance = SETTINGS_NAV.flatMap(s => s.items).find(
      i => i.href(ctx) === "/tenant/settings/governance",
    )
    expect(governance).toBeDefined()
    expect(governance?.label).toBe("Governance")
  })

  it("keeps the other G-4 settings destinations (classification, retention, API keys, audit keys, compliance profile)", () => {
    const hrefs = SETTINGS_NAV.flatMap(s => s.items).map(i => i.href(ctx))
    for (const expected of [
      "/tenant/settings/classifications",
      "/tenant/settings/retention",
      "/tenant/settings/api-keys",
      "/tenant/settings/audit-keys",
      "/tenant/settings/compliance",
      "/tenant/settings/security-keys",
      "/tenant/settings/plan",
    ]) {
      expect(hrefs).toContain(expected)
    }
  })
})
