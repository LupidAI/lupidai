/**
 * W2-T4 — crumb chain model. Section labels come from the nav config;
 * entity segments never render a raw UUID.
 */
import { describe, expect, it } from "vitest"

import { parseCrumbs, withEntityName, type CrumbCtx } from "@/lib/crumbs"

const WS = "7a0dcab8-67b8-456c-bb4e-4c38935d5596"
const P = "fe11fdc6-70db-4df6-8ce1-2ae2494569e4"
const DEV = "1a3032ba-85c1-4e17-b7e1-f076e82ce1b5"
const REV = "2b4c6d8e-1111-4222-8333-444455556666"
const PROJ = `/workspaces/${WS}/projects/${P}`

const ctx: CrumbCtx = { ws: WS, p: P, role: "superadmin" }
const wsCtx: CrumbCtx = { ws: WS, p: null, role: "superadmin" }
const tenantCtx: CrumbCtx = { ws: null, p: null, role: "superadmin" }

const labels = (pathname: string, c: CrumbCtx = ctx) => parseCrumbs(pathname, c).crumbs.map((x) => x.label)

describe("parseCrumbs — scope roots", () => {
  it("is empty at the project overview, workspace home and tenant overview", () => {
    expect(labels(PROJ)).toEqual([])
    expect(labels(`/workspaces/${WS}`, wsCtx)).toEqual([])
    expect(labels("/tenant", tenantCtx)).toEqual([])
  })

  it("is empty outside any scope", () => {
    expect(labels("/workspaces", { ws: null, p: null, role: "admin" })).toEqual([])
    expect(labels("/agents/abc", { ws: null, p: null, role: "admin" })).toEqual([])
  })

  it("names the create pages instead of treating `new` as an id", () => {
    expect(labels("/workspaces/new", { ws: "new", p: null, role: "admin" })).toEqual(["New workspace"])
    expect(labels(`/workspaces/${WS}/projects/new`, { ws: WS, p: "new", role: "admin" })).toEqual(["New project"])
  })
})

describe("parseCrumbs — section crumbs from the nav config", () => {
  it("uses the sidebar label for a top-level item", () => {
    const parsed = parseCrumbs(`${PROJ}/devices`, ctx)
    expect(parsed.crumbs).toEqual([{ label: "Devices", href: `${PROJ}/devices` }])
    expect(parsed.entity).toBeNull()
  })

  it("renders parent / child for a sub-tab", () => {
    expect(labels(`${PROJ}/policies/builder`)).toEqual(["Policies", "Guided builder"])
  })

  it("does not repeat a child whose href is the parent's", () => {
    expect(labels(`${PROJ}/policies`)).toEqual(["Policies"])
  })

  it("renders crumbs on /tenant/* (Settings / Governance)", () => {
    expect(labels("/tenant/settings/governance", tenantCtx)).toEqual(["Settings", "Governance"])
    expect(labels("/tenant/settings", tenantCtx)).toEqual(["Settings"])
    expect(labels("/tenant/platform/siem", tenantCtx)).toEqual(["Settings", "SIEM"])
  })

  it("links every crumb to its nav destination", () => {
    const parsed = parseCrumbs("/tenant/settings/governance", tenantCtx)
    expect(parsed.crumbs.map((c) => c.href)).toEqual(["/tenant/settings", "/tenant/settings/governance"])
  })
})

describe("parseCrumbs — entity crumbs", () => {
  it("never renders a device UUID; exposes the detail-page cache key", () => {
    const parsed = parseCrumbs(`${PROJ}/devices/${DEV}`, ctx)
    expect(parsed.crumbs.map((c) => c.label)).toEqual(["Devices", "Device"])
    expect(parsed.crumbs[1].idHint).toBe("1a3032ba…")
    expect(parsed.crumbs[1].href).toBe(`${PROJ}/devices/${DEV}`)
    expect(parsed.entity).toMatchObject({ index: 1, id: DEV })
    expect(parsed.entity?.lookup?.key).toEqual(["device", WS, P, DEV])
    expect(parsed.entity?.lookup?.pick({ machine_hostname: "laptop-01" })).toBe("laptop-01")
    expect(parsed.entity?.lookup?.pick({ machine_hostname: "" })).toBeNull()
    expect(parsed.entity?.lookup?.pick(undefined)).toBeNull()
  })

  it("resolves a fleet under the Devices section (match pattern)", () => {
    const parsed = parseCrumbs(`${PROJ}/fleets/${DEV}`, ctx)
    expect(parsed.crumbs.map((c) => c.label)).toEqual(["Devices", "Fleet"])
    expect(parsed.entity?.lookup?.key).toEqual(["fleet", WS, P, DEV])
    expect(parsed.entity?.lookup?.pick({ name: "Field laptops" })).toBe("Field laptops")
  })

  it("labels a revision as 'Revision #n' (or its title) and keeps the tail verb", () => {
    const parsed = parseCrumbs(`${PROJ}/revisions/${REV}/approve`, ctx)
    expect(parsed.crumbs.map((c) => c.label)).toEqual(["Policies", "Revisions", "Revision", "Approve"])
    expect(parsed.entity?.index).toBe(2)
    expect(parsed.entity?.lookup?.key).toEqual(["revision", WS, P, REV])
    expect(parsed.entity?.lookup?.pick({ seq: 7, title: "" })).toBe("Revision #7")
    expect(parsed.entity?.lookup?.pick({ seq: 7, title: "Tighten shell" })).toBe("Tighten shell")
  })

  it("resolves alert rules and project alerts from their page keys", () => {
    const rule = parseCrumbs(`${PROJ}/alert-rules/${REV}`, ctx)
    expect(rule.crumbs.map((c) => c.label)).toEqual(["Alerts", "Alert rules", "Alert rule"])
    expect(rule.entity?.lookup?.key).toEqual(["project", P, "alert-rules", REV])
    const firing = parseCrumbs(`${PROJ}/alerts/${REV}`, ctx)
    expect(firing.crumbs.map((c) => c.label)).toEqual(["Alerts", "Alert"])
    expect(firing.entity?.lookup?.pick({ rule_name: "Shell spike" })).toBe("Shell spike")
  })

  it("falls back to a generic label with no lookup for a workspace alert", () => {
    const parsed = parseCrumbs(`/workspaces/${WS}/alerts/${REV}`, wsCtx)
    expect(parsed.crumbs.map((c) => c.label)).toEqual(["Alerts", "Alert"])
    expect(parsed.entity?.lookup).toBeNull()
  })

  it("shows a decoded customer value and a policy slug as literals", () => {
    expect(labels(`${PROJ}/agent/customers/acme%20corp`)).toEqual(["Agent", "Customers", "acme corp"])
    // `/agent/customers` has no page: the root crumb links to the Agent
    // page's Customers tab, while the value crumb keeps its real path.
    const customer = parseCrumbs(`${PROJ}/agent/customers/acme%20corp`, ctx).crumbs
    expect(customer.map((c) => c.href)).toEqual([
      `${PROJ}/agent`,
      `${PROJ}/agent?tab=customers`,
      `${PROJ}/agent/customers/acme%20corp`,
    ])
    expect(labels(`${PROJ}/policies/deny-shell/edit`)).toEqual(["Policies", "deny-shell", "Edit"])
  })

  it("resolves tenant groups and platform tenants", () => {
    const group = parseCrumbs(`/tenant/groups/${REV}`, tenantCtx)
    expect(group.crumbs.map((c) => c.label)).toEqual(["Groups", "Group"])
    expect(group.entity?.lookup?.key).toEqual(["groups", REV])
    const tenant = parseCrumbs(`/tenant/platform/tenants/${REV}`, tenantCtx)
    expect(tenant.crumbs.map((c) => c.label)).toEqual(["Settings", "Tenants", "Tenant"])
    expect(tenant.entity?.lookup?.key).toEqual(["tenant", REV])
  })

  it("never emits a UUID as a label anywhere in the chain", () => {
    const paths = [
      `${PROJ}/devices/${DEV}`,
      `${PROJ}/users/${DEV}`,
      `${PROJ}/some-unknown/${DEV}`,
      `/tenant/groups/${DEV}`,
    ]
    for (const p of paths) {
      for (const c of parseCrumbs(p, p.startsWith("/tenant") ? tenantCtx : ctx).crumbs) {
        expect(c.label).not.toMatch(/^[0-9a-f-]{36}$/i)
      }
    }
  })
})

describe("withEntityName", () => {
  it("swaps the fallback for the resolved name and drops the id hint", () => {
    const parsed = parseCrumbs(`${PROJ}/devices/${DEV}`, ctx)
    const crumbs = withEntityName(parsed, "laptop-01")
    expect(crumbs[1]).toEqual({ label: "laptop-01", href: `${PROJ}/devices/${DEV}`, kind: "device" })
  })

  it("keeps the fallback when nothing is cached", () => {
    const parsed = parseCrumbs(`${PROJ}/devices/${DEV}`, ctx)
    expect(withEntityName(parsed, null)[1].label).toBe("Device")
    expect(withEntityName(parsed, null)[1].idHint).toBe("1a3032ba…")
  })
})
