import { describe, expect, it } from "vitest"

import type { Action } from "@/lib/actions"
import type { ProjectKind } from "@/lib/types"

import {
  ACCOUNT_NAV,
  NAV_BY_SCOPE,
  PROJECT_NAV,
  SETTINGS_NAV,
  TASK_ACTIONS,
  TENANT_NAV,
  WORKSPACE_NAV,
} from "../config"
import {
  activeChild,
  activeItem,
  chordTarget,
  flattenNav,
  resolveNav,
  resolveTaskActions,
  visibleNavItems,
} from "../resolve"
import type { NavItem, NavResolveCtx, NavSection } from "../types"

const WS = "7a0dcab8-67b8-456c-bb4e-4c38935d5596"
const P = "fe11fdc6-70db-4df6-8ce1-2ae2494569e4"
const PB = `/workspaces/${WS}/projects/${P}`

function allItems(sections: ReadonlyArray<NavSection>): NavItem[] {
  const out: NavItem[] = []
  const walk = (items: ReadonlyArray<NavItem>) => {
    for (const i of items) {
      out.push(i)
      walk(i.children ?? [])
    }
  }
  for (const s of sections) walk(s.items)
  return out
}

/** Every action any nav item or task action asks for. */
function everyAction(): Set<Action> {
  const set = new Set<Action>()
  for (const sections of Object.values(NAV_BY_SCOPE)) {
    for (const i of allItems(sections)) if (i.action) set.add(i.action)
  }
  for (const a of TASK_ACTIONS) if (a.action) set.add(a.action)
  return set
}

const ALL_ON = {
  addons: {
    "addon.audit.core": { enabled: true },
    "addon.detection.alerts": { enabled: true },
    "addon.policy.hitl": { enabled: true },
  },
}

function projectCtx(over: Partial<NavResolveCtx> = {}): NavResolveCtx {
  return {
    ws: WS,
    p: P,
    kind: "agent",
    effectiveAddons: ALL_ON,
    actions: everyAction(),
    role: "admin",
    ...over,
  }
}

function ids(ctx: NavResolveCtx, scope: "project" | "workspace" = "project"): string[] {
  return visibleNavItems(resolveNav(scope, ctx)).map((i) => i.id)
}

function find(sections: ReturnType<typeof resolveNav>, id: string) {
  const hit = flattenNav(sections, { includeHidden: true }).find((i) => i.id === id)
  if (!hit) throw new Error(`no nav item ${id}`)
  return hit
}

describe("nav config shape", () => {
  it.each(Object.entries(NAV_BY_SCOPE))("%s: ids are unique (children included)", (_scope, sections) => {
    const list = allItems(sections).map((i) => i.id)
    expect(new Set(list).size).toBe(list.length)
    const sectionIds = sections.map((s) => s.id)
    expect(new Set(sectionIds).size).toBe(sectionIds.length)
  })

  it.each(Object.entries(NAV_BY_SCOPE))("%s: every item has an icon and a sentence-case label", (_scope, sections) => {
    for (const item of allItems(sections)) {
      expect(item.icon, item.id).toBeTruthy()
      expect(item.label.length, item.id).toBeGreaterThan(0)
      // Sentence case: no ALL-CAPS labels and no abbreviations with a dot.
      expect(item.label, item.id).not.toMatch(/^[A-Z]{2,}\s[A-Z]/)
      expect(item.label, item.id).not.toMatch(/\.$/)
    }
    for (const e of ACCOUNT_NAV) expect(e.icon, e.id).toBeTruthy()
    for (const a of TASK_ACTIONS) expect(a.icon, a.id).toBeTruthy()
  })

  it("labels follow the glossary (no HITL / Audit / Integ. / Operators as nav labels)", () => {
    const labels = Object.values(NAV_BY_SCOPE).flatMap((s) => allItems(s).map((i) => i.label))
    for (const banned of ["HITL", "Audit", "Integ.", "Integrations", "Operators", "Keys", "Rules", "Suppress"]) {
      expect(labels).not.toContain(banned)
    }
  })

  it("issue #27: the Policies sub-tab is named like the sidebar item and page (not 'Policy')", () => {
    const policies = allItems(PROJECT_NAV).find((i) => i.id === "policies")
    expect(policies?.label).toBe("Policies")
    const first = policies?.children?.[0]
    expect(first?.href({ ws: WS, p: P })).toBe(policies?.href({ ws: WS, p: P }))
    expect(first?.label).toBe("Policies")
    expect(allItems(PROJECT_NAV).map((i) => i.label)).not.toContain("Policy")
  })

  it("legacy test-ids are unique across every scope", () => {
    const list = Object.values(NAV_BY_SCOPE)
      .flatMap((s) => allItems(s))
      .map((i) => i.legacyTestId)
      .filter((t): t is string => Boolean(t))
    expect(new Set(list).size).toBe(list.length)
  })

  // The sidebar renders SHELL_NAV's fixed bottom group beside the scope's own
  // list (and the tenant settings sub-nav inside tenant scope), so ids feed
  // `data-nav-id` / `nav-item-${id}` test-ids that must not repeat on a page.
  const RENDERED_TOGETHER: ReadonlyArray<ReadonlyArray<keyof typeof NAV_BY_SCOPE>> = [
    ["shell", "tenant", "settings"],
    ["shell", "workspace"],
    ["shell", "project"],
  ]

  it.each(RENDERED_TOGETHER.map((g) => [g.join("+"), g] as const))(
    "%s: ids and rendered test-ids are unique across scopes shown together",
    (_name, group) => {
      const items = group.flatMap((scope) => allItems(NAV_BY_SCOPE[scope]))
      const navIds = items.map((i) => i.id)
      expect(navIds.filter((id, n) => navIds.indexOf(id) !== n)).toEqual([])
      const testIds = items.map((i) => i.legacyTestId ?? `nav-item-${i.id}`)
      expect(testIds.filter((id, n) => testIds.indexOf(id) !== n)).toEqual([])
    },
  )

  // The settings sub-nav sits in the page, not the rail, and reuses concept
  // glyphs on purpose (Compliance profile ↔ Compliance, Plan ↔ Billing).
  const ICON_RAIL: ReadonlyArray<ReadonlyArray<keyof typeof NAV_BY_SCOPE>> = [
    ["shell", "tenant"],
    ["shell", "workspace"],
    ["shell", "project"],
  ]

  it.each(ICON_RAIL.map((g) => [g.join("+"), g] as const))(
    "%s: top-level items have distinct labels and glyphs (56px icon rail, §3f)",
    (_name, group) => {
      const top = group.flatMap((scope) => NAV_BY_SCOPE[scope].flatMap((s) => s.items))
      const labels = top.map((i) => i.label)
      expect(labels.filter((l, n) => labels.indexOf(l) !== n)).toEqual([])
      const sharing = top
        .filter((i, n) => top.findIndex((j) => j.icon === i.icon) !== n)
        .map((i) => i.id)
      expect(sharing, "top-level items sharing a glyph with an earlier item").toEqual([])
    },
  )

  it("tenant Activity, Flight recorder, Activity › Access changes and SIEM use different glyphs", () => {
    const byId = new Map(
      [...allItems(TENANT_NAV), ...allItems(SETTINGS_NAV)].map((i) => [i.id, i.icon] as const),
    )
    const glyphs = ["activity", "flight-recorder", "activity-access-changes", "siem"].map((id) => byId.get(id))
    expect(glyphs.every(Boolean)).toBe(true)
    expect(new Set(glyphs).size).toBe(glyphs.length)
  })

  describe("tenant nav (W6P-T4)", () => {
    const byId = new Map(allItems(TENANT_NAV).map((i) => [i.id, i] as const))

    it("Team has no sub-tabs: the Team page renders its own Members | Audit log tabs", () => {
      expect(byId.get("team")?.children ?? []).toEqual([])
    })

    it("no tenant item has exactly one child (a single-item sub-tab strip)", () => {
      const single = allItems(TENANT_NAV).filter((i) => i.children?.length === 1).map((i) => i.id)
      expect(single).toEqual([])
    })

    it("Team and Groups use distinct glyphs", () => {
      expect(byId.get("team")?.icon).toBeDefined()
      expect(byId.get("groups")?.icon).toBeDefined()
      expect(byId.get("team")?.icon).not.toBe(byId.get("groups")?.icon)
    })

    it("the Billing item is labelled like the page it opens", () => {
      expect(byId.get("billing")?.label).toBe("Billing")
      expect(byId.get("billing")?.href({ ws: "", p: "" })).toBe("/tenant/billing")
      const plan = allItems(SETTINGS_NAV).find((i) => i.id === "plan")
      expect(plan?.label).toBe("Plan & usage")
    })
  })

  it("every pre-W2 project tab test-id has a home in PROJECT_NAV", () => {
    const legacy = new Set(allItems(PROJECT_NAV).map((i) => i.legacyTestId))
    const oldStrip = [
      "overview", "agent", "devices", "revisions", "audit", "alerts", "alert-rules",
      "suppression", "sessions", "users", "policies", "hitl", "vault", "api-keys",
      "mcp", "mcp-servers", "integrations", "members", "access", "settings",
    ]
    for (const id of oldStrip) expect(legacy, id).toContain(`project-tab-${id}`)
  })

  it("pre-W2 workspace and tenant tab test-ids have homes (except Posture, folded into Home)", () => {
    const ws = new Set(allItems(WORKSPACE_NAV).map((i) => i.legacyTestId))
    for (const id of ["overview", "audit", "approvals", "drift", "orphans", "members", "access", "settings"]) {
      expect(ws, id).toContain(`workspace-tab-${id}`)
    }
    const tenant = new Set(allItems(TENANT_NAV).map((i) => i.legacyTestId))
    for (const id of ["overview", "operators", "groups", "audit", "compliance", "billing", "flight-recorder"]) {
      expect(tenant, id).toContain(`tenant-tab-${id}`)
    }
  })

  it("bleed is set on the audit explorer and the guided builder only", () => {
    const bleed = allItems(PROJECT_NAV).filter((i) => i.bleed).map((i) => i.id)
    expect(bleed.sort()).toEqual(["builder", "events"])
  })

  it("SETTINGS_NAV groups match §3d", () => {
    expect(SETTINGS_NAV.map((s) => s.label)).toEqual(["Guardrails", "Security", "Plan", "Platform"])
    for (const item of SETTINGS_NAV.find((s) => s.id === "platform")?.items ?? []) {
      expect(item.minRole).toBe("superadmin")
    }
  })

  it("TASK_ACTIONS covers the §W2-T1 verbs", () => {
    const labels = new Set(TASK_ACTIONS.map((a) => a.label))
    for (const l of ["New policy", "Enroll device", "Invite member", "Review approvals", "Create project", "Register MCP server"]) {
      expect(labels).toContain(l)
    }
    const ids = TASK_ACTIONS.map((a) => a.id)
    expect(new Set(ids).size).toBe(ids.length)
  })
})

describe("resolveNav — project kinds", () => {
  it.each<[ProjectKind, string[]]>([
    ["agent", ["overview", "activity", "alerts", "policies", "approvals", "agent", "credentials", "mcp", "addons", "people", "settings"]],
    ["infra", ["overview", "activity", "alerts", "policies", "approvals", "agent", "credentials", "mcp", "addons", "people", "settings"]],
    ["endpoint", ["overview", "activity", "alerts", "policies", "approvals", "devices", "mcp", "addons", "people", "settings"]],
  ])("%s project shows the §3c items (≤ 11)", (kind, expected) => {
    const got = ids(projectCtx({ kind }))
    expect(got).toEqual(expected)
    expect(got.length).toBeLessThanOrEqual(11)
  })

  it("Capabilities sub-tab is agent/infra only", () => {
    const agent = find(resolveNav("project", projectCtx({ kind: "agent" })), "capabilities")
    const endpoint = find(resolveNav("project", projectCtx({ kind: "endpoint" })), "capabilities")
    expect(agent.state).toBe("visible")
    expect(endpoint.state).toBe("hidden")
  })

  it("unknown kind hides kind-gated items instead of guessing", () => {
    const got = ids(projectCtx({ kind: undefined }))
    expect(got).not.toContain("agent")
    expect(got).not.toContain("devices")
    expect(got).not.toContain("credentials")
    expect(got).toContain("policies")
  })

  it("builds concrete hrefs", () => {
    const sections = resolveNav("project", projectCtx())
    expect(find(sections, "overview").href).toBe(PB)
    expect(find(sections, "activity").href).toBe(`${PB}/audit`)
    expect(find(sections, "suppression").href).toBe(`${PB}/suppression-rules`)
  })

  it("returns nothing without the ids it needs", () => {
    expect(resolveNav("project", projectCtx({ p: null }))).toEqual([])
    expect(resolveNav("workspace", { ws: null, actions: undefined, role: "admin" })).toEqual([])
  })
})

describe("resolveNav — add-ons", () => {
  it("add-on off → disabled with a reason and an enable link, not hidden", () => {
    const sections = resolveNav("project", projectCtx({ effectiveAddons: { addons: {} } }))
    const alerts = find(sections, "alerts")
    expect(alerts.state).toBe("disabled")
    expect(alerts.disabledReason).toBe("Turn on the Alerts add-on")
    expect(alerts.enableHref).toBe(`${PB}/integrations`)
    // Children inherit the disabled state.
    for (const c of alerts.children) {
      expect(c.state).toBe("disabled")
      expect(c.enableHref).toBe(`${PB}/integrations`)
    }
    const approvals = find(sections, "approvals")
    expect(approvals.state).toBe("disabled")
    expect(approvals.disabledReason).toBe("Turn on the Approvals add-on")
    expect(find(sections, "activity").disabledReason).toBe("Turn on the Activity log add-on")
    // Disabled items still render (Principle 10).
    expect(visibleNavItems(sections).map((i) => i.id)).toContain("alerts")
  })

  it("add-on on → visible", () => {
    const sections = resolveNav("project", projectCtx())
    for (const id of ["alerts", "approvals", "activity"]) {
      const it = find(sections, id)
      expect(it.state).toBe("visible")
      expect(it.disabledReason).toBeUndefined()
      expect(it.enableHref).toBeUndefined()
    }
  })

  it("add-ons still loading → not flashed as disabled", () => {
    const sections = resolveNav("project", projectCtx({ effectiveAddons: undefined }))
    expect(find(sections, "alerts").state).toBe("visible")
  })

  it("an RBAC miss wins over an add-on miss (hidden, not disabled)", () => {
    const actions = everyAction()
    actions.delete("ProjectHitlView")
    const sections = resolveNav("project", projectCtx({ actions, effectiveAddons: { addons: {} } }))
    expect(find(sections, "approvals").state).toBe("hidden")
  })
})

describe("resolveNav — RBAC and roles", () => {
  it("missing action hides the item", () => {
    const actions = everyAction()
    actions.delete("ProjectSettingsWrite")
    expect(ids(projectCtx({ actions }))).not.toContain("settings")
  })

  it("a parent stays reachable while any child is, and links to the first reachable child", () => {
    const actions = everyAction()
    actions.delete("ProjectAuditRead")
    const sections = resolveNav("project", projectCtx({ actions }))
    const activity = find(sections, "activity")
    expect(activity.state).toBe("visible")
    expect(activity.href).toBe(`${PB}/sessions`)
    expect(activity.children.find((c) => c.id === "events")?.state).toBe("hidden")
  })

  it("a parent whose children are all hidden is hidden", () => {
    const actions = everyAction()
    actions.delete("ProjectVaultRead")
    actions.delete("ProjectKeyManage")
    expect(ids(projectCtx({ actions }))).not.toContain("credentials")
  })

  it("unresolved actions (loading or errored) fail closed: action-gated items are hidden", () => {
    // Scenario: a Viewer's GET /me/effective-actions 500s or times out, so
    // `actions` stays undefined. Admin-only destinations must not appear
    // (pre-overhaul <ActionGate fallback="hide"> behaviour).
    const project = resolveNav("project", projectCtx({ actions: undefined, role: "viewer" }))
    for (const id of ["settings", "general", "push-access", "api-keys", "vault", "revisions", "access", "addons"]) {
      expect(find(project, id).state, id).toBe("hidden")
    }
    expect(visibleNavItems(project)).toEqual([])
    expect(flattenNav(project)).toEqual([])

    const workspace = resolveNav("workspace", { ws: WS, actions: undefined, role: "viewer" })
    expect(find(workspace, "settings").state).toBe("hidden")
    expect(visibleNavItems(workspace)).toEqual([])
  })

  it("unresolved actions offer no G-chords and no palette task verbs", () => {
    const project = resolveNav("project", projectCtx({ actions: undefined }))
    for (const key of "abcdefghijklmnopqrstuvwxyz") {
      expect(chordTarget(project, key), key).toBeNull()
    }
    expect(resolveTaskActions("project", projectCtx({ actions: undefined }))).toEqual([])
    expect(resolveTaskActions("workspace", { ws: WS, actions: undefined, role: "admin" })).toEqual([])
  })

  it("an empty resolved action set hides action-gated items too", () => {
    expect(ids(projectCtx({ actions: new Set<Action>() }))).toEqual([])
  })

  it("items without an action are unaffected by unresolved actions", () => {
    const viewer = visibleNavItems(resolveNav("tenant", { actions: undefined, role: "viewer" }))
    expect(viewer.length).toBeGreaterThan(0)
    expect(visibleNavItems(resolveNav("shell", { actions: undefined, role: "viewer" })).length).toBeGreaterThan(0)
  })

  it("tenant items honour minRole", () => {
    const viewer = visibleNavItems(resolveNav("tenant", { actions: undefined, role: "viewer" })).map((i) => i.id)
    expect(viewer).toEqual(["overview", "tenant-workspaces", "compliance", "settings"])
    const admin = visibleNavItems(resolveNav("tenant", { actions: undefined, role: "admin" })).map((i) => i.id)
    expect(admin).toContain("team")
    expect(admin).not.toContain("flight-recorder")
    expect(admin).not.toContain("activity")
    const superadmin = visibleNavItems(resolveNav("tenant", { actions: undefined, role: "superadmin" })).map((i) => i.id)
    expect(superadmin).toContain("flight-recorder")
  })

  it("settings Platform group is superadmin-only", () => {
    const admin = resolveNav("settings", { actions: undefined, role: "owner" })
    expect(admin.find((s) => s.id === "platform")?.items.every((i) => i.state === "hidden")).toBe(true)
    expect(find(admin, "governance").state).toBe("visible")
    const viewer = resolveNav("settings", { actions: undefined, role: "viewer" })
    expect(find(viewer, "security-keys").state).toBe("visible")
    expect(find(viewer, "governance").state).toBe("hidden")
  })

  it("workspace nav matches §3b", () => {
    const sections = resolveNav("workspace", { ws: WS, actions: everyAction(), role: "admin" })
    expect(sections.map((s) => s.id)).toEqual(["main", "projects", "admin"])
    expect(sections.find((s) => s.id === "projects")?.dynamic).toBe("projects")
    expect(visibleNavItems(sections).map((i) => i.id)).toEqual([
      "home", "agents", "activity", "alerts", "approvals", "shadow", "new-project", "people", "addons", "settings",
    ])
  })
})

describe("activeItem", () => {
  const sections = resolveNav("project", projectCtx())

  it.each([
    [PB, "overview", null],
    [`${PB}/`, "overview", null],
    [`${PB}/policies`, "policies", "policy"],
    [`${PB}/policies/builder`, "policies", "builder"],
    [`${PB}/policies/import?x=1`, "policies", "import"],
    [`${PB}/revisions/abc/diff`, "policies", "revisions"],
    [`${PB}/audit`, "activity", "events"],
    [`${PB}/sessions`, "activity", "sessions"],
    [`${PB}/users/u1`, "activity", "end-users"],
    [`${PB}/alerts/f1`, "alerts", "alerts-list"],
    [`${PB}/alert-rules/r1`, "alerts", "alert-rules"],
    [`${PB}/agent/customers/acme`, "agent", null],
    [`${PB}/mcp-servers/import`, "mcp", "servers"],
    [`${PB}/settings/push-principals`, "settings", "push-access"],
    [`${PB}/settings`, "settings", "general"],
  ])("%s → %s / %s", (path, item, child) => {
    const m = activeItem(path, sections)
    expect(m?.item.id).toBe(item)
    expect(m?.child?.id ?? null).toBe(child)
  })

  it("device detail and fleet detail light up Devices on endpoint projects", () => {
    const endpoint = resolveNav("project", projectCtx({ kind: "endpoint" }))
    expect(activeItem(`${PB}/devices/d1`, endpoint)?.item.id).toBe("devices")
    expect(activeItem(`${PB}/fleets/f1`, endpoint)?.item.id).toBe("devices")
  })

  it("Overview does not swallow nested routes it does not own", () => {
    expect(activeItem(`${PB}/nope`, sections)).toBeNull()
  })

  it("reports bleed from the active sub-tab", () => {
    expect(activeItem(`${PB}/audit`, sections)?.bleed).toBe(true)
    expect(activeItem(`${PB}/sessions`, sections)?.bleed).toBe(false)
    expect(activeItem(`${PB}/policies/builder`, sections)?.bleed).toBe(true)
    expect(activeItem(`${PB}/policies`, sections)?.bleed).toBe(false)
  })

  it("skips hidden items unless asked", () => {
    const endpoint = resolveNav("project", projectCtx({ kind: "endpoint" }))
    expect(activeItem(`${PB}/vault`, endpoint)).toBeNull()
    expect(activeItem(`${PB}/vault`, endpoint, { includeHidden: true })?.item.id).toBe("credentials")
  })

  it("matches on the URL's own ids (slugs work)", () => {
    expect(activeItem("/workspaces/acme/projects/bot/hitl", sections)?.item.id).toBe("approvals")
  })

  it("workspace: Home is exact, posture folds into Home, orphans into Shadow & drift", () => {
    const wsNav = resolveNav("workspace", { ws: WS, actions: everyAction(), role: "admin" })
    expect(activeItem(`/workspaces/${WS}`, wsNav)?.item.id).toBe("home")
    expect(activeItem(`/workspaces/${WS}/posture`, wsNav)?.item.id).toBe("home")
    expect(activeItem(`/workspaces/${WS}/orphans`, wsNav)?.child?.id).toBe("orphans")
    expect(activeItem(`/workspaces/${WS}/alerts/f1`, wsNav)?.item.id).toBe("alerts")
    expect(activeItem(`/workspaces/${WS}/projects/new`, wsNav)?.item.id).toBe("new-project")
    expect(activeItem(`${PB}/audit`, wsNav)).toBeNull()
  })

  it("tenant: settings and platform pages light up Settings; access-change log is an Activity sub-tab", () => {
    const tenant = resolveNav("tenant", { actions: undefined, role: "superadmin" })
    expect(activeItem("/tenant", tenant)?.item.id).toBe("overview")
    expect(activeItem("/tenant/settings/governance", tenant)?.item.id).toBe("settings")
    expect(activeItem("/tenant/platform/siem", tenant)?.item.id).toBe("settings")
    expect(activeItem("/tenant/audit", tenant)?.item.id).toBe("activity")
    expect(activeItem("/tenant/audit", tenant)?.child?.id).toBe("activity-all-events")
    expect(activeItem("/tenant/audit/changes", tenant)?.item.id).toBe("activity")
    expect(activeItem("/tenant/audit/changes", tenant)?.child?.id).toBe("activity-access-changes")
    expect(activeItem("/tenant/operators", tenant)?.item.id).toBe("team")
    expect(activeItem("/tenant/operators", tenant)?.child).toBeNull()
    expect(activeItem("/tenant/groups/g1", tenant)?.item.id).toBe("groups")
  })

  it("activeChild picks the sub-tab of a given item", () => {
    const policies = find(sections, "policies")
    expect(activeChild(`${PB}/policies/builder`, policies)?.id).toBe("builder")
    expect(activeChild(`${PB}/hitl`, policies)).toBeNull()
  })
})

describe("chords", () => {
  it.each<ProjectKind>(["agent", "endpoint", "infra"])("chords are unique among visible %s items", (kind) => {
    const chords = flattenNav(resolveNav("project", projectCtx({ kind })))
      .map((i) => i.item.chord)
      .filter(Boolean)
    expect(new Set(chords).size).toBe(chords.length)
  })

  it("G·A goes to Agent on agent projects and Devices on endpoint projects", () => {
    expect(chordTarget(resolveNav("project", projectCtx({ kind: "agent" })), "a")?.id).toBe("agent")
    expect(chordTarget(resolveNav("project", projectCtx({ kind: "endpoint" })), "a")?.id).toBe("devices")
  })

  it("G·V does nothing on endpoint projects", () => {
    expect(chordTarget(resolveNav("project", projectCtx({ kind: "endpoint" })), "v")).toBeNull()
  })

  it("a chord on a disabled item does nothing", () => {
    expect(chordTarget(resolveNav("project", projectCtx({ effectiveAddons: { addons: {} } })), "p")).toBeNull()
  })

  it("uses the §W2-T1 chord set", () => {
    const all = new Set(
      Object.values(NAV_BY_SCOPE).flatMap((s) => allItems(s).map((i) => i.chord)).filter(Boolean),
    )
    expect([...all].sort()).toEqual(["a", "c", "h", "l", "m", "n", "p", "s", "u", "v", "y"])
  })
})

describe("resolveTaskActions", () => {
  it("offers Enroll device on endpoint projects only", () => {
    const endpoint = resolveTaskActions("project", projectCtx({ kind: "endpoint" })).map((a) => a.id)
    const agent = resolveTaskActions("project", projectCtx({ kind: "agent" })).map((a) => a.id)
    expect(endpoint).toContain("enroll-device")
    expect(agent).not.toContain("enroll-device")
    const enroll = resolveTaskActions("project", projectCtx({ kind: "endpoint" })).find((a) => a.id === "enroll-device")
    expect(enroll?.href).toBe(`${PB}/devices?enroll=1`)
  })

  it("filters by scope, RBAC and role", () => {
    const ws = resolveTaskActions("workspace", { ws: WS, actions: everyAction(), role: "admin" }).map((a) => a.id)
    expect(ws).toEqual(["invite-workspace-member", "review-workspace-approvals", "create-project"])
    const viewer = resolveTaskActions("project", projectCtx({ role: "viewer" })).map((a) => a.id)
    expect(viewer).not.toContain("register-mcp-server")
    const noWrite = everyAction()
    noWrite.delete("ProjectPoliciesWrite")
    expect(resolveTaskActions("project", projectCtx({ actions: noWrite })).map((a) => a.id)).not.toContain("new-policy")
  })

  it("drops Review approvals when the Approvals add-on is off", () => {
    const ids = resolveTaskActions("project", projectCtx({ effectiveAddons: { addons: {} } })).map((a) => a.id)
    expect(ids).not.toContain("review-project-approvals")
  })
})
