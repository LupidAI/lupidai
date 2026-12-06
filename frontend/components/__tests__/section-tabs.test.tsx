/**
 * SectionTabs (W2-T5) — the sub-tab row driven by the nav config.
 *
 * Replaces `workspace-tab-strip.test.tsx` and
 * `dockable-top-bar-overflow.test.tsx` (both components were retired with
 * the strips). Covers: the active child, a disabled (add-on off) child, the
 * legacy test-ids, rendering nothing on a childless destination, and —
 * because the old strips' ids are what the e2e suite keys on — that every
 * pre-W2 `project-tab-*` / `workspace-tab-*` / `tenant-tab-*` id still
 * resolves to a sidebar item or a sub-tab in the config.
 */
import { render, screen } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const pathnameMock = vi.fn<() => string>(() => "/")
vi.mock("next/navigation", () => ({
  usePathname: () => pathnameMock(),
}))

const effectiveActionsMock = vi.fn()
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: (scope: unknown) => effectiveActionsMock(scope),
}))

const authMock = vi.fn()
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => authMock(),
}))

import { SectionTabs } from "@/components/nav/section-tabs"
import { ALL_ACTIONS } from "@/lib/actions"
import { PROJECT_NAV, TENANT_NAV, WORKSPACE_NAV } from "@/lib/nav/config"
import type { NavItem, NavSection } from "@/lib/nav/types"

const WS = "11111111-1111-4111-8111-111111111111"
const P = "22222222-2222-4222-8222-222222222222"
const PROJ = `/workspaces/${WS}/projects/${P}`

const ALL_ON = { addons: { "addon.audit.core": { enabled: true }, "addon.detection.alerts": { enabled: true }, "addon.policy.hitl": { enabled: true } } }

function legacyIds(sections: ReadonlyArray<NavSection>): Set<string> {
  const out = new Set<string>()
  const walk = (items: ReadonlyArray<NavItem>) => {
    for (const i of items) {
      if (i.legacyTestId) out.add(i.legacyTestId)
      if (i.children) walk(i.children)
    }
  }
  for (const s of sections) walk(s.items)
  return out
}

beforeEach(() => {
  vi.clearAllMocks()
  // RBAC resolved with every action → nothing is hidden by action. (Unresolved
  // `undefined` actions fail closed and hide action-gated items — FR-T1.)
  effectiveActionsMock.mockReturnValue({ actions: new Set(ALL_ACTIONS), isLoading: false, isError: false, role: "admin" })
  authMock.mockReturnValue({ role: "admin", user: { tenant_id: "t-1" } })
})

describe("SectionTabs — project scope", () => {
  it("renders the active destination's children with aria-current on the active one", () => {
    pathnameMock.mockReturnValue(`${PROJ}/sessions`)
    render(<SectionTabs scope="project" kind="agent" effectiveAddons={ALL_ON} />)

    const nav = screen.getByTestId("section-tabs")
    expect(nav).toHaveAttribute("data-scope", "project")
    expect(nav).toHaveAttribute("data-nav-id", "activity")

    const sessions = screen.getByTestId("project-tab-sessions")
    expect(sessions.tagName).toBe("A")
    expect(sessions).toHaveAttribute("aria-current", "page")
    expect(sessions).toHaveAttribute("href", `${PROJ}/sessions`)

    const events = screen.getByTestId("subtab-events")
    expect(events).not.toHaveAttribute("aria-current")
    expect(events).toHaveAttribute("href", `${PROJ}/audit`)
    expect(screen.getByTestId("project-tab-users")).toHaveTextContent("End users")
  })

  it("renders nothing when the active destination has no children", () => {
    pathnameMock.mockReturnValue(`${PROJ}/hitl`)
    const { container } = render(<SectionTabs scope="project" kind="agent" effectiveAddons={ALL_ON} />)
    expect(container).toBeEmptyDOMElement()
  })

  it("renders nothing when the URL matches no destination", () => {
    pathnameMock.mockReturnValue("/somewhere/else")
    const { container } = render(<SectionTabs scope="project" kind="agent" effectiveAddons={ALL_ON} />)
    expect(container).toBeEmptyDOMElement()
  })

  it("mutes a child whose add-on is off instead of hiding it (Principle 10)", () => {
    pathnameMock.mockReturnValue(`${PROJ}/alert-rules`)
    const addons = { addons: { ...ALL_ON.addons, "addon.detection.alerts": { enabled: false } } }
    render(<SectionTabs scope="project" kind="agent" effectiveAddons={addons} />)

    const rules = screen.getByTestId("project-tab-alert-rules")
    expect(rules).toHaveAttribute("aria-disabled", "true")
    expect(rules).toHaveAttribute("data-state", "disabled")
    // Focusable: a link to the add-on settings (like the sidebar's disabled row),
    // so keyboard/screen-reader users can reach the reason + the enable path.
    expect(rules.tagName).toBe("A")
    expect(rules.getAttribute("href")).toContain("/integrations")
    expect(rules.getAttribute("tabindex")).not.toBe("-1")
    expect(rules).toHaveTextContent(/alerts/i)
  })

  it("marks a disabled child that is itself the current route as aria-current (W2P-T3)", () => {
    // Deep link onto a locked route: the tab stays locked but is still "here".
    pathnameMock.mockReturnValue(`${PROJ}/alert-rules`)
    const addons = { addons: { ...ALL_ON.addons, "addon.detection.alerts": { enabled: false } } }
    render(<SectionTabs scope="project" kind="agent" effectiveAddons={addons} />)

    const rules = screen.getByTestId("project-tab-alert-rules")
    expect(rules).toHaveAttribute("aria-current", "page")
    expect(rules).toHaveAttribute("aria-disabled", "true")
    expect(rules).toHaveAttribute("data-state", "disabled")
    expect(rules).toHaveAttribute("data-active", "true")
    expect(rules.className).toContain("border-primary")
    // Its siblings are neither current nor underlined.
    const alerts = screen.getByTestId("subtab-alerts-list")
    expect(alerts).not.toHaveAttribute("aria-current")
    expect(alerts).toHaveAttribute("data-active", "false")
  })

  it("does not mark a disabled child current when another sibling is the route", () => {
    pathnameMock.mockReturnValue(`${PROJ}/alerts`)
    const addons = { addons: { ...ALL_ON.addons, "addon.detection.alerts": { enabled: false } } }
    render(<SectionTabs scope="project" kind="agent" effectiveAddons={addons} />)
    const rules = screen.getByTestId("project-tab-alert-rules")
    expect(rules).not.toHaveAttribute("aria-current")
    expect(rules).toHaveAttribute("data-active", "false")
    expect(rules.className).toContain("border-transparent")
  })

  it("centres the tab row to the page width, except on bleed destinations", () => {
    pathnameMock.mockReturnValue(`${PROJ}/sessions`)
    const { unmount } = render(<SectionTabs scope="project" kind="agent" effectiveAddons={ALL_ON} />)
    expect(screen.getByTestId("section-tabs")).toHaveAttribute("data-width", "default")
    expect(screen.getByTestId("section-tabs-row").className).toContain("max-w-[1440px]")
    unmount()

    pathnameMock.mockReturnValue(`${PROJ}/policies/builder`)
    render(<SectionTabs scope="project" kind="agent" effectiveAddons={ALL_ON} />)
    expect(screen.getByTestId("section-tabs")).toHaveAttribute("data-width", "bleed")
    expect(screen.getByTestId("section-tabs-row").className).not.toContain("max-w-[1440px]")
  })

  it("hides a kind-gated child on the wrong project kind", () => {
    pathnameMock.mockReturnValue(`${PROJ}/policies`)
    render(<SectionTabs scope="project" kind="endpoint" effectiveAddons={ALL_ON} />)
    expect(screen.queryByTestId("subtab-capabilities")).toBeNull()
    expect(screen.getByTestId("project-tab-revisions")).toBeInTheDocument()
  })

  it("hides a child whose RBAC action is missing once actions are known", () => {
    pathnameMock.mockReturnValue(`${PROJ}/vault`)
    effectiveActionsMock.mockReturnValue({
      actions: new Set(["ProjectVaultRead"]),
      isLoading: false,
      isError: false,
      role: "operator",
    })
    render(<SectionTabs scope="project" kind="agent" effectiveAddons={ALL_ON} />)
    expect(screen.getByTestId("subtab-vault")).toHaveAttribute("aria-current", "page")
    expect(screen.queryByTestId("project-tab-api-keys")).toBeNull()
    expect(effectiveActionsMock).toHaveBeenCalledWith({ kind: "project", id: P })
  })

  it("renders no action-gated sub-tabs while actions are unresolved (loading or errored) — FR-T1", () => {
    // A Viewer whose GET /me/effective-actions 500s: `actions` stays undefined.
    authMock.mockReturnValue({ role: "viewer", user: { tenant_id: "t-1" } })
    pathnameMock.mockReturnValue(`${PROJ}/settings`)
    for (const state of [
      { actions: undefined, isLoading: true, isError: false, role: null },
      { actions: undefined, isLoading: false, isError: true, role: null },
    ]) {
      effectiveActionsMock.mockReturnValue(state)
      const { unmount } = render(<SectionTabs scope="project" kind="agent" effectiveAddons={ALL_ON} />)
      expect(screen.queryByTestId("section-tabs")).toBeNull()
      expect(screen.queryByTestId("project-tab-api-keys")).toBeNull()
      unmount()
    }
  })
})

describe("SectionTabs — workspace and tenant scope", () => {
  it("renders the People & access sub-tabs at workspace scope", () => {
    pathnameMock.mockReturnValue(`/workspaces/${WS}/access`)
    render(<SectionTabs scope="workspace" />)
    expect(screen.getByTestId("workspace-tab-access")).toHaveAttribute("aria-current", "page")
    expect(screen.getByTestId("subtab-members")).toHaveAttribute("href", `/workspaces/${WS}/members`)
    expect(effectiveActionsMock).toHaveBeenCalledWith({ kind: "workspace", id: WS })
  })

  it("renders no sub-tab strip on Team (the page has its own Members | Audit log tabs)", () => {
    pathnameMock.mockReturnValue("/tenant/operators")
    const { container } = render(<SectionTabs scope="tenant" />)
    expect(container).toBeEmptyDOMElement()
    expect(screen.queryByTestId("subtab-team-members")).toBeNull()
  })

  it("shows the superadmin-only Access changes sub-tab under Activity to a superadmin", () => {
    authMock.mockReturnValue({ role: "superadmin", user: { tenant_id: "t-1" } })
    pathnameMock.mockReturnValue("/tenant/audit/changes")
    render(<SectionTabs scope="tenant" />)
    expect(screen.getByTestId("subtab-activity-access-changes")).toHaveAttribute("aria-current", "page")
    expect(screen.getByTestId("subtab-activity-all-events")).toHaveAttribute("href", "/tenant/audit")
  })
})

describe("legacy tab-strip test-ids still resolve (W2-T5 acceptance)", () => {
  // Every id the retired `ProjectTabStrip` rendered.
  const OLD_PROJECT_TAB_IDS = [
    "overview", "agent", "devices", "revisions",
    "audit", "alerts", "alert-rules", "suppression", "sessions", "users",
    "policies", "hitl", "vault", "api-keys",
    "mcp", "mcp-servers",
    "integrations", "members", "access", "settings",
  ].map((id) => `project-tab-${id}`)

  // Every id the retired `WorkspaceTabStrip` rendered. `workspace-tab-posture`
  // is the one deliberate drop: Posture merged into Home (§3b) and is reached
  // from the Home page, not the nav.
  const OLD_WORKSPACE_TAB_IDS = [
    "overview", "audit", "approvals", "drift", "orphans", "members", "access", "settings",
  ].map((id) => `workspace-tab-${id}`)

  // Every id the retired `TenantTabStrip` rendered.
  const OLD_TENANT_TAB_IDS = [
    "overview", "operators", "groups", "audit", "compliance", "billing", "flight-recorder",
  ].map((id) => `tenant-tab-${id}`)

  it("every project-tab-* id is a sidebar item or a sub-tab", () => {
    const ids = legacyIds(PROJECT_NAV)
    for (const id of OLD_PROJECT_TAB_IDS) expect(ids, id).toContain(id)
  })

  it("every workspace-tab-* id is a sidebar item or a sub-tab", () => {
    const ids = legacyIds(WORKSPACE_NAV)
    for (const id of OLD_WORKSPACE_TAB_IDS) expect(ids, id).toContain(id)
  })

  it("every tenant-tab-* id is a sidebar item", () => {
    const ids = legacyIds(TENANT_NAV)
    for (const id of OLD_TENANT_TAB_IDS) expect(ids, id).toContain(id)
  })

  it("legacy ids on sub-tabs render as the child's data-testid", () => {
    pathnameMock.mockReturnValue(`${PROJ}/mcp-servers`)
    render(<SectionTabs scope="project" kind="agent" effectiveAddons={ALL_ON} />)
    expect(screen.getByTestId("project-tab-mcp-servers")).toHaveAttribute("aria-current", "page")
    expect(screen.getByTestId("subtab-tool-calls")).toBeInTheDocument()
  })
})
