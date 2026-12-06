/**
 * useSectionNav — layout mode (`bleed`) is independent of RBAC (FR-T1 follow-up).
 *
 * Unresolved effective actions fail closed and hide action-gated nav items
 * (FR-T1). The scope layouts pick `PageContainer bleed` from the hook, so the
 * layout mode must not ride on the visible-only match: otherwise the
 * edge-to-edge pages (Activity > Events, Policies > Guided builder) render
 * padded while actions load, and stay padded if the query errors.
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

import { SectionTabs, useSectionNav, type SectionNavOptions } from "@/components/nav/section-tabs"
import { ALL_ACTIONS } from "@/lib/actions"

const WS = "11111111-1111-4111-8111-111111111111"
const P = "22222222-2222-4222-8222-222222222222"
const PROJ = `/workspaces/${WS}/projects/${P}`

const ALL_ON = {
  addons: {
    "addon.audit.core": { enabled: true },
    "addon.detection.alerts": { enabled: true },
    "addon.policy.hitl": { enabled: true },
  },
}

const NAV_OPTS: SectionNavOptions = { kind: "agent", effectiveAddons: ALL_ON }

/** Mirrors the scope layouts: `<PageContainer bleed={bleed}>`. */
function Probe(opts: SectionNavOptions) {
  const { active, bleed } = useSectionNav("project", opts)
  return (
    <div
      data-testid="probe"
      data-width={bleed ? "bleed" : "default"}
      data-active={active?.child?.id ?? active?.item.id ?? "none"}
    />
  )
}

function setActions(actions: ReadonlySet<string> | undefined, isError = false) {
  effectiveActionsMock.mockReturnValue({ actions, isLoading: actions === undefined && !isError, isError, role: "admin" })
}

beforeEach(() => {
  vi.clearAllMocks()
  authMock.mockReturnValue({ role: "admin", user: { tenant_id: "t-1" } })
})

describe("useSectionNav — bleed while effective actions are unresolved", () => {
  it.each([
    ["Activity > Events", `${PROJ}/audit`],
    ["Policies > Guided builder", `${PROJ}/policies/builder`],
  ])("keeps %s edge-to-edge while actions load", (_label, path) => {
    pathnameMock.mockReturnValue(path)
    setActions(undefined)
    render(<Probe {...NAV_OPTS} />)
    const probe = screen.getByTestId("probe")
    expect(probe).toHaveAttribute("data-width", "bleed")
    // Visibility still fails closed: the gated sub-tab is not the visible match.
    expect(probe.getAttribute("data-active")).not.toBe(path.endsWith("/audit") ? "events" : "builder")
  })

  it("keeps the audit explorer edge-to-edge after the effective-actions query errors", () => {
    pathnameMock.mockReturnValue(`${PROJ}/audit`)
    setActions(undefined, true)
    render(<Probe {...NAV_OPTS} />)
    expect(screen.getByTestId("probe")).toHaveAttribute("data-width", "bleed")
  })

  it("keeps bleed for a viewer who lacks the action (layout is about the route, not RBAC)", () => {
    pathnameMock.mockReturnValue(`${PROJ}/audit`)
    setActions(new Set(ALL_ACTIONS.filter((a) => a !== "ProjectAuditRead")))
    render(<Probe {...NAV_OPTS} />)
    expect(screen.getByTestId("probe")).toHaveAttribute("data-width", "bleed")
  })

  it("matches the resolved-actions layout once actions load", () => {
    pathnameMock.mockReturnValue(`${PROJ}/audit`)
    setActions(new Set(ALL_ACTIONS))
    render(<Probe {...NAV_OPTS} />)
    const probe = screen.getByTestId("probe")
    expect(probe).toHaveAttribute("data-width", "bleed")
    expect(probe).toHaveAttribute("data-active", "events")
  })

  it("leaves a padded destination padded while actions load", () => {
    pathnameMock.mockReturnValue(`${PROJ}/sessions`)
    setActions(undefined)
    render(<Probe {...NAV_OPTS} />)
    expect(screen.getByTestId("probe")).toHaveAttribute("data-width", "default")
  })
})

describe("SectionTabs — row width follows the RBAC-independent layout mode", () => {
  it("renders the Events row edge-to-edge when actions are resolved", () => {
    pathnameMock.mockReturnValue(`${PROJ}/audit`)
    setActions(new Set(ALL_ACTIONS))
    render(<SectionTabs scope="project" {...NAV_OPTS} />)
    const nav = screen.getByTestId("section-tabs")
    expect(nav).toHaveAttribute("data-width", "bleed")
    expect(screen.getByTestId("section-tabs-row").className).not.toContain("max-w-[1440px]")
  })
})
