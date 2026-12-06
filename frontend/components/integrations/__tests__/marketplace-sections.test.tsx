/**
 * AddonsMarketplaceView — UX-51 layout contract, shared by the project and
 * workspace Add-ons pages:
 *   - title "Add-ons" with a "This project" / "This workspace" scope label
 *     (no "Viewing scope: … uuid" line),
 *   - sections in order: Enabled (n) → Available → Coming soon,
 *   - no add-on keys or ticket codes in the visible copy,
 *   - filters that match nothing give an EmptyState with "Clear filters".
 */
import { fireEvent, render, screen, within } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { describe, expect, it, vi } from "vitest"

import type { AddonCatalogEntry } from "@/lib/types"
import type { EffectiveAddonValue } from "@/components/integrations/integration-card-state"

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

vi.mock("@/lib/api", () => ({
  api: {
    workspaces: { list: () => Promise.resolve({ workspaces: [] }) },
    projects: { list: () => Promise.resolve({ projects: [] }) },
  },
}))

vi.mock("next/navigation", () => ({
  useSearchParams: () => new URLSearchParams(""),
  usePathname: () => "/workspaces/ws-1/addons",
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
}))

vi.mock("@/hooks/use-tenant-tier", () => ({
  useTenantTier: () => "enterprise",
}))

vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({
    actions: new Set([
      "WorkspaceAddonEnable",
      "WorkspaceAddonDisable",
      "WorkspaceAddonConfigure",
    ]),
    isLoading: false,
    isError: false,
    role: "admin",
  }),
}))

import {
  AddonsMarketplaceView,
  addonSection,
} from "@/components/integrations/marketplace"

function entry(
  overrides: Partial<AddonCatalogEntry> & Pick<AddonCatalogEntry, "id">,
): AddonCatalogEntry {
  return {
    name: overrides.id,
    description: "",
    kind: "policy_augmentation",
    allowed_scopes: ["workspace", "project"],
    default_state: "default_off",
    requires: [],
    recommended_for_archetypes: [],
    category: "policy",
    tagline: "An add-on.",
    icon_name: "ShieldCheck",
    tier_required: null,
    documentation_url: null,
    vendor: "Lupid",
    enforcement_status: "enforced",
    ...overrides,
  }
}

const CATALOG: AddonCatalogEntry[] = [
  entry({
    id: "addon.audit.core",
    name: "Core Audit Log",
    category: "observability",
    default_state: "mandatory",
  }),
  entry({ id: "addon.audit.retention", name: "Audit Retention", category: "compliance" }),
  entry({ id: "addon.sink.core", name: "Sink Dispatcher", category: "sinks" }),
  entry({
    id: "addon.sink.slack",
    name: "Slack Sink",
    category: "sinks",
    requires: ["addon.sink.core"],
  }),
  entry({
    id: "addon.observability.endpoint-audit",
    name: "Endpoint Audit Pipeline",
    category: "observability",
    tagline: "Endpoint-side audit shipping (R07A encrypted-at-rest)",
    enforcement_status: "plane_level",
    tier_required: "enterprise",
  }),
  entry({
    id: "addon.enforcement.framework-hooks",
    name: "Framework Execution Hooks",
    category: "enforcement",
    enforcement_status: "planned",
  }),
]

const EFFECTIVE: Record<string, EffectiveAddonValue> = {
  "addon.audit.core": { enabled: true, source: "catalog", config: {} },
  "addon.audit.retention": { enabled: true, source: "tenant", config: {} },
  "addon.sink.core": { enabled: false, source: "catalog", config: {} },
  "addon.sink.slack": { enabled: false, source: "catalog", config: {} },
}

function renderView(
  props: Partial<Parameters<typeof AddonsMarketplaceView>[0]> = {},
) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  qc.setQueryData(["addons", "effective", "workspace", "ws-1"], {
    workspace_id: "ws-1",
    addons: EFFECTIVE,
  })
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={qc}>{children}</QueryClientProvider>
  )
  return render(
    <AddonsMarketplaceView
      scope={{ kind: "workspace", id: "7a0dcab8-67b8-456c-bb4e-4c38935d5596" }}
      catalog={CATALOG}
      effective={EFFECTIVE}
      loading={false}
      onMutated={vi.fn()}
      description="Features for every project in r06-ws."
      rootTestId="workspace-addons-page"
      testIdPrefix="workspace-addons"
      {...props}
    />,
    { wrapper },
  )
}

function visibleText(el: HTMLElement): string {
  const clone = el.cloneNode(true) as HTMLElement
  clone.querySelectorAll("[hidden]").forEach((n) => n.remove())
  return clone.textContent ?? ""
}

describe("addonSection", () => {
  it("puts planned add-ons in Coming soon, on/mandatory in Enabled, the rest in Available", () => {
    expect(addonSection(CATALOG[0], EFFECTIVE["addon.audit.core"])).toBe("enabled")
    expect(addonSection(CATALOG[1], EFFECTIVE["addon.audit.retention"])).toBe("enabled")
    expect(addonSection(CATALOG[2], EFFECTIVE["addon.sink.core"])).toBe("available")
    expect(addonSection(CATALOG[5], undefined)).toBe("soon")
    expect(
      addonSection(entry({ id: "x", enforcement_status: undefined }), {
        enabled: false,
        source: "catalog",
        config: {},
        enforcement_status: "planned",
      }),
    ).toBe("soon")
  })

  it("follows the pill, not the raw toggle: on-but-not-applicable and tier-locked add-ons are Available", () => {
    // Workspace-enabled add-on in a project whose manifest rules it out.
    const notApplicable: EffectiveAddonValue = {
      enabled: true,
      source: "workspace",
      config: {},
      applicability: "not_applicable",
      applicability_reason: "Manifest declares no MCP servers.",
    }
    expect(addonSection(CATALOG[1], notApplicable)).toBe("available")

    // On, but the tenant was downgraded below the add-on's plan.
    const proOnly = entry({ id: "addon.pro.thing", tier_required: "pro" })
    const on: EffectiveAddonValue = { enabled: true, source: "workspace", config: {} }
    expect(addonSection(proOnly, on, { tenantTier: "free" })).toBe("available")
    expect(addonSection(proOnly, on, { tenantTier: "pro" })).toBe("enabled")
    // Unknown tier fails open, as on the card.
    expect(addonSection(proOnly, on, { tenantTier: "" })).toBe("enabled")

    // Mandatory stays on even when the shape says it doesn't apply.
    expect(addonSection(CATALOG[0], { ...notApplicable, source: "catalog" })).toBe(
      "enabled",
    )
  })
})

describe("AddonsMarketplaceView — UX-51 layout", () => {
  it("titles the page Add-ons with a scope label and no scope uuid", () => {
    renderView()
    const root = screen.getByTestId("workspace-addons-page")
    expect(screen.getByRole("heading", { level: 1, name: "Add-ons" })).toBeInTheDocument()
    expect(screen.getByTestId("workspace-addons-scope")).toHaveTextContent("This workspace")
    expect(visibleText(root)).not.toMatch(/Viewing scope/)
    expect(visibleText(root)).not.toMatch(/7a0dcab8/)
  })

  it("orders sections Enabled (n) → Available → Coming soon", () => {
    renderView()
    const enabled = screen.getByTestId("workspace-addons-section-enabled")
    const available = screen.getByTestId("workspace-addons-section-available")
    const soon = screen.getByTestId("workspace-addons-section-soon")

    expect(within(enabled).getByRole("heading", { level: 2 })).toHaveTextContent("Enabled (2)")
    expect(within(enabled).getByTestId("integration-card-addon.audit.core")).toBeInTheDocument()
    expect(
      within(enabled).getByTestId("integration-card-addon.audit.retention"),
    ).toBeInTheDocument()
    expect(within(available).getByTestId("integration-card-addon.sink.core")).toBeInTheDocument()
    expect(
      within(soon).getByTestId("integration-card-addon.enforcement.framework-hooks"),
    ).toBeInTheDocument()

    // DOM order matches reading order.
    const pos = (a: Element, b: Element) => a.compareDocumentPosition(b)
    expect(pos(enabled, available) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(pos(available, soon) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()

    // Available keeps its per-category groups (and their test-ids).
    expect(within(available).getByTestId("workspace-addons-category-sinks")).toBeInTheDocument()
  })

  it("shows no add-on keys or ticket codes in visible copy", () => {
    renderView()
    const text = visibleText(screen.getByTestId("workspace-addons-page"))
    expect(text).not.toMatch(/addon\./)
    expect(text).not.toMatch(/\bR\d{2}[A-Z]?\b/)
    expect(text).toMatch(/Requires Sink Dispatcher/)
    expect(text).not.toMatch(/Enforced/)
  })

  it("one pill per card: inherited On says where it comes from", () => {
    renderView()
    expect(
      screen.getByTestId("integration-card-state-addon.audit.retention"),
    ).toHaveTextContent("OnFrom tenant default")
    expect(
      screen.getByTestId("integration-card-state-addon.audit.core"),
    ).toHaveTextContent("OnRequired")
    expect(
      screen.getByTestId("integration-card-state-addon.observability.endpoint-audit"),
    ).toHaveTextContent("Managed by deployment")
  })

  it("an unmatched search shows an empty state that clears the filters", () => {
    renderView()
    fireEvent.change(screen.getByTestId("workspace-addons-search"), {
      target: { value: "nothing-matches-this" },
    })
    const empty = screen.getByTestId("workspace-addons-empty")
    expect(empty).toHaveTextContent("No add-ons match")
    fireEvent.click(within(empty).getByRole("button", { name: /Clear filters/ }))
    expect(screen.getByTestId("workspace-addons-section-enabled")).toBeInTheDocument()
  })

  it("an on add-on that doesn't apply here sits in Available with an Off pill", () => {
    renderView({
      effective: {
        ...EFFECTIVE,
        "addon.audit.retention": {
          enabled: true,
          source: "tenant",
          config: {},
          applicability: "not_applicable",
          applicability_reason: "Not applicable to this agent.",
        },
      },
    })
    const enabled = screen.getByTestId("workspace-addons-section-enabled")
    const available = screen.getByTestId("workspace-addons-section-available")
    expect(within(enabled).getByRole("heading", { level: 2 })).toHaveTextContent("Enabled (1)")
    expect(
      within(enabled).queryByTestId("integration-card-addon.audit.retention"),
    ).not.toBeInTheDocument()
    expect(
      within(available).getByTestId("integration-card-addon.audit.retention"),
    ).toBeInTheDocument()
    expect(
      screen.getByTestId("integration-card-state-addon.audit.retention"),
    ).toHaveTextContent("Off")
  })

  it("the Managed by deployment tooltip trigger is a named, focusable button", () => {
    renderView()
    const pill = screen.getByTestId(
      "integration-card-state-addon.observability.endpoint-audit",
    )
    const trigger = within(pill).getByRole("button", { name: /Managed by deployment/ })
    expect(trigger).toHaveAttribute("type", "button")
    expect(trigger.getAttribute("aria-label")).toMatch(/Your deployment turns this on or off/)
  })

  it("a caller filter that leaves nothing shows its own copy and action, not 'no add-ons'", () => {
    renderView({
      extraFilter: () => false,
      extraFilterEmpty: {
        title: "No recommended add-ons left to turn on",
        description: "Every recommended add-on is already on or dismissed.",
        action: { label: "Show all", href: "/workspaces/ws-1/addons" },
      },
    })
    const empty = screen.getByTestId("workspace-addons-empty")
    expect(empty).toHaveTextContent("No recommended add-ons left to turn on")
    expect(empty).not.toHaveTextContent("There are no add-ons for this scope")
    expect(within(empty).getByText("Show all").closest("a")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/addons",
    )
  })

  it("a caller filter without custom copy still doesn't claim the scope is empty", () => {
    renderView({ extraFilter: () => false })
    const empty = screen.getByTestId("workspace-addons-empty")
    expect(empty).toHaveTextContent("No add-ons match")
    expect(empty).not.toHaveTextContent("There are no add-ons for this scope")
  })

  it("load failure shows a retryable error state", () => {
    const onRetry = vi.fn()
    renderView({ error: new Error("boom"), onRetry })
    const err = screen.getByTestId("workspace-addons-error")
    expect(err).toHaveTextContent("Couldn't load add-ons")
    fireEvent.click(within(err).getByRole("button", { name: /Retry|Try again/i }))
    expect(onRetry).toHaveBeenCalled()
  })
})
