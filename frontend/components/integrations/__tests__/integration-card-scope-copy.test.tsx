/**
 * IntegrationCard — scope-correct copy, one state per card, uniform footers
 * (W5P-T4).
 *
 *   - Backend applicability reasons are written for one agent ("this agent
 *     makes MCP calls"). At workspace / tenant scope there is no single
 *     agent, so the card says "an agent in this workspace" instead.
 *   - An add-on that is off and whose signal hasn't been seen shows ONE state
 *     ("Off"), ONE hint and ONE CTA — never "Off" + "Waiting for activity" +
 *     "Not yet observed" together.
 *   - Every card has the same footer band; the plan label always sits at the
 *     footer's right edge, never inline next to the state pill.
 */
import { render, screen, within } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { describe, expect, it, vi } from "vitest"

import type { AddonCatalogEntry } from "@/lib/types"
import type { ScopeKind } from "@/lib/actions"
import type { EffectiveAddonValue } from "@/components/integrations/integration-card-state"

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

vi.mock("@/lib/api", () => ({
  api: {
    workspaces: { list: () => Promise.resolve({ workspaces: [] }) },
    projects: { list: () => Promise.resolve({ projects: [] }) },
  },
}))

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn() }),
}))

vi.mock("@/hooks/use-tenant-tier", () => ({
  useTenantTier: () => "enterprise",
}))

vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({
    actions: new Set([
      "ProjectAddonEnable",
      "ProjectAddonDisable",
      "ProjectAddonConfigure",
      "WorkspaceAddonEnable",
      "WorkspaceAddonDisable",
      "WorkspaceAddonConfigure",
      "TenantSettingsWrite",
    ]),
    isLoading: false,
    isError: false,
    role: "admin",
  }),
}))

import {
  IntegrationCard,
  activationHint,
  scopeAwareReason,
} from "@/components/integrations/integration-card"

const MCP_REASON =
  "not yet observed — will activate when this agent makes MCP calls"
const IDENTITY_REASON =
  "not yet observed — will activate when this agent declares or sends identity dimensions"

function makeAddon(
  overrides: Partial<AddonCatalogEntry> & Pick<AddonCatalogEntry, "id">,
): AddonCatalogEntry {
  return {
    name: overrides.id,
    description: "",
    kind: "policy_augmentation",
    allowed_scopes: ["project", "workspace"],
    default_state: "default_off",
    requires: [],
    recommended_for_archetypes: [],
    category: "policy",
    tagline: "An add-on.",
    icon_name: "ShieldCheck",
    tier_required: null,
    documentation_url: null,
    vendor: "Lupid",
    ...overrides,
  }
}

/** Text a user can see: drops the `hidden` test hooks before reading. */
function visibleText(el: HTMLElement): string {
  const clone = el.cloneNode(true) as HTMLElement
  clone.querySelectorAll("[hidden]").forEach((n) => n.remove())
  return clone.textContent ?? ""
}

function renderCard(
  addon: AddonCatalogEntry,
  effective: EffectiveAddonValue | undefined,
  scopeKind: ScopeKind = "workspace",
): HTMLElement {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={qc}>{children}</QueryClientProvider>
  )
  render(
    <IntegrationCard
      addon={addon}
      effective={effective}
      scope={{ kind: scopeKind, id: `${scopeKind}-1` }}
    />,
    { wrapper },
  )
  return screen.getByTestId(`integration-card-${addon.id}`)
}

describe("scopeAwareReason / activationHint", () => {
  it("keeps 'this agent' at project scope", () => {
    expect(scopeAwareReason(MCP_REASON, "project")).toBe(
      "Not yet observed — will activate when this agent makes MCP calls",
    )
    expect(activationHint(MCP_REASON, "project", false)).toBe(
      "Takes effect once this agent makes MCP calls.",
    )
  })

  it("names 'an agent in this workspace' at workspace scope", () => {
    expect(activationHint(MCP_REASON, "workspace", false)).toBe(
      "Takes effect once an agent in this workspace makes MCP calls.",
    )
    expect(activationHint(IDENTITY_REASON, "workspace", true)).toBe(
      "Starts working once an agent in this workspace declares or sends identity dimensions.",
    )
    expect(
      scopeAwareReason("identity dimension declared in this agent's manifest", "workspace"),
    ).toBe("Identity dimension declared in an agent's manifest")
  })

  it("names 'an agent in this tenant' at tenant scope", () => {
    expect(activationHint(MCP_REASON, "tenant", false)).toBe(
      "Takes effect once an agent in this tenant makes MCP calls.",
    )
  })

  it("drops the 'Not yet observed' lead-in for reasons of another shape", () => {
    expect(
      activationHint("not yet observed — no traffic from this agent", "workspace", false),
    ).toBe("No traffic from an agent in this workspace")
  })
})

describe("IntegrationCard — workspace scope copy + one state (W5P-T4)", () => {
  it("off + not yet observed: one 'Off' state, one hint, one CTA — no 'this agent'", () => {
    const addon = makeAddon({
      id: "addon.identity.schema",
      name: "Identity Schema",
      category: "identity",
    })
    const card = renderCard(addon, {
      enabled: false,
      source: "catalog",
      config: {},
      applicability: "unknown",
      applicability_reason: IDENTITY_REASON,
    })

    const pill = screen.getByTestId(`integration-card-state-${addon.id}`)
    expect(pill).toHaveAttribute("data-pill-status", "off")
    expect(pill).toHaveTextContent(/^Off$/)

    expect(screen.getByTestId(`integration-card-reason-${addon.id}`)).toHaveTextContent(
      "Takes effect once an agent in this workspace declares or sends identity dimensions.",
    )

    const text = visibleText(card)
    expect(text).not.toMatch(/this agent/i)
    expect(text).not.toMatch(/Waiting for activity/)
    expect(text).not.toMatch(/Not yet observed/i)

    // Exactly one action, inside the footer band.
    const footer = screen.getByTestId(`integration-card-footer-${addon.id}`)
    expect(within(footer).getAllByRole("button")).toHaveLength(1)
    expect(screen.getByTestId(`integration-card-cta-${addon.id}`)).toHaveTextContent(
      "Add to workspace",
    )
  })

  it("on + not yet observed: 'On' with 'Waiting for activity', and a matching hint", () => {
    const addon = makeAddon({ id: "addon.identity.schema", name: "Identity Schema" })
    const card = renderCard(addon, {
      enabled: true,
      source: "workspace",
      config: {},
      applicability: "unknown",
      applicability_reason: IDENTITY_REASON,
    })
    const pill = screen.getByTestId(`integration-card-state-${addon.id}`)
    expect(pill).toHaveAttribute("data-pill-status", "on")
    expect(pill).toHaveTextContent("Waiting for activity")
    expect(screen.getByTestId(`integration-card-reason-${addon.id}`)).toHaveTextContent(
      "Starts working once an agent in this workspace declares or sends identity dimensions.",
    )
    expect(visibleText(card)).not.toMatch(/this agent/i)
  })

  it("inherited + not yet observed: keeps 'From workspace' and still shows the hint", () => {
    const addon = makeAddon({ id: "addon.identity.schema", name: "Identity Schema" })
    const card = renderCard(
      addon,
      {
        enabled: true,
        source: "workspace",
        config: {},
        applicability: "unknown",
        applicability_reason: IDENTITY_REASON,
      },
      "project",
    )
    const pill = screen.getByTestId(`integration-card-state-${addon.id}`)
    expect(pill).toHaveAttribute("data-pill-status", "on")
    expect(pill).toHaveTextContent("From workspace")
    expect(pill).not.toHaveTextContent("Waiting for activity")
    expect(screen.getByTestId(`integration-card-reason-${addon.id}`)).toHaveTextContent(
      "Starts working once this agent declares or sends identity dimensions.",
    )
    expect(visibleText(card)).not.toMatch(/Waiting for activity/)
  })

  it("inherited + customized + not yet observed: keeps 'Customized here' and the hint", () => {
    const addon = makeAddon({ id: "addon.identity.schema", name: "Identity Schema" })
    renderCard(
      addon,
      {
        enabled: true,
        source: "workspace",
        config: {},
        override_config: { required: ["region"] },
        applicability: "unknown",
        applicability_reason: IDENTITY_REASON,
      },
      "project",
    )
    const pill = screen.getByTestId(`integration-card-state-${addon.id}`)
    expect(pill).toHaveTextContent("Customized here")
    expect(pill).not.toHaveTextContent("Waiting for activity")
    expect(screen.getByTestId(`integration-card-reason-${addon.id}`)).toHaveTextContent(
      "Starts working once this agent declares or sends identity dimensions.",
    )
  })

  it("deployment-managed card shows no activation hint", () => {
    const addon = makeAddon({
      id: "addon.enforcement.mcp-gateway",
      category: "enforcement",
      enforcement_status: "plane_level",
    })
    const card = renderCard(addon, {
      enabled: false,
      source: "catalog",
      config: {},
      applicability: "unknown",
      applicability_reason: MCP_REASON,
    })
    expect(screen.queryByTestId(`integration-card-reason-${addon.id}`)).toBeNull()
    expect(visibleText(card)).not.toMatch(/this agent|not yet observed/i)
  })
})

describe("IntegrationCard — uniform footer band (W5P-T4)", () => {
  it("deployment-managed card: footer note + plan label in the footer, not next to the pill", () => {
    const addon = makeAddon({
      id: "addon.identity.byok",
      category: "identity",
      enforcement_status: "plane_level",
      tier_required: "pro",
    })
    renderCard(addon, { enabled: false, source: "catalog", config: {} })

    const footer = screen.getByTestId(`integration-card-footer-${addon.id}`)
    expect(
      within(footer).getByTestId(`integration-card-footer-note-${addon.id}`),
    ).toHaveTextContent("Set in your deployment, not here")
    expect(within(footer).getByTestId(`integration-card-tier-${addon.id}`)).toHaveTextContent(
      /pro plan/i,
    )
    // The pill row carries no plan label.
    const pill = screen.getByTestId(`integration-card-state-${addon.id}`)
    expect(pill).not.toHaveTextContent(/plan/i)
  })

  it("inherited-on card with no action here still gets a footer band with a note", () => {
    const addon = makeAddon({
      id: "addon.audit.retention",
      category: "compliance",
      default_state: "default_on",
    })
    renderCard(addon, { enabled: true, source: "catalog", config: {} })
    const footer = screen.getByTestId(`integration-card-footer-${addon.id}`)
    expect(
      within(footer).getByTestId(`integration-card-footer-note-${addon.id}`),
    ).toHaveTextContent("A project can turn it off for itself")
  })

  it("plan-only card (action + tier) keeps the tier inside the footer", () => {
    const addon = makeAddon({
      id: "addon.policy.pii-advanced",
      tier_required: "pro",
      enforcement_status: "enforced",
    })
    renderCard(addon, { enabled: false, source: "catalog", config: {} })
    const footer = screen.getByTestId(`integration-card-footer-${addon.id}`)
    expect(within(footer).getByTestId(`integration-card-cta-${addon.id}`)).toBeTruthy()
    expect(within(footer).getByTestId(`integration-card-tier-${addon.id}`)).toBeTruthy()
  })
})
