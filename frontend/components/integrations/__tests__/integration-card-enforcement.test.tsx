/**
 * IntegrationCard — honest enforcement posture (INTEG-C1) folded into ONE
 * state pill per card (UX-51: On · Off · Managed by deployment · Coming soon).
 *
 * Asserts the hidden `data-testid="addon-enforcement-<status>"` hook still
 * tracks the backend `enforcement_status`, that `plane_level` add-ons show a
 * single "Managed by deployment" chip with no toggle, that `planned` reads
 * "Coming soon", and that copy is plain language (dependency names, no
 * ticket codes, no visible "Enforced" next to "Add").
 */
import { fireEvent, render, screen } from "@testing-library/react"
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
  useRouter: () => ({ push: vi.fn() }),
}))

vi.mock("@/hooks/use-tenant-tier", () => ({
  useTenantTier: () => "enterprise",
}))

// ActionGate resolves CTAs cheaply — all addon write actions allowed.
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({
    actions: new Set([
      "ProjectAddonEnable",
      "ProjectAddonDisable",
      "ProjectAddonConfigure",
    ]),
    isLoading: false,
    isError: false,
    role: "admin",
  }),
}))

import {
  IntegrationCard,
  cleanCatalogCopy,
} from "@/components/integrations/integration-card"

function makeAddon(
  overrides: Partial<AddonCatalogEntry> & Pick<AddonCatalogEntry, "id">,
): AddonCatalogEntry {
  return {
    name: overrides.id,
    description: "",
    kind: "policy_augmentation",
    allowed_scopes: ["project"],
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
  effective: EffectiveAddonValue | undefined = undefined,
  catalog?: AddonCatalogEntry[],
): void {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={qc}>{children}</QueryClientProvider>
  )
  render(
    <IntegrationCard
      addon={addon}
      effective={effective}
      scope={{ kind: "project", id: "proj-1" }}
      projectKind="agent"
      catalog={catalog}
    />,
    { wrapper },
  )
}

describe("IntegrationCard — one state pill per card (INTEG-C1 + UX-51)", () => {
  it("enforced add-on folds its posture into the On/Off pill — never 'Enforced' next to 'Add'", () => {
    renderCard(
      makeAddon({
        id: "addon.policy.pii-advanced",
        name: "Advanced PII Masking",
        enforcement_status: "enforced",
      }),
    )
    // Posture hook is kept for the live suite, but hidden from users + AT.
    const hook = screen.getByTestId("addon-enforcement-enforced")
    expect(hook).not.toBeVisible()

    const pill = screen.getByTestId("integration-card-state-addon.policy.pii-advanced")
    expect(pill).toHaveTextContent("Off")
    expect(pill).toHaveAttribute("data-pill-status", "off")
    expect(
      screen.getByTestId("integration-card-cta-addon.policy.pii-advanced"),
    ).toHaveTextContent("Add to project")
    // No visible "Enforced" text anywhere on the card.
    const card = screen.getByTestId("integration-card-addon.policy.pii-advanced")
    expect(visibleText(card)).not.toMatch(/Enforced/)
  })

  it("plane_level add-on shows one 'Managed by deployment' chip and no toggle", () => {
    renderCard(
      makeAddon({
        id: "addon.enforcement.forward-proxy",
        category: "enforcement",
        enforcement_status: "plane_level",
      }),
    )
    const pill = screen.getByTestId(
      "integration-card-state-addon.enforcement.forward-proxy",
    )
    expect(pill).toHaveTextContent("Managed by deployment")
    expect(pill).toHaveAttribute("data-pill-status", "managed")
    // The chip is the plane note; the long explainer lives in its tooltip,
    // not in a paragraph on the card.
    expect(
      screen.getByTestId("integration-card-plane-note-addon.enforcement.forward-proxy"),
    ).toHaveTextContent("Managed by deployment")
    const card = screen.getByTestId("integration-card-addon.enforcement.forward-proxy")
    expect(visibleText(card)).not.toMatch(/deployment plane/i)
    // No fake per-project enable/disable affordance at all.
    expect(
      screen.queryByTestId("integration-card-cta-addon.enforcement.forward-proxy"),
    ).toBeNull()
    expect(
      screen.queryByTestId("integration-card-disable-addon.enforcement.forward-proxy"),
    ).toBeNull()
  })

  it("planned add-on reads 'Coming soon' with a secondary turn-on-early action", () => {
    renderCard(
      makeAddon({
        id: "addon.enforcement.framework-hooks",
        category: "enforcement",
        enforcement_status: "planned",
      }),
    )
    const pill = screen.getByTestId(
      "integration-card-state-addon.enforcement.framework-hooks",
    )
    expect(pill).toHaveTextContent("Coming soon")
    expect(pill.textContent ?? "").not.toMatch(/Preview/i)
    expect(screen.getByTestId("addon-enforcement-planned")).toBeInTheDocument()
    expect(
      screen.getByTestId("integration-card-cta-addon.enforcement.framework-hooks"),
    ).toHaveTextContent("Turn on early")
    // The retired preview testid must be gone.
    expect(
      screen.queryByTestId(
        "integration-card-preview-addon.enforcement.framework-hooks",
      ),
    ).toBeNull()
  })

  it("legacy entry without enforcement_status renders no posture hook", () => {
    renderCard(makeAddon({ id: "addon.sink.slack" }))
    expect(screen.queryByTestId("addon-enforcement-enforced")).toBeNull()
    expect(screen.queryByTestId("addon-enforcement-plane_level")).toBeNull()
    expect(screen.queryByTestId("addon-enforcement-planned")).toBeNull()
    expect(screen.getByTestId("integration-card-state-addon.sink.slack")).toHaveTextContent("Off")
  })
})

describe("IntegrationCard — plain-language copy (UX-51)", () => {
  it("names a missing dependency by its catalog name, not its key", () => {
    const shield = makeAddon({
      id: "addon.enforcement.endpoint-shield",
      name: "Endpoint Shield Daemon",
    })
    const audit = makeAddon({
      id: "addon.observability.endpoint-audit",
      name: "Endpoint Audit Pipeline",
      requires: ["addon.enforcement.endpoint-shield"],
    })
    renderCard(audit, undefined, [shield, audit])
    const pill = screen.getByTestId(
      "integration-card-state-addon.observability.endpoint-audit",
    )
    expect(pill).toHaveTextContent("Requires Endpoint Shield Daemon")
    expect(
      screen.getByTestId("integration-card-cta-addon.observability.endpoint-audit"),
    ).toHaveTextContent("Turn on Endpoint Shield Daemon first")
    const card = screen.getByTestId("integration-card-addon.observability.endpoint-audit")
    expect(visibleText(card)).not.toMatch(/addon\./)
  })

  it("falls back to a title-cased name when no catalog is passed", () => {
    renderCard(
      makeAddon({ id: "addon.sink.slack", requires: ["addon.sink.core"] }),
    )
    expect(screen.getByTestId("integration-card-state-addon.sink.slack")).toHaveTextContent(
      "Requires Core",
    )
  })

  it("strips ticket codes from the catalog tagline", () => {
    renderCard(
      makeAddon({
        id: "addon.observability.endpoint-audit",
        tagline: "Endpoint-side audit shipping (R07A encrypted-at-rest)",
      }),
    )
    const card = screen.getByTestId("integration-card-addon.observability.endpoint-audit")
    expect(card).toHaveTextContent("Endpoint-side audit shipping (encrypted-at-rest)")
    expect(visibleText(card)).not.toMatch(/R07A/)
  })

  it("an add-on on at this scope shows On and asks before turning it off", async () => {
    renderCard(makeAddon({ id: "addon.policy.hitl", name: "Approvals" }), {
      enabled: true,
      source: "project",
      config: {},
    })
    expect(screen.getByTestId("integration-card-state-addon.policy.hitl")).toHaveTextContent("On")
    fireEvent.click(screen.getByTestId("integration-card-disable-addon.policy.hitl"))
    expect(await screen.findByText("Turn off Approvals?")).toBeInTheDocument()
  })

  it("an inherited add-on says where it comes from", () => {
    renderCard(makeAddon({ id: "addon.audit.retention" }), {
      enabled: true,
      source: "catalog",
      config: {},
    })
    expect(screen.getByTestId("integration-card-state-addon.audit.retention")).toHaveTextContent(
      "On by default",
    )
  })
})

describe("cleanCatalogCopy", () => {
  it.each([
    ["Endpoint-side audit shipping (R07A encrypted-at-rest)", "Endpoint-side audit shipping (encrypted-at-rest)"],
    ["Per-project Slack channel notifications (S01).", "Per-project Slack channel notifications."],
    ["Project-scoped alerts (A01–A04).", "Project-scoped alerts."],
    ["Backbone for fan-out to S01/S02/S03; WS-11 auto-enables this", "Backbone for fan-out to; auto-enables this"],
    ["Ed25519-signed manifest revisions (Spec 2).", "Ed25519-signed manifest revisions."],
    ["Ship to S3 and EC2 via OCSF", "Ship to S3 and EC2 via OCSF"],
  ])("%s", (input, expected) => {
    expect(cleanCatalogCopy(input)).toBe(expected)
  })
})
