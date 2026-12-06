/**
 * IntegrationsMarketplace — applicability render test (INTEG-A2).
 *
 * Asserts the honest 4+1 states all render in the project marketplace,
 * each carrying the Playwright-facing data-testids:
 *   - an APPLICABLE add-on (toggleable),
 *   - a NOT-APPLICABLE add-on (greyed, non-interactive, with reason),
 *   - a DORMANT / "unknown" add-on (toggle still allowed, dormant hint).
 *
 * The effective-addons query is pre-seeded with per-addon `applicability`
 * (the INTEG-A1 backend wire) so the cards resolve their honest state.
 */
import { render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { describe, expect, it, vi } from "vitest"

import type {
  AddonCatalogEntry,
  AddonCatalogResponse,
  EffectiveAddonsResponse,
  Project,
} from "@/lib/types"

// ────────── catalog fixtures: one per honest state ──────────
function catalogEntry(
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

const APPLICABLE_ID = "addon.policy.pii-advanced"
const NOT_APPLICABLE_ID = "addon.identity.schema"
const DORMANT_ID = "addon.enforcement.mcp-gateway"
const NOT_APPLICABLE_REASON =
  "No identity dimension declared in this agent's manifest."
const DORMANT_REASON =
  "Not yet observed — activates when this agent makes MCP calls."

const CATALOG: AddonCatalogResponse = {
  addons: [
    catalogEntry({ id: APPLICABLE_ID, name: "Advanced PII Masking" }),
    catalogEntry({
      id: NOT_APPLICABLE_ID,
      name: "Identity Schema",
      category: "identity",
    }),
    catalogEntry({
      id: DORMANT_ID,
      name: "MCP Gateway",
      category: "enforcement",
    }),
  ],
}

const EFFECTIVE: EffectiveAddonsResponse = {
  project_id: "proj-1",
  addons: {
    [APPLICABLE_ID]: {
      enabled: false,
      source: "catalog",
      config: {},
      applicability: "applicable",
      applicability_reason: "Applies to any governed LLM agent.",
    },
    [NOT_APPLICABLE_ID]: {
      enabled: false,
      source: "catalog",
      config: {},
      applicability: "not_applicable",
      applicability_reason: NOT_APPLICABLE_REASON,
    },
    [DORMANT_ID]: {
      enabled: false,
      source: "catalog",
      config: {},
      applicability: "unknown",
      applicability_reason: DORMANT_REASON,
    },
  },
}

// ────────── lib/api ──────────
vi.mock("@/lib/api", () => ({
  api: {
    addons: {
      getCatalog: () => Promise.resolve(CATALOG),
      getEffective: () => Promise.resolve(EFFECTIVE),
    },
    workspaces: { list: () => Promise.resolve({ workspaces: [] }) },
    projects: { list: () => Promise.resolve({ projects: [] }) },
  },
}))

// ────────── project context ──────────
const PROJECT: Project = {
  project_id: "proj-1",
  workspace_id: "ws-1",
  name: "LobeChat",
  kind: "agent",
  archetype: "custom",
} as unknown as Project

vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({ project: PROJECT, effectiveAddons: EFFECTIVE }),
}))

// ────────── next/navigation ──────────
vi.mock("next/navigation", () => ({
  useSearchParams: () => new URLSearchParams(""),
  usePathname: () => "/workspaces/ws-1/projects/proj-1/integrations",
  useRouter: () => ({ push: vi.fn() }),
}))

// ────────── auth hooks (so ActionGate + tier resolve cheaply) ──────────
vi.mock("next-auth/react", () => ({
  useSession: () => ({ data: { user: { tenant_id: "tenant-1" } } }),
}))

vi.mock("@/hooks/use-tenant-tier", () => ({
  useTenantTier: () => "enterprise",
}))

vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({
    // `actions` is a Set<Action>; ActionGate calls `allowed.has(action)`.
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

import { IntegrationsMarketplace } from "@/components/integrations/marketplace"

function renderMarketplace(): void {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={qc}>{children}</QueryClientProvider>
  )
  render(<IntegrationsMarketplace projectId="proj-1" />, { wrapper })
}

describe("IntegrationsMarketplace — honest applicability states", () => {
  it("renders applicable, not-applicable, and dormant cards with testids", async () => {
    renderMarketplace()

    // All three cards render (nothing is hidden by applicability).
    await waitFor(() => {
      expect(screen.getByTestId(`addon-card-${APPLICABLE_ID}`)).toBeTruthy()
    })
    expect(screen.getByTestId(`addon-card-${NOT_APPLICABLE_ID}`)).toBeTruthy()
    expect(screen.getByTestId(`addon-card-${DORMANT_ID}`)).toBeTruthy()

    // Each carries its honest applicability testid.
    expect(
      screen.getByTestId("addon-applicability-applicable_available"),
    ).toBeTruthy()
    expect(
      screen.getByTestId("addon-applicability-not_applicable"),
    ).toBeTruthy()
    expect(screen.getByTestId("addon-applicability-unknown")).toBeTruthy()
  })

  it("surfaces the not-applicable reason and offers no enable CTA", async () => {
    renderMarketplace()

    await waitFor(() => {
      expect(
        screen.getByTestId(`integration-card-reason-${NOT_APPLICABLE_ID}`),
      ).toHaveTextContent(NOT_APPLICABLE_REASON)
    })

    // The not-applicable CTA is present but disabled (non-interactive).
    const cta = screen.getByTestId(
      `integration-card-cta-${NOT_APPLICABLE_ID}`,
    )
    expect(cta).toBeDisabled()
  })

  it("dormant card shows the hint and keeps an enable CTA available", async () => {
    renderMarketplace()

    await waitFor(() => {
      // One hint, no "Not yet observed —" lead-in (W5P-T4): the card's pill
      // already says "Off"; the hint says when it would take effect. Project
      // scope keeps "this agent".
      expect(
        screen.getByTestId(`integration-card-reason-${DORMANT_ID}`),
      ).toHaveTextContent("Takes effect once this agent makes MCP calls.")
    })
    expect(
      screen.getByTestId(`integration-card-state-${DORMANT_ID}`),
    ).toHaveTextContent(/^Off$/)

    // Declared intent counts — the toggle stays available (not disabled).
    const cta = screen.getByTestId(`integration-card-cta-${DORMANT_ID}`)
    expect(cta).not.toBeDisabled()

    // Dormant must NOT read as a "fix your manifest" CTA — the hint stays
    // agnostic (the agnostic / proxy-only-agent case).
    const reason = screen.getByTestId(
      `integration-card-reason-${DORMANT_ID}`,
    )
    expect(reason.textContent ?? "").not.toMatch(/fix your manifest/i)
    expect(reason.textContent ?? "").not.toMatch(/add to your manifest/i)
  })
})
