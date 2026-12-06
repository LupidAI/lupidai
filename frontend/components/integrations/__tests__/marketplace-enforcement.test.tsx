/**
 * IntegrationsMarketplace — enforcement-badge render test (INTEG-C1 follow-up).
 *
 * The card-in-isolation test (`integration-card-enforcement.test.tsx`) proves
 * the badge renders when the catalog `addon` prop carries `enforcement_status`.
 * This suite exercises the MARKETPLACE data path end-to-end: catalog + effective
 * queries feed the grid, and the resolved card must render the
 * `data-testid="addon-enforcement-<status>"` badge.
 *
 * Regression guard: the live marketplace rendered ZERO enforcement badges even
 * though the backend ships `enforcement_status` on BOTH /addons/catalog and
 * /addons/effective/:projectId. The fix threads the posture from whichever
 * source carries it (catalog first, then the verified-live effective entry),
 * so a catalog entry whose posture is absent at runtime no longer drops the
 * badge.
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

// `addon.policy.hitl` is `enforced`; carried on BOTH catalog + effective.
const CATALOG_ENFORCED_ID = "addon.policy.hitl"
// A plane-level add-on whose catalog entry is missing `enforcement_status`
// at runtime — the effective entry still carries it (the regression case).
const EFFECTIVE_ONLY_ID = "addon.enforcement.forward-proxy"

const CATALOG: AddonCatalogResponse = {
  addons: [
    // Catalog carries the posture (baseline marketplace path).
    catalogEntry({
      id: CATALOG_ENFORCED_ID,
      name: "Human-in-the-loop",
      enforcement_status: "enforced",
    }),
    // Catalog deliberately OMITS enforcement_status to simulate the live
    // drop; the effective entry below is the only source carrying it.
    catalogEntry({
      id: EFFECTIVE_ONLY_ID,
      name: "Forward Proxy",
      category: "enforcement",
    }),
  ],
}

const EFFECTIVE: EffectiveAddonsResponse = {
  project_id: "proj-1",
  addons: {
    [CATALOG_ENFORCED_ID]: {
      enabled: false,
      source: "catalog",
      config: {},
      applicability: "applicable",
      enforcement_status: "enforced",
    },
    [EFFECTIVE_ONLY_ID]: {
      enabled: false,
      source: "catalog",
      config: {},
      applicability: "applicable",
      enforcement_status: "plane_level",
    },
  },
}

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

vi.mock("next/navigation", () => ({
  useSearchParams: () => new URLSearchParams(""),
  usePathname: () => "/workspaces/ws-1/projects/proj-1/integrations",
  useRouter: () => ({ push: vi.fn() }),
}))

vi.mock("next-auth/react", () => ({
  useSession: () => ({ data: { user: { tenant_id: "tenant-1" } } }),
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

describe("IntegrationsMarketplace — enforcement posture (INTEG-C1 follow-up)", () => {
  it("tracks the catalog posture on the hidden hook and shows an On/Off pill, not 'Enforced'", async () => {
    renderMarketplace()
    await waitFor(() => {
      expect(screen.getByTestId(`addon-card-${CATALOG_ENFORCED_ID}`)).toBeTruthy()
    })
    expect(screen.getByTestId("addon-enforcement-enforced")).not.toBeVisible()
    expect(
      screen.getByTestId(`integration-card-state-${CATALOG_ENFORCED_ID}`),
    ).toHaveTextContent("Off")
  })

  it("resolves 'Managed by deployment' from the effective entry when the catalog entry omits enforcement_status", async () => {
    renderMarketplace()
    await waitFor(() => {
      expect(screen.getByTestId(`addon-card-${EFFECTIVE_ONLY_ID}`)).toBeTruthy()
    })

    // Regression: even though the catalog entry has no enforcement_status,
    // the verified-live effective entry carries it, so the posture resolves.
    expect(screen.getByTestId("addon-enforcement-plane_level")).toBeInTheDocument()
    expect(
      screen.getByTestId(`integration-card-plane-note-${EFFECTIVE_ONLY_ID}`),
    ).toHaveTextContent("Managed by deployment")
    // …and the deployment-managed card offers no toggle.
    expect(
      screen.queryByTestId(`integration-card-cta-${EFFECTIVE_ONLY_ID}`),
    ).toBeNull()
  })
})
