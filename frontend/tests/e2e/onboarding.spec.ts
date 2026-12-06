import { test, expect, type Page, type Route } from "@playwright/test"
import { mockApi } from "./helpers/api-mock"
import type { Project } from "../../lib/types"

/**
 * WS-23 / WS-V2-13 — Onboarding flow Playwright smokes.
 *
 * Covers the banner state machine (project → agent → done), the WS-V2-13
 * atomic project-creation wizard (basics + agent + add-ons + confirm →
 * single POST → in-place credential panel), and the `/onboarding` resume
 * route.
 *
 * WS-V2-16: the standalone `/onboard` agent sub-wizard route was DELETED —
 * agents are now minted atomically with the project in one POST, and the
 * bootstrap credential is shown in-place on the wizard's terminal step
 * (`wizard-create-credential`) instead of on a separate `/onboard` page.
 * The two obsolete `/onboard …` tests were removed, and the create test
 * now asserts the in-place credential panel (no redirect).
 *
 * All API calls are stubbed via `page.route()` per the file-spec
 * mocking convention — MSW is not installed in this repo.
 */

const WS_ID = "ws_demo"
const PROJECT_ID = "prj_alpha"
const NOW = "2026-05-21T00:00:00Z"

const DEFAULT_WORKSPACE = {
  workspace_id: WS_ID,
  name: "Default Workspace",
  slug: "default",
  description: "Auto-provisioned by WS-04.",
  cascade_tenant_admins: true,
  project_count: 0,
  member_count: 1,
  my_role: "WorkspaceOwner",
  can_create: true,
  created_at: NOW,
  updated_at: NOW,
  deleted_at: null,
}

const PROJECT_NO_AGENT: Project = {
  project_id: PROJECT_ID,
  workspace_id: WS_ID,
  tenant_id: "tnt_demo",
  name: "Alpha",
  slug: "alpha",
  archetype: "internal_copilot",
  agent_id: null,
  created_at: NOW,
  updated_at: NOW,
}

const PROJECT_ONBOARDED: Project = {
  ...PROJECT_NO_AGENT,
  agent_id: "agt_alpha",
}

const ADDON_CATALOG = {
  addons: [
    {
      id: "addon.audit.core",
      name: "Core Audit",
      description: "Mandatory audit pipeline.",
      kind: "sink",
      allowed_scopes: ["tenant"],
      default_state: "mandatory",
      requires: [],
      recommended_for_archetypes: [
        "internal_copilot",
        "proprietary_orchestrator",
        "permission_aware_graph",
        "custom",
      ],
      category: "observability",
      tagline: "Core audit pipeline (required for all governance)",
      icon_name: "Archive",
      tier_required: null,
      documentation_url: null,
      vendor: "Lupid",
    },
    {
      id: "addon.detection.alerts",
      name: "Alerts",
      description: "Threshold + anomaly detectors.",
      kind: "detector",
      allowed_scopes: ["project"],
      default_state: "recommended_by_archetype",
      requires: ["addon.audit.core"],
      recommended_for_archetypes: [
        "internal_copilot",
        "proprietary_orchestrator",
        "permission_aware_graph",
      ],
      category: "detection",
      tagline: "Alert on high-risk decisions in real time",
      icon_name: "Bell",
      tier_required: null,
      documentation_url: null,
      vendor: "Lupid",
    },
    {
      id: "addon.policy.hitl",
      name: "HITL",
      description: "Human-in-the-loop gates.",
      kind: "policy_augmentation",
      allowed_scopes: ["project"],
      default_state: "default_off",
      requires: [],
      recommended_for_archetypes: [
        "proprietary_orchestrator",
        "permission_aware_graph",
      ],
      category: "policy",
      tagline: "Human-in-the-loop approval for sensitive actions",
      icon_name: "UserCheck",
      tier_required: null,
      documentation_url: null,
      vendor: "Lupid",
    },
  ],
}

interface StubOpts {
  /** Workspaces returned by GET /workspaces. Empty array → empty selector. */
  workspaces?: typeof DEFAULT_WORKSPACE[]
  /** Projects returned by GET /workspaces/{ws}/projects. */
  projects?: Project[]
  /** Single project GET response. */
  project?: Project
  /** Custom POST /onboard-agent handler. */
  onOnboardAgent?: (route: Route) => void | Promise<void>
  /** Custom POST /workspaces/{ws}/projects handler. */
  onCreateProject?: (route: Route) => void | Promise<void>
}

async function stubOnboarding(page: Page, opts: StubOpts = {}) {
  const workspaces = opts.workspaces ?? [DEFAULT_WORKSPACE]
  const projects = opts.projects ?? []
  const singleProject = opts.project ?? PROJECT_NO_AGENT

  await page.route("**/api/v1/workspaces**", async (route) => {
    const url = new URL(route.request().url())
    const method = route.request().method()

    // POST /workspaces/{ws}/projects → create-project
    const projectsCreate = url.pathname.match(
      /\/api\/v1\/workspaces\/([^/]+)\/projects\/?$/,
    )
    if (projectsCreate && method === "POST") {
      if (opts.onCreateProject) return opts.onCreateProject(route)
      const body = JSON.parse(route.request().postData() ?? "{}")
      await route.fulfill({
        status: 201,
        contentType: "application/json",
        body: JSON.stringify({
          ...PROJECT_NO_AGENT,
          name: body.name,
          slug: body.slug ?? body.name.toLowerCase(),
          archetype: body.archetype,
        }),
      })
      return
    }

    // POST /workspaces/{ws}/projects/{p}/onboard-agent
    const onboardMatch = url.pathname.match(
      /\/api\/v1\/workspaces\/([^/]+)\/projects\/([^/]+)\/onboard-agent\/?$/,
    )
    if (onboardMatch && method === "POST") {
      if (opts.onOnboardAgent) return opts.onOnboardAgent(route)
      await route.fulfill({
        status: 201,
        contentType: "application/json",
        body: JSON.stringify({
          agent_id: "agt_stub",
          name: "stub-agent",
          status: "active",
          public_key_pem: "-----BEGIN PUBLIC KEY-----\nSTUB\n-----END PUBLIC KEY-----",
          session_jwt: "eyJhbGciOiJIUzI1NiJ9.STUB_PAYLOAD.STUB_SIG",
        }),
      })
      return
    }

    // GET /workspaces/{ws}/projects/{p}
    const projectGet = url.pathname.match(
      /\/api\/v1\/workspaces\/([^/]+)\/projects\/([^/]+)\/?$/,
    )
    if (projectGet) {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(singleProject),
      })
      return
    }

    // GET /workspaces/{ws}/projects → list
    const projectsList = url.pathname.match(
      /\/api\/v1\/workspaces\/([^/]+)\/projects\/?$/,
    )
    if (projectsList) {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ projects }),
      })
      return
    }

    // GET /workspaces/{ws}
    const workspaceGet = url.pathname.match(
      /\/api\/v1\/workspaces\/([^/]+)\/?$/,
    )
    if (workspaceGet) {
      const ws = workspaces.find(
        (w) => w.workspace_id === workspaceGet[1] || w.slug === workspaceGet[1],
      )
      if (!ws) {
        await route.fulfill({
          status: 404,
          contentType: "application/json",
          body: JSON.stringify({ error: "not found" }),
        })
        return
      }
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(ws),
      })
      return
    }

    // GET /workspaces (list)
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ workspaces }),
    })
  })

  await page.route("**/api/v1/addons/catalog**", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(ADDON_CATALOG),
    })
  })

  await page.route("**/api/v1/addons/effective/**", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        project_id: PROJECT_ID,
        workspace_id: WS_ID,
        tenant_id: "tnt_demo",
        addons: {},
      }),
    })
  })
}

test.beforeEach(async ({ page }) => {
  // WS-V2-16: do NOT `context.clearCookies()` here — it strips the
  // storageState NextAuth session cookie, which `proxy.ts` (`getToken()`)
  // validates server-side before any dashboard route renders. Without it
  // every navigation 302s to /login (mockAuthAs* only mocks the *client*
  // /api/auth/session endpoint, not the proxy gate). The per-test isolation
  // we actually need is the localStorage dismissed-flag reset below.
  await page.addInitScript(() => {
    try {
      window.localStorage.removeItem("lupid.onboarding.state")
    } catch {
      /* ignore */
    }
  })
  await mockApi(page)
})

test("banner — Step 1 of 3 shows when no projects exist", async ({ page }) => {
  await stubOnboarding(page, { projects: [] })
  await page.goto(`/workspaces/${WS_ID}`)
  await page.waitForLoadState("networkidle")
  const banner = page.getByTestId("onboarding-banner-project")
  await expect(banner).toBeVisible()
  await expect(banner).toContainText("Step 1 of 3: Create your first project.")
  await expect(page.getByTestId("onboarding-banner-cta-project")).toHaveAttribute(
    "href",
    `/workspaces/${WS_ID}/projects/new`,
  )
})

test("banner — Step 2 of 3 shows when a project exists with no agent", async ({
  page,
}) => {
  await stubOnboarding(page, {
    projects: [PROJECT_NO_AGENT],
    project: PROJECT_NO_AGENT,
  })
  await page.goto(`/workspaces/${WS_ID}`)
  await page.waitForLoadState("networkidle")
  const banner = page.getByTestId("onboarding-banner-agent")
  await expect(banner).toBeVisible()
  await expect(banner).toContainText("Step 2 of 3: Onboard your agent.")
})

test("banner — hides at done when the agent is onboarded", async ({ page }) => {
  await stubOnboarding(page, {
    projects: [PROJECT_ONBOARDED],
    project: PROJECT_ONBOARDED,
  })
  await page.goto(`/workspaces/${WS_ID}`)
  await page.waitForLoadState("networkidle")
  await expect(page.getByTestId("onboarding-banner-project")).toHaveCount(0)
  await expect(page.getByTestId("onboarding-banner-agent")).toHaveCount(0)
})

test("banner — dismiss persists across reloads", async ({ page }) => {
  await stubOnboarding(page, { projects: [] })
  await page.goto(`/workspaces/${WS_ID}`)
  await page.waitForLoadState("networkidle")
  await expect(page.getByTestId("onboarding-banner-project")).toBeVisible()
  await page.getByTestId("onboarding-banner-dismiss").click()
  await expect(page.getByTestId("onboarding-banner-project")).toHaveCount(0)
  await page.reload()
  await page.waitForLoadState("networkidle")
  await expect(page.getByTestId("onboarding-banner-project")).toHaveCount(0)
})

test("/onboarding — clears the dismissed flag and redirects", async ({
  page,
}) => {
  await stubOnboarding(page, { projects: [] })
  // Pre-seed dismissed state.
  await page.goto(`/workspaces/${WS_ID}`)
  await page.waitForLoadState("networkidle")
  await page.getByTestId("onboarding-banner-dismiss").click()
  // Resume
  await page.goto("/onboarding")
  await page.waitForURL(`**/workspaces/${WS_ID}/projects/new`, {
    timeout: 5_000,
  })
  const stored = await page.evaluate(() =>
    window.localStorage.getItem("lupid.onboarding.state"),
  )
  expect(stored).toBeNull()
})

test("wizard — step gating: Next disabled until name + archetype chosen", async ({
  page,
}) => {
  await stubOnboarding(page, { projects: [] })
  await page.goto(`/workspaces/${WS_ID}/projects/new`)
  await page.waitForLoadState("networkidle")
  const next = page.getByTestId("wizard-step-1-next")
  await expect(next).toBeDisabled()
  await page.getByTestId("project-name-input").fill("Support Copilot")
  await expect(next).toBeDisabled() // archetype still missing
  await page.getByTestId("wizard-archetype-internal_copilot").click()
  await expect(next).toBeEnabled()
})

test("wizard — custom archetype shows empty-recommendations state", async ({
  page,
}) => {
  await stubOnboarding(page, { projects: [] })
  // The shared ADDON_CATALOG fixture tags `addon.audit.core` as recommended
  // for EVERY archetype (incl. `custom`), which would make the
  // recommendations list non-empty. Override with a catalog that recommends
  // nothing for `custom` so the empty-state path is actually exercised
  // (registered after stubOnboarding → wins).
  await page.route("**/api/v1/addons/catalog**", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        addons: ADDON_CATALOG.addons.map((a) => ({
          ...a,
          recommended_for_archetypes: a.recommended_for_archetypes.filter(
            (x) => x !== "custom",
          ),
        })),
      }),
    }),
  )
  await page.goto(`/workspaces/${WS_ID}/projects/new`)
  await page.waitForLoadState("networkidle")
  await page.getByTestId("project-name-input").fill("My Custom Agent")
  await page.getByTestId("wizard-archetype-custom").click()
  await page.getByTestId("wizard-step-1-next").click()
  // WS-V2-13 inserted the Agent step (2) before the Add-ons step (3).
  await page.getByTestId("agent-purpose-input").fill("Custom agent purpose")
  await page.getByTestId("agent-framework-select").selectOption("custom")
  await page.getByTestId("wizard-step-2-next").click()
  await expect(page.getByTestId("wizard-recommendations-empty")).toBeVisible()
})

test("wizard — internal_copilot shows mandatory audit + alerts toggle", async ({
  page,
}) => {
  await stubOnboarding(page, { projects: [] })
  await page.goto(`/workspaces/${WS_ID}/projects/new`)
  await page.waitForLoadState("networkidle")
  await page.getByTestId("project-name-input").fill("Internal Bot")
  await page.getByTestId("wizard-archetype-internal_copilot").click()
  await page.getByTestId("wizard-step-1-next").click()
  // WS-V2-13 inserted the Agent step (2) before the Add-ons step (3).
  await page.getByTestId("agent-purpose-input").fill("Internal bot purpose")
  await page.getByTestId("agent-framework-select").selectOption("langchain")
  await page.getByTestId("wizard-step-2-next").click()
  await expect(
    page.getByTestId("wizard-addon-toggle-addon.audit.core"),
  ).toBeVisible()
  await expect(
    page.getByTestId("wizard-addon-toggle-addon.detection.alerts"),
  ).toBeVisible()
  // Mandatory toggle is disabled.
  await expect(
    page.getByTestId("wizard-addon-toggle-addon.audit.core"),
  ).toBeDisabled()
})

test("wizard — atomic create posts project+agent and shows credential in-place", async ({
  page,
}) => {
  // WS-V2-13: the wizard mints the project + agent in ONE POST, then renders
  // the bootstrap credential on the terminal step (no redirect to a deleted
  // `/onboard` route). The stub returns a CreateProjectResponse shape
  // (Project flattened + `agent` + `credential`).
  let createBody: unknown = null
  await stubOnboarding(page, {
    projects: [],
    onCreateProject: async (route) => {
      createBody = JSON.parse(route.request().postData() ?? "{}")
      await route.fulfill({
        status: 201,
        contentType: "application/json",
        body: JSON.stringify({
          ...PROJECT_NO_AGENT,
          project_id: "prj_new",
          agent_id: "agt_new",
          addons: [],
          agent: {
            agent_id: "agt_new",
            name: "beta-bot-agent",
            status: "active",
          },
          credential: {
            session_jwt: "eyJhbGciOiJIUzI1NiJ9.STUB_PAYLOAD.STUB_SIG",
            public_key_pem:
              "-----BEGIN PUBLIC KEY-----\nSTUB\n-----END PUBLIC KEY-----",
          },
        }),
      })
    },
  })
  await page.goto(`/workspaces/${WS_ID}/projects/new`)
  await page.waitForLoadState("networkidle")
  // Step 1 — basics.
  await page.getByTestId("project-name-input").fill("Beta Bot")
  await page.getByTestId("wizard-archetype-internal_copilot").click()
  await page.getByTestId("wizard-step-1-next").click()
  // Step 2 — agent (name auto-defaults; purpose + framework required).
  await page.getByTestId("agent-purpose-input").fill("Beta bot purpose")
  await page.getByTestId("agent-framework-select").selectOption("custom")
  await page.getByTestId("wizard-step-2-next").click()
  // Step 3 — add-ons (recommended pre-seeded). Step 4 — confirm → create.
  await page.getByTestId("wizard-step-3-next").click()
  await page.getByTestId("wizard-create-project").click()
  // Terminal step renders the bootstrap credential in-place.
  await expect(page.getByTestId("wizard-create-credential")).toBeVisible({
    timeout: 5_000,
  })
  await expect(page.getByText(/shown ONCE/i)).toBeVisible()
  await expect(page.getByTestId("wizard-create-copy")).toBeVisible()
  await expect(page.getByTestId("wizard-go-to-project")).toBeVisible()
  // The single POST carried the full atomic body.
  expect(createBody).toMatchObject({
    name: "Beta Bot",
    archetype: "internal_copilot",
  })
  expect((createBody as { agent?: Record<string, unknown> }).agent).toMatchObject({
    framework: "custom",
    purpose: "Beta bot purpose",
  })
  // initial_addons should include the seeded mandatory + recommended IDs.
  expect(
    (createBody as { initial_addons?: string[] }).initial_addons,
  ).toEqual(
    expect.arrayContaining(["addon.audit.core", "addon.detection.alerts"]),
  )
})

test("empty state — workspaces selector shows the create CTA when permissive", async ({
  page,
}) => {
  await stubOnboarding(page, { workspaces: [] })
  await page.goto("/workspaces")
  await page.waitForLoadState("networkidle")
  await expect(page.getByText("No workspaces yet")).toBeVisible()
  // Default branch (canCreate true): the create-workspace CTA is
  // mounted. The `!can_create` "Email an admin" variant is a no-op
  // safety net that activates once WS-07 ships a viewer-only signal
  // on empty-list responses — out of scope for WS-23.
  await expect(page.getByTestId("workspaces-empty-create-cta")).toBeVisible()
})
