/**
 * Project Add-ons page is project-nested (WS-V2-09c Fix 5) and follows the
 * UX-51 layout.
 *
 * The Add-ons nav item (legacy hook `project-tab-integrations`) lands on the
 * project-nested route `/workspaces/{ws}/projects/{p}/integrations`. The page
 * stays inside the project layout, is titled "Add-ons" with a "This project"
 * scope label (no scope uuid), groups cards into Enabled → Available, and
 * never shows a raw add-on key.
 */
import { test, expect } from "@playwright/test"
import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
  await mockProjectShell(page)

  // Catalog mock — at least one addon so the marketplace renders cards.
  await page.route("**/api/v1/addons/catalog", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        addons: [
          {
            id: "addon.audit.core",
            name: "Audit Core",
            description: "Per-event audit trail.",
            kind: "observability",
            allowed_scopes: ["tenant", "workspace", "project"],
            default_state: "default_on",
            requires: [],
            recommended_for_archetypes: [],
            category: "observability",
            tagline: "Audit every request.",
            icon_name: "Activity",
            tier_required: null,
            documentation_url: null,
            vendor: "Lupid",
          },
        ],
      }),
    })
  })
})

test("Add-ons nav item opens the project-nested Add-ons page", async ({ page }) => {
  await page.goto(projectUrl("/"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })

  // Click the Add-ons item and confirm the URL is project-nested.
  await page.getByTestId("project-tab-integrations").click()
  await expect(page).toHaveURL(/\/workspaces\/[^/]+\/projects\/[^/]+\/integrations$/)

  // The project tab strip is still rendered (layout wrap intact).
  await expect(page.getByTestId("project-tab-overview")).toBeVisible()

  // The marketplace page rendered.
  await expect(page.getByTestId("project-integrations-page")).toBeVisible()
  await expect(page.getByTestId("integrations-page")).toBeVisible()
  await expect(page.getByTestId("integration-card-addon.audit.core")).toBeVisible()

  // UX-51: one title, a scope label instead of the uuid line, sections, and
  // a single state pill per card.
  await expect(
    page.getByRole("heading", { level: 1, name: "Add-ons" }),
  ).toBeVisible()
  await expect(page.getByTestId("integrations-scope")).toHaveText("This project")
  await expect(page.getByText(/Viewing scope/)).toHaveCount(0)
  await expect(page.getByTestId("integrations-section-enabled")).toBeVisible()
  await expect(
    page
      .getByTestId("integrations-section-enabled")
      .getByTestId("integration-card-addon.audit.core"),
  ).toBeVisible()
  await expect(
    page.getByTestId("integration-card-state-addon.audit.core"),
  ).toContainText("On")
  // No raw add-on keys rendered anywhere a user can see.
  await expect(
    page.getByText(/^addon\./).filter({ visible: true }),
  ).toHaveCount(0)
})
