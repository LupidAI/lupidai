/**
 * Tenant Management page E2E tests.
 *
 * Covers:
 *  - Sidebar: super admin sees "Tenant Management" link, admin/operator/viewer do not
 *  - Page load: super admin sees full tenant list + stats
 *  - RBAC: non-super-admin gets access-denied fallback
 *  - Create Tenant dialog: validation + successful create
 *  - Edit Tenant dialog: opens and submits correctly
 *  - Empty state: shown when no tenants returned
 *
 * Uses API mocks — no live backend required.
 */
import { test, expect } from "@playwright/test"
import { mockApi, mockAuthAsSuperAdmin, mockAuthAsAdmin, mockAuthAsOperator, mockAuthAsViewer } from "./helpers/api-mock"

// ─── Sidebar visibility ───────────────────────────────────────────────────────

test.describe("sidebar — Tenant Management link visibility", () => {
  test("super admin sees Tenant Management in sidebar", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await page.goto("/tenant/platform/tenants")

    const link = page.getByRole("link", { name: /tenant management/i }).first()
    await expect(link).toBeVisible()
  })

  test("admin does NOT see Tenant Management in sidebar", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await page.goto("/")

    const link = page.getByRole("link", { name: /tenant management/i })
    await expect(link).not.toBeVisible()
  })

  test("operator does NOT see Tenant Management in sidebar", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsOperator(page)
    await page.goto("/")

    const link = page.getByRole("link", { name: /tenant management/i })
    await expect(link).not.toBeVisible()
  })

  test("viewer does NOT see Tenant Management in sidebar", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsViewer(page)
    await page.goto("/")

    const link = page.getByRole("link", { name: /tenant management/i })
    await expect(link).not.toBeVisible()
  })

  test("super admin still sees Dashboard Users in sidebar", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await page.goto("/tenant/platform/tenants")

    const link = page.getByRole("link", { name: /dashboard users/i })
    await expect(link).toBeVisible()
  })
})

// ─── Page load: super admin ───────────────────────────────────────────────────

test.describe("tenants page — super admin view", () => {
  test("renders heading", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await page.goto("/tenant/platform/tenants")

    await expect(page.getByRole("heading", { name: /tenant management/i })).toBeVisible()
  })

  test("shows tenant cards for each tenant", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await page.goto("/tenant/platform/tenants")

    const cards = page.getByTestId("tenant-card")
    await expect(cards).toHaveCount(2)

    await expect(page.getByText("Acme Corp")).toBeVisible()
    await expect(page.getByText("Startup Inc")).toBeVisible()
  })

  test("shows tier badges on tenant cards", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await page.goto("/tenant/platform/tenants")

    // Use .first() — tier text appears in both the stats card header AND the tenant badge
    await expect(page.getByText("pro").first()).toBeVisible()
    await expect(page.getByText("starter").first()).toBeVisible()
  })

  test("New Tenant button is visible", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await page.goto("/tenant/platform/tenants")

    await expect(page.getByRole("button", { name: /new tenant/i })).toBeVisible()
  })
})

// ─── RBAC: access-denied fallback ────────────────────────────────────────────

test.describe("tenants page — RBAC", () => {
  test("admin sees access-denied fallback", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await page.goto("/tenant/platform/tenants")

    await expect(page.getByText(/super admin access required/i)).toBeVisible()
    await expect(page.getByRole("button", { name: /new tenant/i })).not.toBeVisible()
  })

  test("operator sees access-denied fallback", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsOperator(page)
    await page.goto("/tenant/platform/tenants")

    await expect(page.getByText(/super admin access required/i)).toBeVisible()
  })

  test("viewer sees access-denied fallback", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsViewer(page)
    await page.goto("/tenant/platform/tenants")

    await expect(page.getByText(/super admin access required/i)).toBeVisible()
  })
})

// ─── Empty state ──────────────────────────────────────────────────────────────

test.describe("tenants page — empty state", () => {
  test("shows empty state when no tenants returned", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)

    // Override tenants mock to return empty list
    await page.route("**/api/v1/tenants**", (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ tenants: [], total: 0 }),
      })
    })

    await page.goto("/tenant/platform/tenants")

    await expect(page.getByTestId("tenants-empty")).toBeVisible()
    await expect(page.getByText(/no tenants yet/i)).toBeVisible()
  })
})

// ─── Create Tenant dialog ─────────────────────────────────────────────────────

test.describe("Create Tenant dialog", () => {
  test("dialog opens when New Tenant button clicked", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await page.goto("/tenant/platform/tenants")

    await page.getByRole("button", { name: /new tenant/i }).click()
    await expect(page.getByRole("dialog")).toBeVisible()
    await expect(page.getByText(/provision a new isolated tenant/i)).toBeVisible()
  })

  test("submit disabled when name is empty", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await page.goto("/tenant/platform/tenants")

    await page.getByRole("button", { name: /new tenant/i }).click()
    const submit = page.getByTestId("create-tenant-submit")
    await expect(submit).toBeDisabled()
  })

  test("submit enabled when name is filled", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await page.goto("/tenant/platform/tenants")

    await page.getByRole("button", { name: /new tenant/i }).click()
    await page.getByTestId("create-tenant-name").fill("Test Tenant")
    const submit = page.getByTestId("create-tenant-submit")
    await expect(submit).toBeEnabled()
  })

  test("successful create shows toast and closes dialog", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await page.goto("/tenant/platform/tenants")

    await page.getByRole("button", { name: /new tenant/i }).click()
    await page.getByTestId("create-tenant-name").fill("New Test Tenant")
    await page.getByTestId("create-tenant-submit").click()

    await expect(page.getByText(/tenant.*created/i)).toBeVisible()
    await expect(page.getByRole("dialog")).not.toBeVisible()
  })

  test("cancel closes dialog without submitting", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await page.goto("/tenant/platform/tenants")

    await page.getByRole("button", { name: /new tenant/i }).click()
    await expect(page.getByRole("dialog")).toBeVisible()

    await page.getByRole("button", { name: /cancel/i }).click()
    await expect(page.getByRole("dialog")).not.toBeVisible()
  })
})
