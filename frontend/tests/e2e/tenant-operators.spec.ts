/**
 * Tenant Operator Management — E2E tests.
 *
 * Covers the full /settings/tenants/[id] page which exercises:
 *   - POST /api/operator-mgmt        (create operator)
 *   - PUT  /api/operator-mgmt/:id/password  (reset password)
 *   - GET  /api/v1/operators         (list operators)
 *   - PUT  /api/v1/operators/:id     (edit / toggle active)
 *   - DELETE /api/v1/operators/:id   (remove operator)
 *
 * Also includes direct API security tests (no live backend needed).
 * Uses API mocks — no live backend required.
 */
import { test, expect } from "@playwright/test"
import {
  mockApi,
  mockAuthAsSuperAdmin,
  mockAuthAsAdmin,
  mockAuthAsOperator,
  mockAuthAsViewer,
} from "./helpers/api-mock"

// ─── Constants ────────────────────────────────────────────────────────────────

const TENANT_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
// WS-30a: was /settings/tenants/${TENANT_ID} — page moved to /tenant/platform/tenants/[id] in WS-30.
const TENANT_PAGE = `/tenant/platform/tenants/${TENANT_ID}`

const MOCK_OPERATORS = [
  {
    operator_id: "op-001",
    email: "alice@acme.com",
    full_name: "Alice Admin",
    role: "admin",
    is_active: true,
    tenant_id: TENANT_ID,
    created_at: "2024-01-01T00:00:00Z",
  },
  {
    operator_id: "op-002",
    email: "bob@acme.com",
    full_name: "Bob Operator",
    role: "operator",
    is_active: true,
    tenant_id: TENANT_ID,
    created_at: "2024-01-02T00:00:00Z",
  },
  {
    operator_id: "op-003",
    email: "carol@acme.com",
    full_name: "Carol Viewer",
    role: "viewer",
    is_active: false,
    tenant_id: TENANT_ID,
    created_at: "2024-01-03T00:00:00Z",
  },
]

const VALID_PASSWORD = "Secure@123"

// ─── Mock helpers ─────────────────────────────────────────────────────────────

/** Mock the tenant detail GET and the operators list GET. */
async function mockTenantAndOperators(
  page: import("@playwright/test").Page,
  operators = MOCK_OPERATORS,
) {
  // Single tenant detail — more specific, registered last so it takes priority
  await page.route(`**/api/v1/tenants/${TENANT_ID}**`, (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        tenant_id: TENANT_ID,
        name: "Acme Corp",
        tier: "pro",
        created_at: "2024-01-01T00:00:00Z",
      }),
    })
  })

  // Operators list (and individual GET / PUT / DELETE)
  await page.route("**/api/v1/operators**", (route) => {
    const method = route.request().method()
    const url = route.request().url()

    if (method === "GET" && !url.match(/\/operators\/[^/]+$/)) {
      // List
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ operators, total: operators.length }),
      })
    } else if (method === "PUT") {
      const op = operators.find((o) => url.includes(o.operator_id)) ?? operators[0]
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ ...op, is_active: !op.is_active }),
      })
    } else if (method === "DELETE") {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ deactivated: true, operator_id: "op-001" }),
      })
    } else {
      // Single GET
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(operators[0]),
      })
    }
  })
}

/** Mock POST /api/operator-mgmt to succeed. */
async function mockOperatorCreate(
  page: import("@playwright/test").Page,
  status = 201,
  body: object = {
    operator_id: "op-new",
    email: "new@acme.com",
    full_name: "New User",
    role: "operator",
    is_active: true,
    tenant_id: TENANT_ID,
    created_at: new Date().toISOString(),
  },
) {
  await page.route("**/api/operator-mgmt", (route) => {
    if (route.request().method() === "POST") {
      route.fulfill({
        status,
        contentType: "application/json",
        body: JSON.stringify(body),
      })
    } else {
      route.continue()
    }
  })
}

/** Mock PUT /api/operator-mgmt/:id/password. */
async function mockPasswordReset(
  page: import("@playwright/test").Page,
  status = 200,
  body: object = { ok: true },
) {
  await page.route("**/api/operator-mgmt/*/password", (route) => {
    if (route.request().method() === "PUT") {
      route.fulfill({
        status,
        contentType: "application/json",
        body: JSON.stringify(body),
      })
    } else {
      route.continue()
    }
  })
}

// ─── RBAC: access control ─────────────────────────────────────────────────────

test.describe("tenant detail page — RBAC", () => {
  test("superadmin sees full page with Add User button", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await mockTenantAndOperators(page)
    await page.goto(TENANT_PAGE)
    await page.waitForLoadState("networkidle")

    await expect(page.getByRole("button", { name: /add user/i })).toBeVisible()
    await expect(page.getByText(/super admin access required/i)).not.toBeVisible()
  })

  test("admin sees access-denied fallback", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await page.goto(TENANT_PAGE)
    await page.waitForLoadState("networkidle")

    await expect(page.getByText(/super admin access required/i)).toBeVisible()
    await expect(page.getByRole("button", { name: /add user/i })).not.toBeVisible()
  })

  test("operator sees access-denied fallback", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsOperator(page)
    await page.goto(TENANT_PAGE)
    await page.waitForLoadState("networkidle")

    await expect(page.getByText(/super admin access required/i)).toBeVisible()
  })

  test("viewer sees access-denied fallback", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsViewer(page)
    await page.goto(TENANT_PAGE)
    await page.waitForLoadState("networkidle")

    await expect(page.getByText(/super admin access required/i)).toBeVisible()
  })
})

// ─── Page load ────────────────────────────────────────────────────────────────

test.describe("tenant detail page — load", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await mockTenantAndOperators(page)
    await page.goto(TENANT_PAGE)
    await page.waitForLoadState("networkidle")
  })

  test("shows tenant name in heading", async ({ page }) => {
    await expect(page.getByRole("heading", { name: /acme corp/i })).toBeVisible()
  })

  test("shows tenant ID in monospace", async ({ page }) => {
    await expect(page.getByText(TENANT_ID)).toBeVisible()
  })

  test("shows stats: Total Users, Active, Inactive counts", async ({ page }) => {
    await expect(page.getByText("Total Users")).toBeVisible()
    // Use exact match to avoid "Active" also matching "Inactive" or "(inactive)"
    await expect(page.getByText("Active", { exact: true })).toBeVisible()
    await expect(page.getByText("Inactive", { exact: true })).toBeVisible()
    // 3 total, 2 active, 1 inactive — each stat card renders a tabular-nums paragraph
    const counts = page.locator(".tabular-nums")
    await expect(counts).toHaveCount(3)
  })

  test("renders all operator rows", async ({ page }) => {
    const rows = page.getByTestId("operator-row")
    await expect(rows).toHaveCount(3)
  })

  test("shows operator email and name in each row", async ({ page }) => {
    await expect(page.getByText("Alice Admin")).toBeVisible()
    await expect(page.getByText("alice@acme.com")).toBeVisible()
    await expect(page.getByText("Bob Operator")).toBeVisible()
    await expect(page.getByText("bob@acme.com")).toBeVisible()
  })

  test("shows role badges on operator rows", async ({ page }) => {
    await expect(page.getByText("admin").first()).toBeVisible()
    await expect(page.getByText("operator").first()).toBeVisible()
    await expect(page.getByText("viewer").first()).toBeVisible()
  })

  test("inactive operator row shows (inactive) label", async ({ page }) => {
    await expect(page.getByText("(inactive)")).toBeVisible()
  })

  test("no page errors on load", async ({ page }) => {
    const errors: string[] = []
    page.on("pageerror", (e) => errors.push(e.message))
    await page.reload()
    await page.waitForLoadState("networkidle")
    expect(errors.filter((e) => !e.includes("ResizeObserver"))).toHaveLength(0)
  })
})

// ─── Empty state ──────────────────────────────────────────────────────────────

test.describe("tenant detail page — empty state", () => {
  test("shows empty state when no operators exist", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await mockTenantAndOperators(page, [])
    await page.goto(TENANT_PAGE)
    await page.waitForLoadState("networkidle")

    await expect(page.getByTestId("operators-empty")).toBeVisible()
    await expect(page.getByText(/no users in this tenant yet/i)).toBeVisible()
  })
})

// ─── Add User dialog ──────────────────────────────────────────────────────────

test.describe("Add User dialog — open / close", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await mockTenantAndOperators(page)
    await mockOperatorCreate(page)
    await page.goto(TENANT_PAGE)
    await page.waitForLoadState("networkidle")
  })

  test("dialog opens when Add User is clicked", async ({ page }) => {
    await page.getByRole("button", { name: /add user/i }).click()
    await expect(page.getByRole("dialog")).toBeVisible()
    await expect(page.getByText(/add user to tenant/i)).toBeVisible()
  })

  test("Cancel closes dialog without submitting", async ({ page }) => {
    await page.getByRole("button", { name: /add user/i }).click()
    await expect(page.getByRole("dialog")).toBeVisible()
    await page.getByRole("button", { name: /cancel/i }).click()
    await expect(page.getByRole("dialog")).not.toBeVisible()
  })
})

test.describe("Add User dialog — form validation", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await mockTenantAndOperators(page)
    await mockOperatorCreate(page)
    await page.goto(TENANT_PAGE)
    await page.waitForLoadState("networkidle")
    await page.getByRole("button", { name: /add user/i }).click()
    // Wait for dialog to be fully open before each test asserts on its contents
    await expect(page.getByRole("dialog")).toBeVisible()
  })

  test("submit button disabled when all fields empty", async ({ page }) => {
    await expect(page.getByTestId("add-user-submit")).toBeDisabled()
  })

  test("submit disabled when password does not meet policy", async ({ page }) => {
    await page.getByTestId("add-user-email").fill("test@acme.com")
    await page.getByTestId("add-user-name").fill("Test User")
    await page.getByTestId("add-user-password").fill("short")
    await expect(page.getByTestId("add-user-submit")).toBeDisabled()
  })

  test("password policy hints shown when typing password", async ({ page }) => {
    await page.getByTestId("add-user-password").fill("abc")
    await expect(page.getByText("8+ characters")).toBeVisible()
    await expect(page.getByText("Uppercase letter")).toBeVisible()
  })

  test("submit disabled when email is empty but rest filled", async ({ page }) => {
    await page.getByTestId("add-user-name").fill("Test User")
    await page.getByTestId("add-user-password").fill(VALID_PASSWORD)
    await expect(page.getByTestId("add-user-submit")).toBeDisabled()
  })

  test("submit disabled when name is empty but rest filled", async ({ page }) => {
    await page.getByTestId("add-user-email").fill("test@acme.com")
    await page.getByTestId("add-user-password").fill(VALID_PASSWORD)
    await expect(page.getByTestId("add-user-submit")).toBeDisabled()
  })

  test("submit enabled when all fields are valid", async ({ page }) => {
    await page.getByTestId("add-user-email").fill("test@acme.com")
    await page.getByTestId("add-user-name").fill("Test User")
    await page.getByTestId("add-user-password").fill(VALID_PASSWORD)
    await expect(page.getByTestId("add-user-submit")).toBeEnabled()
  })

  test("all password policy checks green when policy met", async ({ page }) => {
    await page.getByTestId("add-user-password").fill(VALID_PASSWORD)
    // All 5 rules should show ✓
    const checks = page.locator("p.text-green-400")
    await expect(checks).toHaveCount(5)
  })
})

test.describe("Add User dialog — successful create", () => {
  test("closes dialog and shows success toast after create", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await mockTenantAndOperators(page)
    await mockOperatorCreate(page)
    await page.goto(TENANT_PAGE)
    await page.waitForLoadState("networkidle")

    await page.getByRole("button", { name: /add user/i }).click()
    await page.getByTestId("add-user-email").fill("new@acme.com")
    await page.getByTestId("add-user-name").fill("New User")
    await page.getByTestId("add-user-password").fill(VALID_PASSWORD)
    await page.getByTestId("add-user-submit").click()

    // Dialog closes
    await expect(page.getByRole("dialog")).not.toBeVisible({ timeout: 5000 })
    // Toast appears
    await expect(page.getByText(/added to tenant/i)).toBeVisible()
  })

  test("shows error toast on duplicate email (409)", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await mockTenantAndOperators(page)
    await mockOperatorCreate(page, 409, { error: "A user with this email already exists" })
    await page.goto(TENANT_PAGE)
    await page.waitForLoadState("networkidle")

    await page.getByRole("button", { name: /add user/i }).click()
    await page.getByTestId("add-user-email").fill("alice@acme.com")
    await page.getByTestId("add-user-name").fill("Alice Duplicate")
    await page.getByTestId("add-user-password").fill(VALID_PASSWORD)
    await page.getByTestId("add-user-submit").click()

    await expect(page.getByText(/already exists/i)).toBeVisible()
  })

  test("form fields reset after successful create", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await mockTenantAndOperators(page)
    await mockOperatorCreate(page)
    await page.goto(TENANT_PAGE)
    await page.waitForLoadState("networkidle")

    await page.getByRole("button", { name: /add user/i }).click()
    await page.getByTestId("add-user-email").fill("new@acme.com")
    await page.getByTestId("add-user-name").fill("New User")
    await page.getByTestId("add-user-password").fill(VALID_PASSWORD)
    await page.getByTestId("add-user-submit").click()

    await expect(page.getByRole("dialog")).not.toBeVisible({ timeout: 5000 })

    // Reopen and verify fields are cleared
    await page.getByRole("button", { name: /add user/i }).click()
    await expect(page.getByTestId("add-user-email")).toHaveValue("")
    await expect(page.getByTestId("add-user-name")).toHaveValue("")
    await expect(page.getByTestId("add-user-password")).toHaveValue("")
  })
})

// ─── Edit User dialog ─────────────────────────────────────────────────────────

test.describe("Edit User dialog", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await mockTenantAndOperators(page)
    await page.goto(TENANT_PAGE)
    await page.waitForLoadState("networkidle")
  })

  test("edit pencil buttons are visible for each operator row", async ({ page }) => {
    // Each operator row has a pencil (edit) button
    const pencilBtns = page.getByRole("button", { name: /edit user/i })
    await expect(pencilBtns).toHaveCount(3)
  })

  test("edit dialog opens with current name pre-filled", async ({ page }) => {
    await page.getByRole("button", { name: /edit user/i }).first().click()
    await expect(page.getByRole("dialog")).toBeVisible()
    await expect(page.getByLabel("Full Name")).toHaveValue("Alice Admin")
  })

  test("Save Changes disabled when nothing changed", async ({ page }) => {
    await page.getByRole("button", { name: /edit user/i }).first().click()
    const saveBtn = page.getByRole("button", { name: /save changes/i })
    await expect(saveBtn).toBeDisabled()
  })

  test("Save Changes enabled after modifying name", async ({ page }) => {
    await page.getByRole("button", { name: /edit user/i }).first().click()
    await page.getByLabel("Full Name").fill("Alice Updated")
    const saveBtn = page.getByRole("button", { name: /save changes/i })
    await expect(saveBtn).toBeEnabled()
  })

  test("cancel closes edit dialog", async ({ page }) => {
    await page.getByRole("button", { name: /edit user/i }).first().click()
    await expect(page.getByRole("dialog")).toBeVisible()
    await page.getByRole("button", { name: /cancel/i }).click()
    await expect(page.getByRole("dialog")).not.toBeVisible()
  })

  test("successful edit shows success toast", async ({ page }) => {
    await page.getByRole("button", { name: /edit user/i }).first().click()
    await page.getByLabel("Full Name").fill("Alice Updated")
    await page.getByRole("button", { name: /save changes/i }).click()

    await expect(page.getByText(/user updated/i)).toBeVisible()
    await expect(page.getByRole("dialog")).not.toBeVisible({ timeout: 5000 })
  })
})

// ─── Reset Password dialog ────────────────────────────────────────────────────

test.describe("Reset Password dialog", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await mockTenantAndOperators(page)
    await mockPasswordReset(page)
    await page.goto(TENANT_PAGE)
    await page.waitForLoadState("networkidle")
  })

  test("reset password buttons visible for each operator row", async ({ page }) => {
    const keyBtns = page.getByRole("button", { name: /reset password/i })
    await expect(keyBtns).toHaveCount(3)
  })

  test("reset dialog opens with empty password field", async ({ page }) => {
    await page.getByRole("button", { name: /reset password/i }).first().click()
    await expect(page.getByRole("dialog")).toBeVisible()
    await expect(page.getByText(/set a new password/i)).toBeVisible()
    await expect(page.getByLabel(/new password/i)).toHaveValue("")
  })

  test("Reset Password button disabled when password doesn't meet policy", async ({ page }) => {
    await page.getByRole("button", { name: /reset password/i }).first().click()
    await page.getByLabel(/new password/i).fill("weak")
    const resetBtn = page.getByRole("button", { name: /^reset password$/i })
    await expect(resetBtn).toBeDisabled()
  })

  test("Reset Password button enabled when policy met", async ({ page }) => {
    await page.getByRole("button", { name: /reset password/i }).first().click()
    await page.getByLabel(/new password/i).fill(VALID_PASSWORD)
    const resetBtn = page.getByRole("button", { name: /^reset password$/i })
    await expect(resetBtn).toBeEnabled()
  })

  test("successful reset shows toast and closes dialog", async ({ page }) => {
    await page.getByRole("button", { name: /reset password/i }).first().click()
    await page.getByLabel(/new password/i).fill(VALID_PASSWORD)
    await page.getByRole("button", { name: /^reset password$/i }).click()

    await expect(page.getByText(/password reset successfully/i)).toBeVisible()
    await expect(page.getByRole("dialog")).not.toBeVisible({ timeout: 5000 })
  })

  test("cancel closes the reset dialog", async ({ page }) => {
    await page.getByRole("button", { name: /reset password/i }).first().click()
    await expect(page.getByRole("dialog")).toBeVisible()
    await page.getByRole("button", { name: /cancel/i }).click()
    await expect(page.getByRole("dialog")).not.toBeVisible()
  })

  test("password field cleared after successful reset", async ({ page }) => {
    await page.getByRole("button", { name: /reset password/i }).first().click()
    await page.getByLabel(/new password/i).fill(VALID_PASSWORD)
    await page.getByRole("button", { name: /^reset password$/i }).click()
    await expect(page.getByRole("dialog")).not.toBeVisible({ timeout: 5000 })

    // Reopen — field should be empty
    await page.getByRole("button", { name: /reset password/i }).first().click()
    await expect(page.getByLabel(/new password/i)).toHaveValue("")
  })
})

// ─── Remove User (delete) ─────────────────────────────────────────────────────

test.describe("Remove User dialog", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await mockTenantAndOperators(page)
    await page.goto(TENANT_PAGE)
    await page.waitForLoadState("networkidle")
  })

  test("remove buttons visible for each operator row", async ({ page }) => {
    const removeBtns = page.getByRole("button", { name: /remove user/i })
    await expect(removeBtns).toHaveCount(3)
  })

  test("confirmation dialog appears when Remove User clicked", async ({ page }) => {
    await page.getByRole("button", { name: /remove user/i }).first().click()
    await expect(page.getByRole("alertdialog")).toBeVisible()
    await expect(page.getByText(/deactivate.*lose access/i)).toBeVisible()
  })

  test("cancel closes confirmation dialog", async ({ page }) => {
    await page.getByRole("button", { name: /remove user/i }).first().click()
    await expect(page.getByRole("alertdialog")).toBeVisible()
    await page.getByRole("button", { name: /cancel/i }).click()
    await expect(page.getByRole("alertdialog")).not.toBeVisible()
  })

  test("confirming remove shows success toast", async ({ page }) => {
    await page.getByRole("button", { name: /remove user/i }).first().click()
    await page.getByRole("button", { name: /^remove user$/i }).click()

    await expect(page.getByText(/removed/i)).toBeVisible()
  })
})

// ─── Toggle active state ──────────────────────────────────────────────────────

test.describe("Toggle active / deactivate operator", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await mockTenantAndOperators(page)
    await page.goto(TENANT_PAGE)
    await page.waitForLoadState("networkidle")
  })

  test("deactivate buttons visible for active operators", async ({ page }) => {
    // sr-only text is "Deactivate" (title="Deactivate user" is tooltip, not accessible name)
    const deactivateBtns = page.getByRole("button", { name: /^deactivate$/i })
    await expect(deactivateBtns).toHaveCount(2) // 2 active operators
  })

  test("reactivate button visible for inactive operator", async ({ page }) => {
    const reactivateBtns = page.getByRole("button", { name: /^reactivate$/i })
    await expect(reactivateBtns).toHaveCount(1) // 1 inactive operator
  })

  test("clicking deactivate shows success toast", async ({ page }) => {
    await page.getByRole("button", { name: /^deactivate$/i }).first().click()
    await expect(page.getByText(/deactivated/i)).toBeVisible()
  })
})

// ─── Back navigation ──────────────────────────────────────────────────────────

test.describe("navigation", () => {
  test("back arrow navigates to /tenant/platform/tenants", async ({ page }) => {
    // WS-30a: previously asserted /settings/tenants$. WS-30 moved the parent
    // tenant list to /tenant/platform/tenants. The back arrow target is owned
    // by the detail-page component, which routes to the new parent path.
    await mockApi(page)
    await mockAuthAsSuperAdmin(page)
    await mockTenantAndOperators(page)
    await page.goto(TENANT_PAGE)
    await page.waitForLoadState("networkidle")

    await page.locator("button:has(.lucide-arrow-left)").click()
    await expect(page).toHaveURL(/\/tenant\/platform\/tenants$/)
  })
})

// ─── API security: POST /api/operator-mgmt ────────────────────────────────────

test.describe("POST /api/operator-mgmt — security", () => {
  test("returns 401 with no session cookie", async ({ playwright }) => {
    const ctx = await playwright.request.newContext({
      baseURL: "http://localhost:3000",
      storageState: { cookies: [], origins: [] },
    })
    try {
      const res = await ctx.post("/api/operator-mgmt", {
        data: {
          email: "hacker@evil.com",
          full_name: "Hacker",
          password: "password123",
          role: "admin",
        },
      })
      // No valid session → 401 from route handler (or 307 redirect from proxy)
      expect([401, 307, 302]).toContain(res.status())
    } finally {
      await ctx.dispose()
    }
  })
})

// ─── API security: PUT /api/operator-mgmt/:id/password ───────────────────────

test.describe("PUT /api/operator-mgmt/:id/password — security", () => {
  test("returns 401 with no session cookie", async ({ playwright }) => {
    const ctx = await playwright.request.newContext({
      baseURL: "http://localhost:3000",
      storageState: { cookies: [], origins: [] },
    })
    try {
      const res = await ctx.put("/api/operator-mgmt/op-001/password", {
        data: { new_password: "NewSecure@123" },
      })
      expect([401, 307, 302]).toContain(res.status())
    } finally {
      await ctx.dispose()
    }
  })
})
