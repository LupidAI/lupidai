/**
 * Dashboard Users page — comprehensive E2E tests.
 *
 * Covers every interactive feature of the table-based user management UI:
 *  1. Page load — heading, no JS errors, stats strip, role reference table
 *  2. User table — active users shown, "you" badge, role badges, status dots
 *  3. Inactive users — only visible under "Inactive" tab
 *  4. Last-login — "Never" for users without a last_login date
 *  5. Tab filtering — All / Admin / Operator / Viewer / Inactive with live counts
 *  6. Search — filters by name/email; empty state when no match
 *  7. Add User dialog — open, form validation, pw strength bar, toggle, cancel, submit
 *  8. Row actions dropdown — hover reveals trigger; Edit Role / Password / Deactivate items
 *  9. Edit Role dialog — open, role selection, save disabled on same role, cancel, submit
 * 10. Reset Password dialog (admin resets other user) — open, strength bar, match error, submit
 * 11. Change Password dialog (self) — requires current password field
 * 12. Deactivate dialog — open, cancel, confirm
 * 13. Reactivate — inactive user row shows "Reactivate" in dropdown
 * 14. RBAC — operator & viewer see "Admin role required", no Add User button
 * 15. API auth — GET /api/auth/users returns 401 without session
 *
 * All tests use API mocks — no live backend required.
 */
import { test, expect } from "@playwright/test"
import { mockApi, mockAuthAsAdmin, mockAuthAsOperator, mockAuthAsViewer } from "./helpers/api-mock"

// ─── Mock data ────────────────────────────────────────────────────────────────

const ADMIN_USER = {
  user_id: "usr_admin",
  email: "admin@agentum.local",
  full_name: "Default Admin",
  role: "admin",
  is_active: true,
  last_login: "2024-06-01T10:00:00.000Z",
  created_at: "2024-01-01T00:00:00.000Z",
}

const OPERATOR_USER = {
  user_id: "usr_operator",
  email: "operator@agentum.local",
  full_name: "Test Operator",
  role: "operator",
  is_active: true,
  last_login: undefined,
  created_at: "2024-02-01T00:00:00.000Z",
}

const VIEWER_USER = {
  user_id: "usr_viewer",
  email: "viewer@agentum.local",
  full_name: "Test Viewer",
  role: "viewer",
  is_active: false,
  last_login: undefined,
  created_at: "2024-03-01T00:00:00.000Z",
}

const MOCK_USERS = [ADMIN_USER, OPERATOR_USER, VIEWER_USER]

// ─── Mock setup helpers ───────────────────────────────────────────────────────

async function mockUsersApi(
  page: import("@playwright/test").Page,
  users = MOCK_USERS,
) {
  // Password endpoint — more specific, must be registered first
  await page.route("**/api/auth/users/*/password**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ success: true }),
    })
  })

  await page.route("**/api/auth/users**", (route) => {
    const method = route.request().method()
    const url = route.request().url()

    // PUT /api/auth/users/:id  — update role / active status
    if (url.match(/\/api\/auth\/users\/[^/]+$/) && method === "PUT") {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ user: { ...OPERATOR_USER, role: "admin" } }),
      })
    // POST /api/auth/users — create user
    } else if (method === "POST") {
      route.fulfill({
        status: 201,
        contentType: "application/json",
        body: JSON.stringify({
          user: {
            user_id: "usr_new",
            email: "new@example.com",
            full_name: "New User",
            role: "viewer",
            is_active: true,
            created_at: new Date().toISOString(),
          },
        }),
      })
    // GET /api/auth/users — list
    } else {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ users }),
      })
    }
  })
}

/** Open the actions dropdown for a given row by hovering then clicking the trigger. */
async function openRowDropdown(
  page: import("@playwright/test").Page,
  rowTestId: string,
) {
  const row = page.locator(`[data-testid="${rowTestId}"]`)
  await row.hover()
  const trigger = row.locator('[data-testid="row-actions-trigger"]')
  await trigger.click({ force: true })
}

// ─── 1. Basic page load ───────────────────────────────────────────────────────

test.describe("1 · page load", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockUsersApi(page)
  })

  test("renders 'User Management' heading with no JS errors", async ({ page }) => {
    const errors: string[] = []
    page.on("pageerror", e => errors.push(e.message))

    await page.goto("/settings/users")
    await page.waitForLoadState("networkidle")

    await expect(page.getByRole("heading", { name: "User Management" })).toBeVisible()
    const fatal = errors.filter(e => !e.includes("ResizeObserver") && !e.includes("hydrat"))
    expect(fatal, `JS errors: ${fatal.join(", ")}`).toHaveLength(0)
  })

  test("shows stats strip with four metric cards", async ({ page }) => {
    await page.goto("/settings/users")
    await page.waitForLoadState("networkidle")

    // Scope to stats strip to avoid matching tab labels or table status cells
    const strip = page.locator('[data-testid="stats-strip"]')
    await expect(strip.getByText("Total users")).toBeVisible()
    await expect(strip.getByText("Active", { exact: true })).toBeVisible()
    await expect(strip.getByText("Admins", { exact: true })).toBeVisible()
    await expect(strip.getByText("Operators", { exact: true })).toBeVisible()
  })

  test("role permissions reference table is visible", async ({ page }) => {
    await page.goto("/settings/users")
    await page.waitForLoadState("networkidle")

    await expect(page.getByText("Role Permissions")).toBeVisible()
    // All four role rows render — use exact label text from ROLE_CONFIG
    for (const role of ["Admin", "Operator", "Viewer", "Superadmin"]) {
      await expect(page.getByText(role).first()).toBeVisible()
    }
  })
})

// ─── 2. User table content ────────────────────────────────────────────────────

test.describe("2 · user table content", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockUsersApi(page)
    await page.goto("/settings/users")
    await page.waitForLoadState("networkidle")
  })

  test("active users appear in table with name and email", async ({ page }) => {
    // Scope to table rows to avoid matching the sidebar user-profile widget
    await expect(page.locator('[data-testid="user-row-usr_admin"]').getByText("Default Admin")).toBeVisible()
    await expect(page.locator('[data-testid="user-row-usr_admin"]').getByText("admin@agentum.local")).toBeVisible()
    await expect(page.locator('[data-testid="user-row-usr_operator"]').getByText("Test Operator")).toBeVisible()
    await expect(page.locator('[data-testid="user-row-usr_operator"]').getByText("operator@agentum.local")).toBeVisible()
  })

  test("'you' badge shown on current user's row", async ({ page }) => {
    const adminRow = page.locator('[data-testid="user-row-usr_admin"]')
    await expect(adminRow.getByText("you")).toBeVisible()
  })

  test("inactive user not shown in All tab by default", async ({ page }) => {
    // Test Viewer is inactive — should not appear in All tab
    await expect(page.getByText("Test Viewer")).not.toBeVisible()
  })

  test("role badges render for each user", async ({ page }) => {
    const adminRow = page.locator('[data-testid="user-row-usr_admin"]')
    const operatorRow = page.locator('[data-testid="user-row-usr_operator"]')
    // Exact match to target the badge span, not partial text in name/email
    await expect(adminRow.getByText("Admin", { exact: true })).toBeVisible()
    await expect(operatorRow.getByText("Operator", { exact: true })).toBeVisible()
  })

  test("active status dot shows 'Active' text", async ({ page }) => {
    const adminRow = page.locator('[data-testid="user-row-usr_admin"]')
    await expect(adminRow.getByText("Active")).toBeVisible()
  })

  test("'Never' shown for user without last_login", async ({ page }) => {
    // Test Operator has no last_login — should show italic "Never"
    const operatorRow = page.locator('[data-testid="user-row-usr_operator"]')
    await expect(operatorRow.getByText("Never")).toBeVisible()
  })

  test("user with last_login shows relative time (not 'Never')", async ({ page }) => {
    // Admin has a last_login date — should show relative time, not "Never"
    const adminRow = page.locator('[data-testid="user-row-usr_admin"]')
    await expect(adminRow.getByText("Never")).not.toBeVisible()
  })

  test("showing N of N users footer renders", async ({ page }) => {
    await expect(page.getByText(/Showing \d+ of \d+ users/)).toBeVisible()
  })
})

// ─── 3. Tab filtering ─────────────────────────────────────────────────────────

test.describe("3 · tab filtering", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockUsersApi(page)
    await page.goto("/settings/users")
    await page.waitForLoadState("networkidle")
  })

  test("Inactive tab reveals inactive user", async ({ page }) => {
    await page.getByRole("tab", { name: /inactive/i }).click()
    await expect(page.getByText("Test Viewer")).toBeVisible()
    await expect(page.getByText("viewer@agentum.local")).toBeVisible()
  })

  test("Admin tab shows only admin users", async ({ page }) => {
    await page.getByRole("tab", { name: /^admin/i }).click()
    // Scope to table to avoid matching sidebar user profile
    const table = page.locator("table")
    await expect(table.getByText("Default Admin")).toBeVisible()
    await expect(table.getByText("Test Operator")).not.toBeVisible()
  })

  test("Operator tab shows only operator users", async ({ page }) => {
    await page.getByRole("tab", { name: /^operator/i }).click()
    const table = page.locator("table")
    await expect(table.getByText("Test Operator")).toBeVisible()
    await expect(table.getByText("Default Admin")).not.toBeVisible()
  })

  test("Viewer tab shows no active viewer (viewer is inactive)", async ({ page }) => {
    await page.getByRole("tab", { name: /^viewer/i }).click()
    // Test Viewer is inactive so it should not appear in the Viewer (active) tab
    await expect(page.getByText("Test Viewer")).not.toBeVisible()
    // Empty state should be visible
    await expect(page.getByText("No users in this category")).toBeVisible()
  })

  test("Inactive tab shows 'Inactive' status for inactive user", async ({ page }) => {
    await page.getByRole("tab", { name: /inactive/i }).click()
    const viewerRow = page.locator('[data-testid="user-row-usr_viewer"]')
    await expect(viewerRow.getByText("Inactive")).toBeVisible()
  })
})

// ─── 4. Search ────────────────────────────────────────────────────────────────

test.describe("4 · search", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockUsersApi(page)
    await page.goto("/settings/users")
    await page.waitForLoadState("networkidle")
  })

  test("search by name filters results", async ({ page }) => {
    await page.locator('[data-testid="user-search"]').fill("operator")
    const table = page.locator("table")
    await expect(table.getByText("Test Operator")).toBeVisible()
    // Default Admin should be absent from table (sidebar still shows it — scope to table)
    await expect(table.getByText("Default Admin")).not.toBeVisible()
  })

  test("search by email filters results", async ({ page }) => {
    await page.locator('[data-testid="user-search"]').fill("admin@agentum")
    const table = page.locator("table")
    await expect(table.getByText("Default Admin")).toBeVisible()
    await expect(table.getByText("Test Operator")).not.toBeVisible()
  })

  test("empty search shows 'No users matching' state", async ({ page }) => {
    await page.locator('[data-testid="user-search"]').fill("zzznobodymatch")
    await expect(page.getByText(/No users matching/)).toBeVisible()
  })

  test("clearing search restores full list", async ({ page }) => {
    const searchInput = page.locator('[data-testid="user-search"]')
    const table = page.locator("table")
    await searchInput.fill("operator")
    await expect(table.getByText("Default Admin")).not.toBeVisible()
    await searchInput.clear()
    await expect(table.getByText("Default Admin")).toBeVisible()
  })
})

// ─── 5. Add User dialog ───────────────────────────────────────────────────────

test.describe("5 · Add User dialog", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockUsersApi(page)
    await page.goto("/settings/users")
    await page.waitForLoadState("networkidle")
  })

  test("Add User button is visible for admin", async ({ page }) => {
    await expect(page.locator('[data-testid="add-user-btn"]')).toBeVisible()
  })

  test("clicking Add User opens dialog with correct title", async ({ page }) => {
    await page.locator('[data-testid="add-user-btn"]').click()
    await expect(page.getByText("Add Dashboard User")).toBeVisible()
  })

  test("submit button is disabled when fields are empty", async ({ page }) => {
    await page.locator('[data-testid="add-user-btn"]').click()
    await expect(page.locator('[data-testid="invite-submit-btn"]')).toBeDisabled()
  })

  test("submit disabled with weak password", async ({ page }) => {
    await page.locator('[data-testid="add-user-btn"]').click()
    await page.getByLabel("Full Name").fill("New Person")
    await page.getByLabel("Email Address").fill("new@example.com")
    await page.locator("#inv-pw").fill("weak")
    await expect(page.locator('[data-testid="invite-submit-btn"]')).toBeDisabled()
  })

  test("password strength bar appears when typing password", async ({ page }) => {
    await page.locator('[data-testid="add-user-btn"]').click()
    await page.locator("#inv-pw").fill("Pass1!")
    // "Pass1!" passes 4/5 rules (missing length≥8) → "Good" label
    // Use an OR locator to accept any valid strength label
    await expect(
      page.getByText("Very weak")
        .or(page.getByText("Weak"))
        .or(page.getByText("Fair"))
        .or(page.getByText("Good"))
        .or(page.getByText("Strong"))
        .first()
    ).toBeVisible()
  })

  test("password policy rules show green/gray indicators", async ({ page }) => {
    await page.locator('[data-testid="add-user-btn"]').click()
    await page.locator("#inv-pw").fill("a")
    await expect(page.getByText("8+ characters")).toBeVisible()
    await expect(page.getByText("Uppercase letter")).toBeVisible()
  })

  test("show/hide password toggle works", async ({ page }) => {
    await page.locator('[data-testid="add-user-btn"]').click()
    const pwInput = page.locator("#inv-pw")
    await expect(pwInput).toHaveAttribute("type", "password")
    await page.getByRole("button", { name: /show password/i }).click()
    await expect(pwInput).toHaveAttribute("type", "text")
    await page.getByRole("button", { name: /hide password/i }).click()
    await expect(pwInput).toHaveAttribute("type", "password")
  })

  test("role card picker shows admin, operator, viewer options", async ({ page }) => {
    await page.locator('[data-testid="add-user-btn"]').click()
    await expect(page.getByText("admin").first()).toBeVisible()
    await expect(page.getByText("operator").first()).toBeVisible()
    await expect(page.getByText("viewer").first()).toBeVisible()
  })

  test("Cancel button closes dialog", async ({ page }) => {
    await page.locator('[data-testid="add-user-btn"]').click()
    await expect(page.getByText("Add Dashboard User")).toBeVisible()
    await page.getByRole("button", { name: /cancel/i }).click()
    await expect(page.getByText("Add Dashboard User")).not.toBeVisible()
  })

  test("submit enabled and calls POST when form is fully valid", async ({ page }) => {
    let postBody: string | null = null
    await page.route("**/api/auth/users", async (route) => {
      if (route.request().method() === "POST") {
        postBody = route.request().postData()
        await route.fulfill({
          status: 201,
          contentType: "application/json",
          body: JSON.stringify({ user: { user_id: "usr_new", email: "jane@example.com", full_name: "Jane Smith", role: "viewer", is_active: true, created_at: new Date().toISOString() } }),
        })
      } else {
        await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ users: MOCK_USERS }) })
      }
    })

    await page.locator('[data-testid="add-user-btn"]').click()
    await page.getByLabel("Full Name").fill("Jane Smith")
    await page.getByLabel("Email Address").fill("jane@example.com")
    await page.locator("#inv-pw").fill("SecurePass1!")

    const submitBtn = page.locator('[data-testid="invite-submit-btn"]')
    await expect(submitBtn).toBeEnabled()
    await submitBtn.click()

    // Dialog should close on success
    await expect(page.getByText("Add Dashboard User")).not.toBeVisible({ timeout: 5000 })
    expect(postBody).toBeTruthy()
    const body = JSON.parse(postBody!)
    expect(body.full_name).toBe("Jane Smith")
    expect(body.email).toBe("jane@example.com")
  })

  test("dialog resets form on close and reopen", async ({ page }) => {
    await page.locator('[data-testid="add-user-btn"]').click()
    await page.getByLabel("Full Name").fill("Some Name")
    await page.getByRole("button", { name: /cancel/i }).click()

    // Wait for the dialog to fully close before reopening
    await expect(page.locator('[data-testid="invite-dialog"]')).not.toBeVisible()

    // Reopen — form should be empty
    await page.locator('[data-testid="add-user-btn"]').click()
    await expect(page.getByLabel("Full Name")).toHaveValue("")
  })
})

// ─── 6. Row actions dropdown ──────────────────────────────────────────────────

test.describe("6 · row actions dropdown", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockUsersApi(page)
    await page.goto("/settings/users")
    await page.waitForLoadState("networkidle")
  })

  test("hovering a non-self row reveals the actions trigger", async ({ page }) => {
    const row = page.locator('[data-testid="user-row-usr_operator"]')
    await row.hover()
    const trigger = row.locator('[data-testid="row-actions-trigger"]')
    await expect(trigger).toBeVisible()
  })

  test("dropdown for non-self user shows Edit Role, Reset Password, Deactivate", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_operator")
    await expect(page.getByRole("menuitem", { name: /edit role/i })).toBeVisible()
    await expect(page.getByRole("menuitem", { name: /reset password/i })).toBeVisible()
    await expect(page.getByRole("menuitem", { name: /deactivate/i })).toBeVisible()
  })

  test("dropdown for self (admin row) does NOT show Edit Role", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_admin")
    // Edit Role hidden for self
    await expect(page.getByRole("menuitem", { name: /edit role/i })).not.toBeVisible()
    // Change Password still visible
    await expect(page.getByRole("menuitem", { name: /change password/i })).toBeVisible()
  })

  test("self row shows key-icon button for password change on hover", async ({ page }) => {
    const adminRow = page.locator('[data-testid="user-row-usr_admin"]')
    await adminRow.hover()
    // The key icon button (sr-only label: "Change password")
    const keyBtn = adminRow.getByRole("button", { name: /change password/i })
    await expect(keyBtn).toBeVisible()
  })
})

// ─── 7. Edit Role dialog ──────────────────────────────────────────────────────

test.describe("7 · Edit Role dialog", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockUsersApi(page)
    await page.goto("/settings/users")
    await page.waitForLoadState("networkidle")
  })

  test("Edit Role menu item opens Change Role dialog", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_operator")
    await page.getByRole("menuitem", { name: /edit role/i }).click()
    await expect(page.locator('[data-testid="edit-role-dialog"]')).toBeVisible()
    await expect(page.getByText("Change Role")).toBeVisible()
  })

  test("dialog shows user's name in description", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_operator")
    await page.getByRole("menuitem", { name: /edit role/i }).click()
    // Scope to dialog to avoid matching the table row that stays in the background
    await expect(page.locator('[data-testid="edit-role-dialog"]').getByText("Test Operator")).toBeVisible()
  })

  test("Save Changes is disabled when same role is selected", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_operator")
    await page.getByRole("menuitem", { name: /edit role/i }).click()
    // Default selection matches current role (operator) — Save should be disabled
    await expect(page.locator('[data-testid="edit-role-save-btn"]')).toBeDisabled()
  })

  test("Save Changes enables when a different role is selected", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_operator")
    await page.getByRole("menuitem", { name: /edit role/i }).click()
    // Click "admin" role option
    await page.getByRole("button", { name: /^admin/i }).first().click()
    await expect(page.locator('[data-testid="edit-role-save-btn"]')).toBeEnabled()
  })

  test("Cancel closes the dialog", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_operator")
    await page.getByRole("menuitem", { name: /edit role/i }).click()
    await expect(page.locator('[data-testid="edit-role-dialog"]')).toBeVisible()
    await page.getByRole("button", { name: /cancel/i }).click()
    await expect(page.locator('[data-testid="edit-role-dialog"]')).not.toBeVisible()
  })

  test("Save Changes calls PUT /api/auth/users/:id with new role", async ({ page }) => {
    let putUrl = ""
    let putBody: string | null = null
    await page.route("**/api/auth/users/usr_operator", async (route) => {
      if (route.request().method() === "PUT") {
        putUrl = route.request().url()
        putBody = route.request().postData()
        await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ user: { ...OPERATOR_USER, role: "admin" } }) })
      }
    })

    await openRowDropdown(page, "user-row-usr_operator")
    await page.getByRole("menuitem", { name: /edit role/i }).click()
    await page.getByRole("button", { name: /^admin/i }).first().click()
    await page.locator('[data-testid="edit-role-save-btn"]').click()

    await expect(page.locator('[data-testid="edit-role-dialog"]')).not.toBeVisible({ timeout: 5000 })
    expect(putUrl).toContain("/api/auth/users/usr_operator")
    expect(JSON.parse(putBody!).role).toBe("admin")
  })
})

// ─── 8. Reset Password dialog (admin resets another user) ────────────────────

test.describe("8 · Reset Password dialog (non-self)", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockUsersApi(page)
    await page.goto("/settings/users")
    await page.waitForLoadState("networkidle")
  })

  test("Reset Password menu item opens dialog with correct title", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_operator")
    await page.getByRole("menuitem", { name: /reset password/i }).click()
    // Check dialog is open and title is correct — scope to dialog to avoid matching the menu item
    await expect(page.locator('[data-testid="change-pw-dialog"]')).toBeVisible()
    await expect(page.locator('[data-testid="change-pw-dialog"]').getByRole("heading", { name: "Reset Password" })).toBeVisible()
  })

  test("dialog does NOT show 'Current Password' field for non-self", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_operator")
    await page.getByRole("menuitem", { name: /reset password/i }).click()
    await expect(page.getByLabel(/current password/i)).not.toBeVisible()
  })

  test("submit disabled when new password doesn't meet policy", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_operator")
    await page.getByRole("menuitem", { name: /reset password/i }).click()
    await page.locator("#chpw-new").fill("weak")
    await page.locator("#chpw-confirm").fill("weak")
    await expect(page.locator('[data-testid="change-pw-submit-btn"]')).toBeDisabled()
  })

  test("password mismatch error shows when confirm differs", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_operator")
    await page.getByRole("menuitem", { name: /reset password/i }).click()
    await page.locator("#chpw-new").fill("StrongPass1!")
    await page.locator("#chpw-confirm").fill("DifferentPass!")
    await expect(page.getByText("Passwords don't match")).toBeVisible()
  })

  test("'Passwords match' confirmation appears on matching passwords", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_operator")
    await page.getByRole("menuitem", { name: /reset password/i }).click()
    await page.locator("#chpw-new").fill("StrongPass1!")
    await page.locator("#chpw-confirm").fill("StrongPass1!")
    await expect(page.getByText("Passwords match")).toBeVisible()
  })

  test("submit enabled and calls PUT /api/auth/users/:id/password", async ({ page }) => {
    let pwUrl = ""
    await page.route("**/api/auth/users/usr_operator/password**", async (route) => {
      pwUrl = route.request().url()
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ success: true }) })
    })

    await openRowDropdown(page, "user-row-usr_operator")
    await page.getByRole("menuitem", { name: /reset password/i }).click()
    await page.locator("#chpw-new").fill("StrongPass1!")
    await page.locator("#chpw-confirm").fill("StrongPass1!")

    await expect(page.locator('[data-testid="change-pw-submit-btn"]')).toBeEnabled()
    await page.locator('[data-testid="change-pw-submit-btn"]').click()
    await expect(page.locator('[data-testid="change-pw-dialog"]')).not.toBeVisible({ timeout: 5000 })
    expect(pwUrl).toContain("/api/auth/users/usr_operator/password")
  })

  test("Cancel closes the dialog and resets fields", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_operator")
    await page.getByRole("menuitem", { name: /reset password/i }).click()
    await page.locator("#chpw-new").fill("SomePass1!")
    await page.getByRole("button", { name: /cancel/i }).click()
    await expect(page.locator('[data-testid="change-pw-dialog"]')).not.toBeVisible()
  })
})

// ─── 9. Change Password dialog (self) ─────────────────────────────────────────

test.describe("9 · Change Password dialog (self)", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockUsersApi(page)
    await page.goto("/settings/users")
    await page.waitForLoadState("networkidle")
  })

  test("key icon button on self row opens Change Password dialog", async ({ page }) => {
    const adminRow = page.locator('[data-testid="user-row-usr_admin"]')
    await adminRow.hover()
    await adminRow.getByRole("button", { name: /change password/i }).click({ force: true })
    // Scope heading check to dialog to avoid matching the sr-only button label
    await expect(page.locator('[data-testid="change-pw-dialog"]')).toBeVisible()
    await expect(page.locator('[data-testid="change-pw-dialog"]').getByRole("heading", { name: "Change Password" })).toBeVisible()
  })

  test("shows 'Current Password' field for self", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_admin")
    await page.getByRole("menuitem", { name: /change password/i }).click()
    await expect(page.getByLabel(/current password/i)).toBeVisible()
  })

  test("submit disabled when current password is empty", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_admin")
    await page.getByRole("menuitem", { name: /change password/i }).click()
    await page.locator("#chpw-new").fill("StrongPass1!")
    await page.locator("#chpw-confirm").fill("StrongPass1!")
    // Current password still empty
    await expect(page.locator('[data-testid="change-pw-submit-btn"]')).toBeDisabled()
  })

  test("submit enabled when all self-fields filled correctly", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_admin")
    await page.getByRole("menuitem", { name: /change password/i }).click()
    await page.locator("#chpw-current").fill("CurrentPass1!")
    await page.locator("#chpw-new").fill("StrongPass1!")
    await page.locator("#chpw-confirm").fill("StrongPass1!")
    await expect(page.locator('[data-testid="change-pw-submit-btn"]')).toBeEnabled()
  })
})

// ─── 10. Deactivate dialog ───────────────────────────────────────────────────

test.describe("10 · Deactivate dialog", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockUsersApi(page)
    await page.goto("/settings/users")
    await page.waitForLoadState("networkidle")
  })

  test("Deactivate menu item opens confirmation dialog", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_operator")
    await page.getByRole("menuitem", { name: /deactivate/i }).click()
    await expect(page.getByText(/Deactivate Test Operator/)).toBeVisible()
  })

  test("Cancel closes deactivate dialog", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_operator")
    await page.getByRole("menuitem", { name: /deactivate/i }).click()
    await page.getByRole("button", { name: /cancel/i }).click()
    await expect(page.getByText(/Deactivate Test Operator/)).not.toBeVisible()
  })

  test("Deactivate button calls PUT with is_active: false", async ({ page }) => {
    let putBody: string | null = null
    await page.route("**/api/auth/users/usr_operator", async (route) => {
      if (route.request().method() === "PUT") {
        putBody = route.request().postData()
        await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ user: { ...OPERATOR_USER, is_active: false } }) })
      }
    })

    await openRowDropdown(page, "user-row-usr_operator")
    await page.getByRole("menuitem", { name: /deactivate/i }).click()
    await page.getByRole("button", { name: /^deactivate$/i }).click()

    await expect(page.getByText(/Deactivate Test Operator/)).not.toBeVisible({ timeout: 5000 })
    expect(JSON.parse(putBody!).is_active).toBe(false)
  })

  test("admin cannot deactivate their own account (no Deactivate in self dropdown)", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_admin")
    // Self row should have no "Deactivate" item
    await expect(page.getByRole("menuitem", { name: /^deactivate$/i })).not.toBeVisible()
  })
})

// ─── 11. Reactivate ──────────────────────────────────────────────────────────

test.describe("11 · Reactivate inactive user", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockUsersApi(page)
    await page.goto("/settings/users")
    await page.waitForLoadState("networkidle")
    // Switch to Inactive tab to see Test Viewer
    await page.getByRole("tab", { name: /inactive/i }).click()
  })

  test("inactive user row shows 'Reactivate' in dropdown (not 'Deactivate')", async ({ page }) => {
    await openRowDropdown(page, "user-row-usr_viewer")
    await expect(page.getByRole("menuitem", { name: /reactivate/i })).toBeVisible()
    await expect(page.getByRole("menuitem", { name: /^deactivate$/i })).not.toBeVisible()
  })

  test("Reactivate calls PUT with is_active: true", async ({ page }) => {
    let putBody: string | null = null
    // Register specific route AFTER beforeEach general mock so it takes priority
    await page.route("**/api/auth/users/usr_viewer**", async (route) => {
      if (route.request().method() === "PUT") {
        putBody = route.request().postData()
        await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ user: { ...VIEWER_USER, is_active: true } }) })
      } else {
        await route.fallback()
      }
    })

    await openRowDropdown(page, "user-row-usr_viewer")
    await page.getByRole("menuitem", { name: /reactivate/i }).click()

    // Wait for the request body to be populated (mutation fired)
    await page.waitForFunction(() => true) // yield to event loop
    await page.waitForLoadState("networkidle")
    expect(putBody).not.toBeNull()
    expect(JSON.parse(putBody!).is_active).toBe(true)
  })
})

// ─── 12. RBAC ─────────────────────────────────────────────────────────────────

test.describe("12 · RBAC", () => {
  test("operator sees 'Admin role required' fallback", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsOperator(page)
    await page.goto("/settings/users")
    await page.waitForLoadState("networkidle")

    await expect(page.getByText("Admin role required")).toBeVisible()
    await expect(page.locator('[data-testid="add-user-btn"]')).not.toBeVisible()
  })

  test("viewer sees 'Admin role required' fallback", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsViewer(page)
    await page.goto("/settings/users")
    await page.waitForLoadState("networkidle")

    await expect(page.getByText("Admin role required")).toBeVisible()
  })

  test("admin sees full user table and Add User button", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockUsersApi(page)
    await page.goto("/settings/users")
    // Wait for the specific element instead of networkidle — more reliable in long
    // suite runs where background polling from earlier tests can prevent "networkidle"
    await expect(page.locator('[data-testid="add-user-btn"]')).toBeVisible({ timeout: 10_000 })
    await expect(page.locator('[data-testid="user-row-usr_admin"]').getByText("Default Admin")).toBeVisible()
  })
})

// ─── 13. API auth ─────────────────────────────────────────────────────────────

test.describe("13 · API authentication", () => {
  test("GET /api/auth/users returns 401 without session", async ({ playwright }) => {
    const ctx = await playwright.request.newContext({
      baseURL: "http://localhost:3000",
      storageState: { cookies: [], origins: [] },
    })
    try {
      const res = await ctx.get("/api/auth/users")
      expect([401, 307, 302]).toContain(res.status())
    } finally {
      await ctx.dispose()
    }
  })
})
