/**
 * Auth redirect tests — run without a session cookie (unauthenticated project).
 * Verifies that protected routes redirect to /login and that login page renders.
 */
import { test, expect } from "@playwright/test"

const ADMIN_PASSWORD = process.env.ZITADEL_ADMIN_PASSWORD ?? "admin123#"

test("redirects /workspaces to /login when unauthenticated", async ({ page }) => {
  await page.goto("/workspaces")
  await expect(page).toHaveURL(/\/login/, { timeout: 8000 })
})

test("redirects / to /login when unauthenticated", async ({ page }) => {
  await page.goto("/")
  await expect(page).toHaveURL(/\/login/, { timeout: 8000 })
})

test("login page shows Agentum sign-in form", async ({ page }) => {
  await page.goto("/login")
  // CardTitle renders as a div (not a heading element) — check the visible text instead
  await expect(page.getByText("Agentic IAM Control Plane")).toBeVisible()
  // Use exact: true to distinguish "Sign in" from "Sign in with Zitadel SSO"
  await expect(page.getByRole("button", { name: "Sign in", exact: true })).toBeVisible()
  await expect(page.locator("input#email")).toBeVisible()
  await expect(page.locator("input#password")).toBeVisible()
})

test("login form shows error on wrong credentials", async ({ page }) => {
  await page.goto("/login")
  await page.locator("input#email").fill("wrong@example.com")
  await page.locator("input#password").fill("wrongpassword")
  await page.getByRole("button", { name: "Sign in", exact: true }).click()
  await expect(page.getByText(/invalid/i)).toBeVisible({ timeout: 8000 })
})

test("successful login redirects to dashboard", async ({ page }) => {
  await page.goto("/login")
  await page.locator("input#email").fill("admin@agentum.local")
  await page.locator("input#password").fill(ADMIN_PASSWORD)
  await page.getByRole("button", { name: "Sign in", exact: true }).click()
  await expect(page).toHaveURL("/", { timeout: 10000 })
})

test("SSO button is visible on login page", async ({ page }) => {
  await page.goto("/login")
  await expect(page.getByRole("button", { name: /sign in with zitadel sso/i })).toBeVisible()
})

// ── Negative / edge-case tests ─────────────────────────────────────────────

test("login form — empty email and password keeps user on login page", async ({ page }) => {
  await page.goto("/login")
  await page.getByRole("button", { name: "Sign in", exact: true }).click()
  // Should stay on /login (not redirect away)
  await expect(page).toHaveURL(/\/login/)
})

test("login form — email field only (no password) stays on login page", async ({ page }) => {
  await page.goto("/login")
  await page.locator("input#email").fill("admin@agentum.local")
  await page.getByRole("button", { name: "Sign in", exact: true }).click()
  // Should stay on /login
  await expect(page).toHaveURL(/\/login/)
})

test("login form — login page remains functional after a failed attempt", async ({ page }) => {
  await page.goto("/login")
  // First attempt: wrong credentials
  await page.locator("input#email").fill("wrong@example.com")
  await page.locator("input#password").fill("wrongpassword")
  await page.getByRole("button", { name: "Sign in", exact: true }).click()
  await expect(page.getByText(/invalid/i)).toBeVisible({ timeout: 8000 })
  // Login form must still be visible and interactive after the failure
  await expect(page.locator("input#email")).toBeVisible()
  await expect(page.locator("input#password")).toBeVisible()
  await expect(page.getByRole("button", { name: "Sign in", exact: true })).toBeVisible()
})

test("login form — navigating to protected route after failed login still redirects to /login", async ({ page }) => {
  await page.goto("/login")
  await page.locator("input#email").fill("wrong@example.com")
  await page.locator("input#password").fill("wrongpassword")
  await page.getByRole("button", { name: "Sign in", exact: true }).click()
  await expect(page.getByText(/invalid/i)).toBeVisible({ timeout: 8000 })
  // Without a valid session, visiting a protected route must still redirect
  await page.goto("/workspaces")
  await expect(page).toHaveURL(/\/login/, { timeout: 8000 })
})
