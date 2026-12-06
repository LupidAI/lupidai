/**
 * Auth setup: logs in as admin and saves the session cookie to storageState.
 *
 * Optimisation: if admin.json already exists with a session cookie that
 * expires more than 30 minutes from now, we skip the live login entirely.
 * This lets tests run without a live Zitadel instance when a cached session
 * is available (e.g. during dev / CI where Zitadel may not be running).
 */
import { test as setup, expect } from "@playwright/test"
import fs from "fs"
import path from "path"

const AUTH_FILE = path.join(__dirname, ".auth/admin.json")
const REUSE_THRESHOLD_MS = 30 * 60 * 1000 // 30 minutes
const ADMIN_PASSWORD = process.env.ZITADEL_ADMIN_PASSWORD ?? "admin123#"

function hasValidSession(): boolean {
  if (!fs.existsSync(AUTH_FILE)) return false
  try {
    const state = JSON.parse(fs.readFileSync(AUTH_FILE, "utf8"))
    const sessionCookie = (state.cookies ?? []).find(
      (c: { name: string; expires?: number }) =>
        c.name === "authjs.session-token" || c.name === "__Host-authjs.session-token",
    )
    if (!sessionCookie) return false
    // expires === -1 means session cookie (no max-age) — treat as valid
    if (sessionCookie.expires === -1) return true
    const expiresMs = sessionCookie.expires * 1000
    return expiresMs - Date.now() > REUSE_THRESHOLD_MS
  } catch {
    return false
  }
}

setup("authenticate as admin", async ({ page }) => {
  if (hasValidSession()) {
    console.log("[setup] Reusing cached admin session (still valid > 30 min)")
    return
  }

  console.log("[setup] No valid cached session — logging in via Zitadel")

  await page.goto("/login")
  await page.waitForLoadState("networkidle")

  await page.getByLabel(/email/i).fill("admin@agentum.local")
  await page.locator("input#password").fill(ADMIN_PASSWORD)
  await page.getByRole("button", { name: "Sign in", exact: true }).click()

  // Post-login lands on the authenticated app. WS-22 redirects "/" →
  // "/workspaces" (the workspace selector is the new dashboard landing),
  // so accept either the root or any in-app authenticated path — just not
  // /login.
  await expect(page).toHaveURL(/localhost:3000\/(?!login)/, { timeout: 15000 })

  await page.context().storageState({ path: AUTH_FILE })
  console.log("[setup] Session saved to", AUTH_FILE)
})
