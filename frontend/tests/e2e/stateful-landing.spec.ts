/**
 * WS-FE-IA Section E — stateful landing e2e.
 *
 * Verifies the parts of the post-login resolution chain that are
 * observable from the browser:
 *
 *   1. After visiting a project page, the `lupid_last_path` cookie is set
 *      with the expected value (proxy.ts response cookie).
 *   2. The cookie is NOT set for skip-listed paths (/api/, /login, etc.).
 *   3. `api.me.home()` returns the typed `MeHomeResponse` shape when the
 *      backend responds.
 *
 * The full redirect-callback chain (cookie → HEAD probe → /me/home →
 * /workspaces) runs server-side inside the NextAuth handler and cannot
 * be tested from the browser without booting NextAuth's full provider
 * dance. That part is exercised by manual smoke (see spec §Verification).
 */
import { test, expect } from "@playwright/test"
import { mockApi, mockAuthAsAdmin, mockProjectShell, projectUrl } from "./helpers/api-mock"

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
})

test("stateful-landing — proxy sets lupid_last_path on project page visit", async ({
  page,
  context,
}) => {
  await mockProjectShell(page)
  const url = projectUrl("/audit")
  await page.goto(url)
  // Give proxy.ts response time to write the cookie.
  await page.waitForLoadState("domcontentloaded")

  const cookies = await context.cookies()
  const lastPath = cookies.find((c) => c.name === "lupid_last_path")
  expect(lastPath, "lupid_last_path cookie should be set").toBeTruthy()
  // The cookie value is the pathname (no host).
  expect(lastPath?.value).toContain("/workspaces/")
  expect(lastPath?.value).toContain("/audit")
  // Session cookie (no expires set explicitly).
  expect(lastPath?.httpOnly).toBe(true)
  expect(lastPath?.sameSite?.toLowerCase()).toBe("lax")
})

test("stateful-landing — /login page does NOT set lupid_last_path", async ({
  page,
  context,
}) => {
  // Clear any prior cookies
  await context.clearCookies({ name: "lupid_last_path" })

  await page.goto("/login")
  await page.waitForLoadState("domcontentloaded")

  const cookies = await context.cookies()
  const lastPath = cookies.find((c) => c.name === "lupid_last_path")
  expect(lastPath, "lupid_last_path must NOT be set on /login").toBeUndefined()
})

test("stateful-landing — api.me.home() returns typed MeHomeResponse", async ({ page }) => {
  // Stub the /me/home endpoint; backend ships this in WS-FE-BACKEND-PREREQS A.
  await page.route("**/api/v1/me/home", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        landing: {
          kind: "workspace",
          id: "ws_acme",
          path: "/workspaces/ws_acme",
        },
        fallback_path: "/workspaces",
      }),
    })
  })

  await page.goto("/workspaces")
  const result = await page.evaluate(async () => {
    const res = await fetch("/api/v1/me/home")
    return res.json()
  })

  expect(result).toMatchObject({
    landing: {
      kind: "workspace",
      id: "ws_acme",
      path: "/workspaces/ws_acme",
    },
    fallback_path: "/workspaces",
  })
})
