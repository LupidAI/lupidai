/**
 * E2E tests for POST /api/auth/webhooks/zitadel
 *
 * These tests use page.request to make direct HTTP calls to the Next.js dev server.
 * They do NOT require a live Zitadel instance.
 *
 * Test cases that require a configured ZITADEL_WEBHOOK_SECRET are skipped when
 * the env var is not set (e.g. in CI without the secret configured).
 *
 * Run with:
 *   ZITADEL_WEBHOOK_SECRET=testsecret123 yarn playwright test zitadel-webhook
 */

import { test, expect } from "@playwright/test"

const WEBHOOK_URL = "/api/webhooks/zitadel"

// ── Tests that work regardless of whether ZITADEL_WEBHOOK_SECRET is set ────────

test("POST with no Authorization header → 401 or 503", async ({ page }) => {
  const res = await page.request.post(WEBHOOK_URL, {
    headers: { "Content-Type": "application/json" },
    data: { eventType: "user.deactivated", userId: "user-001" },
  })
  // 401 if secret is configured, 503 if not configured
  expect([401, 503]).toContain(res.status())
})

test("POST with wrong Authorization secret → 401 or 503", async ({ page }) => {
  const res = await page.request.post(WEBHOOK_URL, {
    headers: {
      "Content-Type": "application/json",
      Authorization: "Bearer this-is-the-wrong-secret",
    },
    data: { eventType: "user.deactivated", userId: "user-001" },
  })
  // 401 if secret is configured and doesn't match, 503 if not configured
  expect([401, 503]).toContain(res.status())
})

test("POST with malformed (non-Bearer) Authorization → 401 or 503", async ({ page }) => {
  const res = await page.request.post(WEBHOOK_URL, {
    headers: {
      "Content-Type": "application/json",
      Authorization: "Basic dXNlcjpwYXNz",
    },
    data: { eventType: "user.deactivated", userId: "user-001" },
  })
  expect([401, 503]).toContain(res.status())
})

// ── Tests that require ZITADEL_WEBHOOK_SECRET to be set ──────────────────────

const webhookSecret = process.env.ZITADEL_WEBHOOK_SECRET

test("POST with no body → 400", async ({ page }) => {
  test.skip(!webhookSecret, "ZITADEL_WEBHOOK_SECRET not set — skipping authenticated webhook tests")

  const res = await page.request.post(WEBHOOK_URL, {
    headers: {
      Authorization: `Bearer ${webhookSecret}`,
      "Content-Type": "application/json",
    },
    // Empty body — will fail JSON parse
    data: "",
  })
  // Could be 400 (bad JSON) or 503 (secret not configured in server env)
  expect([400, 503]).toContain(res.status())
})

test("POST with valid secret + user.deactivated payload → 200 { received: true }", async ({ page }) => {
  test.skip(!webhookSecret, "ZITADEL_WEBHOOK_SECRET not set — skipping authenticated webhook tests")

  const res = await page.request.post(WEBHOOK_URL, {
    headers: {
      Authorization: `Bearer ${webhookSecret}`,
      "Content-Type": "application/json",
    },
    data: {
      eventType: "user.deactivated",
      userId: "test-user-001",
      userEmail: "test@example.com",
    },
  })

  if (res.status() === 503) {
    // Server env doesn't have ZITADEL_WEBHOOK_SECRET set — acceptable in some CI configs
    test.skip()
    return
  }

  expect(res.status()).toBe(200)
  const body = await res.json()
  expect(body).toMatchObject({ received: true, eventType: "user.deactivated" })
})

test("POST with valid secret + user.deleted payload → 200 { received: true }", async ({ page }) => {
  test.skip(!webhookSecret, "ZITADEL_WEBHOOK_SECRET not set — skipping authenticated webhook tests")

  const res = await page.request.post(WEBHOOK_URL, {
    headers: {
      Authorization: `Bearer ${webhookSecret}`,
      "Content-Type": "application/json",
    },
    data: {
      eventType: "user.deleted",
      userId: "test-user-002",
    },
  })

  if (res.status() === 503) {
    test.skip()
    return
  }

  expect(res.status()).toBe(200)
  const body = await res.json()
  expect(body).toMatchObject({ received: true, eventType: "user.deleted" })
})

test("POST with valid secret + user.human.deactivated payload → 200", async ({ page }) => {
  test.skip(!webhookSecret, "ZITADEL_WEBHOOK_SECRET not set — skipping authenticated webhook tests")

  const res = await page.request.post(WEBHOOK_URL, {
    headers: {
      Authorization: `Bearer ${webhookSecret}`,
      "Content-Type": "application/json",
    },
    data: {
      eventType: "user.human.deactivated",
      userId: "test-user-003",
      userEmail: "human@example.com",
      userName: "Test Human",
    },
  })

  if (res.status() === 503) {
    test.skip()
    return
  }

  expect(res.status()).toBe(200)
  const body = await res.json()
  expect(body).toMatchObject({ received: true, eventType: "user.human.deactivated" })
})

test("POST with valid secret + user.reactivated payload → 200", async ({ page }) => {
  test.skip(!webhookSecret, "ZITADEL_WEBHOOK_SECRET not set — skipping authenticated webhook tests")

  const res = await page.request.post(WEBHOOK_URL, {
    headers: {
      Authorization: `Bearer ${webhookSecret}`,
      "Content-Type": "application/json",
    },
    data: {
      eventType: "user.reactivated",
      userId: "test-user-004",
    },
  })

  if (res.status() === 503) {
    test.skip()
    return
  }

  expect(res.status()).toBe(200)
  const body = await res.json()
  expect(body).toMatchObject({ received: true, eventType: "user.reactivated" })
})

test("POST with valid secret + unknown event type → 200 (accepted, logged)", async ({ page }) => {
  test.skip(!webhookSecret, "ZITADEL_WEBHOOK_SECRET not set — skipping authenticated webhook tests")

  const res = await page.request.post(WEBHOOK_URL, {
    headers: {
      Authorization: `Bearer ${webhookSecret}`,
      "Content-Type": "application/json",
    },
    data: {
      eventType: "user.some.unknown.event",
      userId: "test-user-005",
    },
  })

  if (res.status() === 503) {
    test.skip()
    return
  }

  expect(res.status()).toBe(200)
  const body = await res.json()
  expect(body).toMatchObject({ received: true, eventType: "user.some.unknown.event" })
})
