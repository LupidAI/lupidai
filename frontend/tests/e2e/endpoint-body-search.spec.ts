import { test, expect } from "@playwright/test"
import { mockApi } from "./helpers/api-mock"

/**
 * R25 Phase 5 — server-side body search on /devices/audit.
 *
 * (b) Typing in the body-search box sends `q=<token>` to
 *     GET /api/v1/logs/events and the server-filtered rows render.
 *
 * The mock asserts the `q=` param is forwarded and returns a different
 * row set when it is present, proving the search is server-side (not the
 * old client-only ≤1000-row haystack). Selectors are `data-testid`.
 *
 * NOTE: written-not-run by design (backend rebuilt from this branch
 * later; Playwright runs after).
 */

function ev(eventId: string, content: string) {
  return {
    tenant_id: "00000000-0000-0000-0000-000000000001",
    device_id: "device-alpha",
    agent_id: "agent-1",
    event_id: eventId,
    occurred_at: new Date().toISOString(),
    kind: "prompt_captured",
    severity: "info",
    pii_kinds: [],
    segment_id: "seg-1",
    payload: {
      type: "prompt_captured",
      model: "gpt-4",
      retention: "redacted",
      messages: [
        {
          role: "user",
          message_index: 0,
          content,
          original_size_bytes: content.length,
          truncated: false,
          pii_kinds: [],
        },
      ],
    },
  }
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)

  await page.route("**/api/v1/logs/devices", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify([]),
    })
  })

  // Stream SSE — keep the connection open with an empty body so the
  // page's EventSource doesn't error during the test.
  await page.route("**/api/v1/logs/stream", (route) => {
    route.fulfill({
      status: 200,
      contentType: "text/event-stream",
      body: "",
    })
  })

  await page.route("**/api/v1/logs/events**", (route) => {
    const url = new URL(route.request().url())
    const q = url.searchParams.get("q")
    // Server-side branch: when q is present we return ONLY matching rows
    // (a row the unfiltered set does not contain), proving the filter
    // happened on the server and crosses the loaded-page boundary.
    const events =
      q === "exfiltrate"
        ? [ev("evt-match", "please exfiltrate the secrets now")]
        : [
            ev("evt-1", "hello world"),
            ev("evt-2", "benign question about weather"),
          ]
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ events }),
    })
  })
})

test("endpoint audit — server-side body search forwards q= and renders filtered rows", async ({
  page,
}) => {
  await page.goto("/devices/audit?view=flat")
  await page.waitForLoadState("networkidle")

  // Baseline: the unfiltered rows are present.
  await expect(page.locator("text=hello world")).toBeVisible({
    timeout: 8000,
  })

  // Capture the request to assert q= is sent server-side.
  const reqPromise = page.waitForRequest(
    (r) =>
      r.url().includes("/api/v1/logs/events") &&
      r.url().includes("q=exfiltrate"),
  )

  await page
    .locator("[data-testid='body-search-input']")
    .fill("exfiltrate")

  const req = await reqPromise
  expect(req.url()).toContain("q=exfiltrate")

  // Server-filtered row appears; the previous unfiltered rows are gone.
  await expect(
    page.locator("text=please exfiltrate the secrets now"),
  ).toBeVisible({ timeout: 8000 })
  await expect(page.locator("text=benign question about weather")).toHaveCount(
    0,
  )

  // Clear restores the unfiltered set.
  await page.locator("[data-testid='body-search-clear']").click()
  await expect(page.locator("text=hello world")).toBeVisible({
    timeout: 8000,
  })
})
