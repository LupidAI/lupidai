/**
 * MERGE-F14 — End-to-end project-creation against the LIVE backend.
 *
 * The diagnostic round that surfaced MERGE-F14 walked both wizard modes
 * with `page.route()` mocks and caught the 400 `archetype_not_allowed_
 * for_endpoint_kind` symptom (see `/tmp/wiz_endpoint_after_submit.png`).
 * This spec is the assertion side: it walks both modes (two-step wizard,
 * UX-50) against the real
 * `agentum-1` API container and asserts the create POST returns 201 and
 * the right terminal panel renders.
 *
 * It deliberately does NOT use `page.route(...)` to stub the create
 * endpoint — the whole point is to catch wire-shape regressions
 * (forbidden `archetype` on endpoint; missing `target_platforms`;
 * wrong serde shape for `linux_tier_preference`) by letting the
 * Rust validator decide.
 *
 * Workspace target: `kjh` (`ed58e040-835d-47b7-a72c-ee3573ed1dad`) is the
 * pilot workspace seeded for the pilot user; the create routes here
 * leave their projects in the workspace after the run — they're tagged
 * with a timestamp slug so reruns don't collide with each other or with
 * humans poking the UI.
 */
import { test, expect, type Page } from "@playwright/test"

const WORKSPACE_ID = "ed58e040-835d-47b7-a72c-ee3573ed1dad"

interface FailureCapture {
  url: string
  status: number
  body: string
}

/**
 * Records every /api/ response ≥ 400 the wizard receives during a walk.
 * The orchestrator asked us specifically to fail loudly if any backend
 * call regresses — the live wizard previously hid these in the
 * `wizard-submit-error` blob, which is a lossy signal.
 */
async function attachApiFailureWatcher(
  page: Page,
): Promise<{ failures: FailureCapture[] }> {
  const failures: FailureCapture[] = []
  page.on("response", async (resp) => {
    const url = resp.url()
    if (!url.includes("/api/")) return
    if (resp.status() < 400) return
    let body = ""
    try {
      body = (await resp.text()).slice(0, 500)
    } catch {
      body = "(unreadable response body)"
    }
    failures.push({ url, status: resp.status(), body })
  })
  return { failures }
}

function uniqueSlug(prefix: string): string {
  // 1-char prefix + 9 digits of epoch-mod keeps slug ≤ 64 chars and within
  // the SLUG_REGEX `^[a-z][a-z0-9-]{1,63}$` the wizard enforces.
  const epoch = Date.now().toString().slice(-9)
  return `${prefix}-${epoch}`
}

test("agent mode — two steps, POST returns 201, credential panel renders", async ({
  page,
}) => {
  const { failures } = await attachApiFailureWatcher(page)
  const slug = uniqueSlug("f14-agent")

  await page.goto(`/workspaces/${WORKSPACE_ID}/projects/new`)
  await expect(page.getByTestId("project-wizard")).toBeVisible({
    timeout: 20_000,
  })

  // Step 1 — what are you governing? (SDK). One control: the cards.
  await expect(page.getByTestId("wizard-kind-toggle")).toHaveCount(0)
  await page.getByTestId("wizard-kind-agent").click()
  await page.getByTestId("wizard-step-1-next").click()

  // Step 2 — name + purpose + framework. The agent name is derived from
  // the project name (editable under Advanced).
  await page.getByTestId("project-name-input").fill(slug)
  await page
    .getByTestId("agent-purpose-input")
    .fill("MERGE-F14 e2e smoke — agent mode happy path")
  await page.getByTestId("agent-framework-select").selectOption("custom")
  await page.getByTestId("wizard-advanced-toggle").click()
  await expect(page.getByTestId("agent-name-input")).toHaveValue(slug)

  // Summary replaces the old Confirm step; Create enables once the add-on
  // catalog has loaded.
  await expect(page.getByTestId("wizard-confirm-kind")).toHaveText("SDK")
  await expect(page.getByTestId("wizard-create-project")).toBeEnabled({
    timeout: 15_000,
  })
  await page.getByTestId("wizard-create-project").click()

  // Terminal — credential panel.
  await expect(page.getByTestId("wizard-step-credential-panel")).toBeVisible({
    timeout: 30_000,
  })
  await expect(page.getByTestId("wizard-create-credential")).toBeVisible()

  // Fail loudly on any 4xx/5xx the watcher caught.
  expect(
    failures,
    `Unexpected API failures during agent-mode create: ${JSON.stringify(failures, null, 2)}`,
  ).toEqual([])
})

test("endpoint mode — Linux + auto tier — POST returns 201, enroll panel renders", async ({
  page,
}) => {
  const { failures } = await attachApiFailureWatcher(page)
  const slug = uniqueSlug("f14-endpoint")

  await page.goto(`/workspaces/${WORKSPACE_ID}/projects/new`)
  await expect(page.getByTestId("project-wizard")).toBeVisible({
    timeout: 20_000,
  })

  // Step 1 — Endpoint.
  await page.getByTestId("wizard-kind-endpoint").click()
  await expect(page.getByTestId("wizard-kind-lock-disclosure")).toContainText(
    "Can't be changed later",
  )
  await page.getByTestId("wizard-step-1-next").click()

  // Step 2 — name. Platforms + Linux tier live under Advanced; defaults
  // select Linux + auto, but assert the testids exist so the spec catches
  // a UI regression that dropped the controls.
  await page.getByTestId("project-name-input").fill(slug)
  await page.getByTestId("wizard-advanced-toggle").click()
  await expect(page.getByTestId("endpoint-display-input")).toHaveValue(slug)
  await expect(page.getByTestId("endpoint-platforms-linux")).toHaveAttribute(
    "aria-pressed",
    "true",
  )
  await expect(page.getByTestId("endpoint-platforms-macos")).toBeDisabled()
  await expect(page.getByTestId("endpoint-platforms-windows")).toBeDisabled()
  await expect(page.getByTestId("endpoint-linux-tier-auto")).toBeChecked()

  // Summary: no preset row for endpoint; platforms + tier rows present.
  await expect(page.getByTestId("wizard-confirm-kind")).toHaveText("Endpoint")
  await expect(page.getByTestId("wizard-confirm-platforms")).toContainText(
    "Linux",
  )
  await expect(page.getByTestId("wizard-confirm-linux-tier")).toHaveAttribute(
    "data-tier",
    "auto",
  )
  await expect(page.getByTestId("wizard-create-project")).toBeEnabled({
    timeout: 15_000,
  })
  await page.getByTestId("wizard-create-project").click()

  // Terminal — enroll panel.
  await expect(page.getByTestId("wizard-step-enroll-panel")).toBeVisible({
    timeout: 30_000,
  })
  await expect(page.getByTestId("wizard-enroll-device-link")).toBeVisible()

  expect(
    failures,
    `Unexpected API failures during endpoint-mode create: ${JSON.stringify(failures, null, 2)}`,
  ).toEqual([])
})
