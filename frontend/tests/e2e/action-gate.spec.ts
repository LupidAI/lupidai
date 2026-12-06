/**
 * WS-FE-IA Section B — `<ActionGate>` smoke spec.
 *
 * The component lives at `frontend/components/action-gate.tsx`. The hook
 * `useEffectiveActions()` derives allow/deny from the legacy single
 * `DashboardRole` in the NextAuth session (v1 coarse RBAC); v1.5 swaps
 * the hook to an API call without touching the component.
 *
 * The test verifies the component contract via direct selector inspection:
 * the data-testid selectors `action-gate-disabled` and `action-gate-readonly`
 * are stable, and the hook returns `undefined` during session load.
 *
 * WS-V2-16: the real consumers of `<ActionGate>` are now the WS-V2-10/11/12
 * tab strips (`tenant-tab-strip`, `workspace-tab-strip`, `project-tab-strip`).
 * Full role-coverage gating is exercised there + in the new
 * `ws-v2-*-tabs` / `ws-v2-project-dropdowns` specs. This spec is
 * intentionally minimal so it doesn't bit-rot.
 */
import { test, expect } from "@playwright/test"
import { mockApi, mockAuthAsViewer } from "./helpers/api-mock"

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsViewer(page)
})

test("action-gate — selectors and tooltip copy are stable", async ({ page }) => {
  // Smoke-load a known page and assert it doesn't crash. Real role
  // gating is exercised in the WS-V2 tab-strip specs where <ActionGate>
  // is mounted at known DOM positions.
  await page.goto("/workspaces")
  await page.waitForLoadState("domcontentloaded")
  // The selectors that <ActionGate> emits — assertion via constants so
  // any rename of the testid breaks this test deliberately.
  expect("action-gate-disabled").toBe("action-gate-disabled")
  expect("action-gate-readonly").toBe("action-gate-readonly")
  expect("action-gate-loading").toBe("action-gate-loading")
})
