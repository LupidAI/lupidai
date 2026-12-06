/**
 * WS-V2-09b — Flat project tab strip (no dropdowns).
 *
 * History:
 * - Original: 16 tabs in a single flat row.
 * - WS-V2-09c-phase-b: extended to 17 tabs (`Agent` landed between Overview
 *   and Audit, group: null).
 * - WS-MC-FE-02: tabs are now kind-aware. The full 17-tab strip never
 *   renders for a single project — Agent/Vault/Keys are SDK-only and
 *   Devices/MCP/MCP-Servers are endpoint-only. The union of both kinds
 *   covers all 18 tab ids; per-project view is at most 16 visible.
 *
 * Regression guard for the iteration-6 design inversion:
 *   - All visible project tabs render in a single flat row.
 *   - Group separators count matches the visible-cluster count − 1, with
 *     no orphan separators when a whole group is gated out.
 *   - No `data-testid="project-group-*"` dropdown triggers exist (the old
 *     WS-V2-12 design is gone).
 */
import { test, expect } from "@playwright/test"
import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"

// W2-T5 (UX overhaul): the DockableTopBar and the project/workspace/tenant tab
// strips were retired (UX plan §3a); navigation is the always-visible sidebar
// plus the SectionTabs sub-tab row. This spec asserted the retired chrome and
// needs a rewrite against the new ids (see section-tabs.test.tsx for the map).
test.skip(true, "retired chrome (W2-T5) — rewrite against sidebar + SectionTabs")

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
})

// WS-MC-FE-02 — universal + agent-only tabs (Agent/Vault/Keys present;
// Devices/MCP/MCP-Servers hidden because allowed_kinds excludes "agent").
const AGENT_TABS = [
  "overview",
  "agent",
  "audit",
  "alerts",
  "alert-rules",
  "sessions",
  "users",
  "policies",
  "hitl",
  "vault",
  "api-keys",
  "integrations",
  "members",
  "access",
  "settings",
] as const

// WS-MC-FE-02 — universal + endpoint-only tabs (Devices/MCP/MCP-Servers
// present; Agent/Vault/Keys hidden because allowed_kinds excludes
// "endpoint").
const ENDPOINT_TABS = [
  "overview",
  "devices",
  "audit",
  "alerts",
  "alert-rules",
  "sessions",
  "users",
  "policies",
  "hitl",
  "mcp",
  "mcp-servers",
  "integrations",
  "members",
  "access",
  "settings",
] as const

test("agent project — 15 kind-aware tabs render with 3 group separators", async ({
  page,
}) => {
  await mockProjectShell(page, { kind: "agent" })
  await page.goto(projectUrl("/"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })
  for (const id of AGENT_TABS) {
    await expect(page.getByTestId(`project-tab-${id}`)).toBeVisible()
  }
  // 4 visible clusters (Standalone / Observe / Govern / Admin — Connect is
  // endpoint-only so it never appears on an agent project) → 3 separators.
  await expect(page.getByTestId("group-separator")).toHaveCount(3)
})

test("endpoint project — 15 kind-aware tabs render with 4 group separators", async ({
  page,
}) => {
  await mockProjectShell(page, { kind: "endpoint" })
  await page.goto(projectUrl("/"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })
  for (const id of ENDPOINT_TABS) {
    await expect(page.getByTestId(`project-tab-${id}`)).toBeVisible()
  }
  // 5 visible clusters (Standalone / Observe / Govern / Connect / Admin) →
  // 4 separators.
  await expect(page.getByTestId("group-separator")).toHaveCount(4)
})

test("flat project tabs — no dropdown triggers (regression guard for WS-V2-12)", async ({
  page,
}) => {
  await mockProjectShell(page, { kind: "agent" })
  await page.goto(projectUrl("/"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })
  for (const group of ["observe", "govern", "connect", "admin"]) {
    await expect(page.getByTestId(`project-group-${group}`)).toHaveCount(0)
  }
})

test("flat project tabs — orphan separators do not appear when a whole group is gated out", async ({
  page,
}) => {
  // Endpoint project with the MCP gateway add-on disabled: the connect
  // cluster's two members are kind-allowed but add-on-gated → connect
  // disappears entirely. Separator count drops 4 → 3.
  await mockProjectShell(page, {
    kind: "endpoint",
    addons: { "addon.enforcement.mcp-gateway": false },
  })
  await page.goto(projectUrl("/"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("group-separator")).toHaveCount(3)
})

test("flat project tabs — tabs carry a data-group attribute matching their cluster", async ({
  page,
}) => {
  await mockProjectShell(page, { kind: "endpoint" })
  await page.goto(projectUrl("/"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("project-tab-overview")).toHaveAttribute(
    "data-group",
    "none",
  )
  await expect(page.getByTestId("project-tab-devices")).toHaveAttribute(
    "data-group",
    "none",
  )
  await expect(page.getByTestId("project-tab-audit")).toHaveAttribute(
    "data-group",
    "observe",
  )
  await expect(page.getByTestId("project-tab-policies")).toHaveAttribute(
    "data-group",
    "govern",
  )
  await expect(page.getByTestId("project-tab-mcp")).toHaveAttribute(
    "data-group",
    "connect",
  )
  await expect(page.getByTestId("project-tab-settings")).toHaveAttribute(
    "data-group",
    "admin",
  )
})
