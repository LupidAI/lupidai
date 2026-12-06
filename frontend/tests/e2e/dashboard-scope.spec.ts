/**
 * WS-35 — Project dashboard server-side scope smoke tests.
 *
 * The backend halves of WS-35 (Rust commits `ff4b96d2` + `1f3f3354`) teach
 * `GET /alerts`, `GET /hitl/requests`, and `GET /audit` to honor
 * `?project_id=<uuid>`. The frontend half drops the pre-WS-35 client-side
 * `.filter(... === project.agent_id)` shims in favor of passing
 * `project_id` straight through.
 *
 * WS-V2-09d-phase-b note: the original card-mounted assertions
 * (`alerts-card-count` / `hitl-card-count` testids on the legacy
 * `AlertsCard`/`HitlCard` components) have been deleted alongside those
 * cards in the project-home rewrite. The same callers still exist on the
 * project home — the tab strip (Phase α) emits the `/alerts` + `/hitl/requests`
 * scoped queries, and the new `AuditStreamCard` emits the scoped `/audit`
 * query. This spec keeps the URL-shape assertions (the backend contract is
 * unchanged) and drops the deleted-testid `toBeVisible()` follow-ups.
 */
import { test, expect } from "@playwright/test"

import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"

const STUB_PROJECT = "prj_chatbot"

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
  await mockProjectShell(page)
})

test("project dashboard alerts query carries project_id to /api/v1/alerts", async ({
  page,
}) => {
  const [alertsRequest] = await Promise.all([
    page.waitForRequest(
      (req) =>
        req.url().includes("/api/v1/alerts") &&
        !req.url().includes("/alert-rules") &&
        !req.url().includes("/alerts/dlq") &&
        req.url().includes(`project_id=${STUB_PROJECT}`),
      { timeout: 15_000 },
    ),
    page.goto(projectUrl("/")),
  ])

  expect(alertsRequest.url()).toContain(`project_id=${STUB_PROJECT}`)
  expect(alertsRequest.url()).not.toContain("agent_id=")
})

test("project dashboard HITL query carries project_id to /api/v1/hitl/requests", async ({
  page,
}) => {
  const [hitlRequest] = await Promise.all([
    page.waitForRequest(
      (req) =>
        req.url().includes("/api/v1/hitl/requests") &&
        req.url().includes(`project_id=${STUB_PROJECT}`),
      { timeout: 15_000 },
    ),
    page.goto(projectUrl("/")),
  ])

  expect(hitlRequest.url()).toContain(`project_id=${STUB_PROJECT}`)
  expect(hitlRequest.url()).not.toContain("agent_id=")
})

test("project dashboard audit-stream query carries project_id to /api/v1/audit", async ({
  page,
}) => {
  const [auditRequest] = await Promise.all([
    page.waitForRequest(
      (req) => {
        const url = req.url()
        return (
          url.includes("/api/v1/audit") &&
          !url.includes("/audit/timeline") &&
          !url.includes("/audit/verify") &&
          !url.includes("/audit/prune") &&
          url.includes(`project_id=${STUB_PROJECT}`)
        )
      },
      { timeout: 15_000 },
    ),
    page.goto(projectUrl("/")),
  ])

  expect(auditRequest.url()).toContain(`project_id=${STUB_PROJECT}`)
})
