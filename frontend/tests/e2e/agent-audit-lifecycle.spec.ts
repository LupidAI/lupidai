/**
 * Agent → Audit tab is scoped to agent-MODIFICATION events ("who did what
 * change on this agent"), distinct from the project-wide Audit feed which
 * shows the full event stream (llm_call, tool_call, …).
 *
 * The fix is two-sided:
 *   - backend: `/audit` accepts a multi-value `event_types` filter
 *     (`event_type IN (...)`).
 *   - frontend: the agent-detail Audit query passes the lifecycle/admin
 *     `event_types` set and renders Time · Change · By · Details · Outcome.
 *
 * This live spec exercises the full path against the running stack with the
 * cached admin session. It self-skips when the seeded agent has no lifecycle
 * audit rows (i.e. environments without the demo seed), so it is safe in CI.
 */
import { test, expect, type Response } from "@playwright/test"

const WS = "0e517223-f01a-450c-8e9e-855a190d5784"
const PROJECT = "4d219a14-4df2-4fdc-a649-cc68163c1635"

// Must mirror the `event_types` list the agent-detail Audit query sends
// (app/(dashboard)/workspaces/[ws]/projects/[p]/agent/page.tsx).
const LIFECYCLE_EVENT_TYPES = new Set([
  "agent_registered",
  "state_transition",
  "agent_updated",
  "credential_rotated",
  "emergency_revocation",
  "policy_updated",
  "policy_deleted",
  "policy_proposed",
  "policy_proposal_approved",
  "policy_proposal_rejected",
  "api_key_minted",
  "api_key_revoked",
  "api_key_rotated",
])

test("Agent → Audit shows only agent-modification events with who/what", async ({
  page,
}) => {
  // The agent-detail Audit list request — NOT /audit/timeline (the risk
  // histogram) and NOT the project-wide /audit feed (no event_types).
  const auditRespP: Promise<Response> = page.waitForResponse(
    (r) =>
      r.url().includes("/api/v1/audit?") &&
      r.url().includes("event_types") &&
      r.request().method() === "GET",
    { timeout: 20_000 },
  )

  await page.goto(`/workspaces/${WS}/projects/${PROJECT}/agent?tab=audit`)

  const auditResp = await auditRespP
  expect(auditResp.ok()).toBeTruthy()
  const body = (await auditResp.json()) as {
    events: Array<{ event_type: string; operator_email?: string | null }>
  }

  // Safe in seed-less environments.
  test.skip(
    !body.events || body.events.length === 0,
    "no lifecycle audit rows for the seeded agent in this environment",
  )

  // Server-side filter holds: every returned row is an agent-modification
  // event, never an llm_call / tool_call from the raw stream.
  for (const e of body.events) {
    expect(
      LIFECYCLE_EVENT_TYPES.has(e.event_type),
      `unexpected non-lifecycle event_type leaked into Agent→Audit: ${e.event_type}`,
    ).toBeTruthy()
  }

  // The rendered table conveys WHO did WHAT.
  const rows = page.getByTestId("agent-audit-row")
  await expect(rows.first()).toBeVisible()
  expect(await rows.count()).toBe(body.events.length)

  // "By" column resolves the actor/operator (at least one human operator).
  await expect(page.getByTestId("agent-audit-actor").first()).toBeVisible()

  // "Change" column renders a humanized label, not a raw snake_case type.
  const firstChange = (await page
    .getByTestId("agent-audit-change")
    .first()
    .textContent())?.trim()
  expect(firstChange && firstChange.length > 0).toBeTruthy()
  expect(firstChange).not.toMatch(/_/) // not a raw event_type like "state_transition"

  // The raw event stream that the project Audit page shows must NOT appear
  // here (these are the events we excluded server-side).
  await expect(page.getByText("chat.completion", { exact: false })).toHaveCount(0)
  await expect(page.getByText("search.web", { exact: false })).toHaveCount(0)
})
