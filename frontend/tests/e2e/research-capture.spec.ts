import { test } from "@playwright/test"

/**
 * One-shot screenshot capture across every major Lupid UI surface.
 * Output to /tmp/current_ui/<surface>.png at viewport 1440x900.
 * Targets real data on the local docker stack.
 */

const WS_KJH = "ed58e040-835d-47b7-a72c-ee3573ed1dad"          // single-project workspace
const WS_ACME_ENG = "aa111111-aaaa-4aaa-aaaa-100000000001"     // multi-project workspace
const PRJ_AGENT_TEST = "3cc76707-93f8-44bf-8020-254d1fb23722"  // kjh / test (agent)
const PRJ_AGENT_API = "a1111111-aaaa-4aaa-1111-100000000001"   // acme-engineering / api-gateway (agent)
const PRJ_ENDPOINT = "03153626-2e44-4dc7-9be6-f80b52a1caab"    // kjh / f14-endpoint (endpoint)

async function capture(page: any, slug: string, url: string) {
  try {
    await page.goto(url, { waitUntil: "domcontentloaded", timeout: 12_000 })
    await page.waitForTimeout(1500)
    await page.screenshot({ path: `/tmp/current_ui/${slug}.png`, fullPage: false })
    console.log(`✓ ${slug.padEnd(50)} ${url}`)
  } catch (err: any) {
    console.log(`✗ ${slug.padEnd(50)} ${url} — ${err.message?.slice(0, 80)}`)
    try { await page.screenshot({ path: `/tmp/current_ui/${slug}__error.png` }) } catch {}
  }
}

test("research — capture every major surface", async ({ page }) => {
  test.setTimeout(600_000)
  page.setViewportSize({ width: 1440, height: 900 })

  const surfaces: Array<[string, string]> = [
    // Root + landing
    ["01-root", "/"],
    ["02-workspaces-grid", "/workspaces"],
    ["03-onboarding", "/onboarding"],

    // Tenant
    ["10-tenant-overview", "/tenant"],
    ["11-tenant-workspaces", "/tenant/workspaces"],
    ["12-tenant-operators", "/tenant/operators"],
    ["13-tenant-groups", "/tenant/groups"],
    ["14-tenant-audit", "/tenant/audit"],
    ["15-tenant-compliance", "/tenant/compliance"],
    ["16-tenant-billing", "/tenant/billing"],
    ["17-tenant-flight-recorder", "/tenant/flight-recorder"],
    ["18-tenant-settings", "/tenant/settings"],
    ["18b-tenant-platform-idp", "/tenant/platform/identity-provider"],
    ["18c-tenant-platform-siem", "/tenant/platform/siem"],
    ["18d-tenant-settings-retention", "/tenant/settings/retention"],
    ["18e-tenant-settings-plan", "/tenant/settings/plan"],
    ["18f-tenant-platform", "/tenant/platform"],

    // Workspace (single-project: kjh)
    ["20-ws-single-overview", `/workspaces/${WS_KJH}`],
    ["21-ws-single-posture", `/workspaces/${WS_KJH}/posture`],
    ["22-ws-single-members", `/workspaces/${WS_KJH}/members`],
    ["23-ws-single-audit", `/workspaces/${WS_KJH}/audit`],
    ["24-ws-single-access", `/workspaces/${WS_KJH}/access`],
    ["25-ws-single-addons", `/workspaces/${WS_KJH}/addons`],
    ["26-ws-single-settings", `/workspaces/${WS_KJH}/settings`],

    // Workspace (multi-project: acme-engineering)
    ["30-ws-multi-overview", `/workspaces/${WS_ACME_ENG}`],
    ["31-ws-multi-posture", `/workspaces/${WS_ACME_ENG}/posture`],
    ["32-ws-multi-audit", `/workspaces/${WS_ACME_ENG}/audit`],
    ["33-ws-multi-access", `/workspaces/${WS_ACME_ENG}/access`],

    // Project creation wizard
    ["40-wizard-step1", `/workspaces/${WS_KJH}/projects/new`],

    // Project (agent kind)
    ["50-prj-agent-overview", `/workspaces/${WS_KJH}/projects/${PRJ_AGENT_TEST}`],
    ["51-prj-agent-agent", `/workspaces/${WS_KJH}/projects/${PRJ_AGENT_TEST}/agent`],
    ["52-prj-agent-sessions", `/workspaces/${WS_KJH}/projects/${PRJ_AGENT_TEST}/sessions`],
    ["53-prj-agent-audit", `/workspaces/${WS_KJH}/projects/${PRJ_AGENT_TEST}/audit`],
    ["54-prj-agent-alerts", `/workspaces/${WS_KJH}/projects/${PRJ_AGENT_TEST}/alerts`],
    ["55-prj-agent-alert-rules", `/workspaces/${WS_KJH}/projects/${PRJ_AGENT_TEST}/alert-rules`],
    ["56-prj-agent-hitl", `/workspaces/${WS_KJH}/projects/${PRJ_AGENT_TEST}/hitl`],
    ["57-prj-agent-policies", `/workspaces/${WS_KJH}/projects/${PRJ_AGENT_TEST}/policies`],
    ["57b-prj-agent-policies-builder", `/workspaces/${WS_KJH}/projects/${PRJ_AGENT_TEST}/policies/builder`],
    ["57d-prj-agent-policies-import", `/workspaces/${WS_KJH}/projects/${PRJ_AGENT_TEST}/policies/import`],
    ["58-prj-agent-revisions", `/workspaces/${WS_KJH}/projects/${PRJ_AGENT_TEST}/revisions`],
    ["59-prj-agent-schema", `/workspaces/${WS_KJH}/projects/${PRJ_AGENT_TEST}/schema`],
    ["60-prj-agent-vault", `/workspaces/${WS_KJH}/projects/${PRJ_AGENT_TEST}/vault`],
    ["61-prj-agent-api-keys", `/workspaces/${WS_KJH}/projects/${PRJ_AGENT_TEST}/api-keys`],
    ["62-prj-agent-integrations", `/workspaces/${WS_KJH}/projects/${PRJ_AGENT_TEST}/integrations`],
    ["63-prj-agent-addons", `/workspaces/${WS_KJH}/projects/${PRJ_AGENT_TEST}/addons`],
    ["64-prj-agent-members", `/workspaces/${WS_KJH}/projects/${PRJ_AGENT_TEST}/members`],
    ["65-prj-agent-access", `/workspaces/${WS_KJH}/projects/${PRJ_AGENT_TEST}/access`],
    ["66-prj-agent-settings", `/workspaces/${WS_KJH}/projects/${PRJ_AGENT_TEST}/settings`],

    // Multi-project agent (so we see surfaces with more data)
    ["70-prj-api-overview", `/workspaces/${WS_ACME_ENG}/projects/${PRJ_AGENT_API}`],
    ["71-prj-api-audit", `/workspaces/${WS_ACME_ENG}/projects/${PRJ_AGENT_API}/audit`],
    ["72-prj-api-alerts", `/workspaces/${WS_ACME_ENG}/projects/${PRJ_AGENT_API}/alerts`],

    // Project (endpoint kind)
    ["80-prj-endpoint-overview", `/workspaces/${WS_KJH}/projects/${PRJ_ENDPOINT}`],
    ["81-prj-endpoint-devices", `/workspaces/${WS_KJH}/projects/${PRJ_ENDPOINT}/devices`],
    ["82-prj-endpoint-endpoints", `/workspaces/${WS_KJH}/projects/${PRJ_ENDPOINT}/endpoints`],
    ["83-prj-endpoint-mcp", `/workspaces/${WS_KJH}/projects/${PRJ_ENDPOINT}/mcp`],
    ["84-prj-endpoint-mcp-servers", `/workspaces/${WS_KJH}/projects/${PRJ_ENDPOINT}/mcp-servers`],
  ]

  await page.evaluate(() => document.fonts.ready).catch(() => {})
  for (const [slug, url] of surfaces) {
    await capture(page, slug, url)
  }
})
