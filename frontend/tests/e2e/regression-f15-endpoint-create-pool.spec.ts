import { test, expect } from "@playwright/test"

const WS_ID = "ed58e040-835d-47b7-a72c-ee3573ed1dad" // workspace kjh on this dev stack

test("MERGE-F15 regression — 6 endpoint-mode creates in sequence all return 201 (no AnyPool prepared-statement cache poisoning)", async ({ request }) => {
  test.setTimeout(120_000)
  for (let i = 1; i <= 6; i++) {
    const r = await request.post(`/api/v1/workspaces/${WS_ID}/projects`, {
      data: {
        name: `Regression F15 ${i} ${Date.now()}`,
        slug: `regression-f15-${i}-${Date.now()}`,
        kind: "endpoint",
        agent: { name: `reg-${i}-${Date.now() % 100000}`, purpose: "endpoint-mode device principal", framework: "endpoint", declared_tools: [], data_classes: [] },
        initial_addons: [],
        target_platforms: ["linux"],
        linux_tier_preference: "auto",
      },
    })
    const text = await r.text()
    if (r.status() !== 201) {
      console.log(`Run ${i} body:`, text.slice(0, 250))
    }
    expect(r.status(), `run ${i}: ${text.slice(0, 150)}`).toBe(201)
  }
})
