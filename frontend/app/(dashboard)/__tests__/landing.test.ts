/**
 * W2-T7 — `/` lands on the last-visited workspace (UX-30) and the legacy
 * redirects in next.config.ts (UX-28, UX-29).
 */
import { beforeEach, describe, expect, it, vi } from "vitest"

const redirectMock = vi.fn((url: string) => {
  throw new Error(`NEXT_REDIRECT:${url}`)
})
vi.mock("next/navigation", () => ({ redirect: (url: string) => redirectMock(url) }))

let cookieValue: string | undefined
const getMock = vi.fn((name: string) =>
  name === "lupid_last_ws" && cookieValue !== undefined ? { name, value: cookieValue } : undefined,
)
vi.mock("next/headers", () => ({ cookies: async () => ({ get: getMock }) }))

import DashboardRoot from "../page"

const WS = "7a0dcab8-67b8-456c-bb4e-4c38935d5596"

async function landing(): Promise<string> {
  await expect(DashboardRoot()).rejects.toThrow(/NEXT_REDIRECT/)
  return redirectMock.mock.calls.at(-1)?.[0] ?? ""
}

beforeEach(() => {
  redirectMock.mockClear()
  getMock.mockClear()
  cookieValue = undefined
})

describe("/ landing", () => {
  it("redirects to the last-visited workspace", async () => {
    cookieValue = WS
    expect(await landing()).toBe(`/workspaces/${WS}`)
    expect(getMock).toHaveBeenCalledWith("lupid_last_ws")
  })

  it("normalises an upper-case / URI-encoded id", async () => {
    cookieValue = encodeURIComponent(WS.toUpperCase())
    expect(await landing()).toBe(`/workspaces/${WS}`)
  })

  it("falls back to the workspace picker without a cookie", async () => {
    expect(await landing()).toBe("/workspaces")
  })

  it.each(["", "new", "../tenant", "https://evil.example", `${WS}/../../tenant`, "%E0%A4%A"])(
    "ignores a malformed cookie value %j",
    async (value) => {
      cookieValue = value
      expect(await landing()).toBe("/workspaces")
    },
  )
})

describe("next.config redirects", () => {
  async function redirects() {
    const mod = await import("../../../next.config")
    const cfg = mod.default as { redirects?: () => Promise<{ source: string; destination: string }[]> }
    if (!cfg.redirects) throw new Error("next.config has no redirects()")
    return cfg.redirects()
  }

  it("no longer bounces /agents to /workspaces (it is a real page now)", async () => {
    const r = await redirects()
    expect(r.find((x) => x.source === "/agents")).toBeUndefined()
    // /agents/[id] is never shadowed by a redirect.
    expect(r.some((x) => x.source.startsWith("/agents/:"))).toBe(false)
    expect(r.find((x) => x.source === "/agents/groups")?.destination).toBe("/tenant/groups")
  })

  it("sends both webhooks URLs to the tenant settings index", async () => {
    const r = await redirects()
    expect(r.find((x) => x.source === "/settings/webhooks")?.destination).toBe("/tenant/settings")
    expect(r.find((x) => x.source === "/tenant/settings/webhooks")?.destination).toBe("/tenant/settings")
  })

  it("sends the bare project /fleets URL to Devices without touching /fleets/:id", async () => {
    const r = await redirects()
    const fleets = r.filter((x) => x.source.includes("/fleets"))
    expect(fleets).toEqual([
      expect.objectContaining({
        source: "/workspaces/:ws/projects/:p/fleets",
        destination: "/workspaces/:ws/projects/:p/devices",
      }),
    ])
  })
})
