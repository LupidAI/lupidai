/** W2-T7 (UX-22) — the bare project `/fleets` URL forwards to Devices. */
import { describe, expect, it, vi } from "vitest"

const redirectMock = vi.fn((url: string) => {
  throw new Error(`NEXT_REDIRECT:${url}`)
})
vi.mock("next/navigation", () => ({ redirect: (url: string) => redirectMock(url) }))

import ProjectFleetsIndexPage from "../page"

describe("project fleets index", () => {
  it("redirects to the project's Devices page", async () => {
    await expect(
      ProjectFleetsIndexPage({ params: Promise.resolve({ ws: "ws1", p: "p1" }) }),
    ).rejects.toThrow(/NEXT_REDIRECT/)
    expect(redirectMock).toHaveBeenCalledWith("/workspaces/ws1/projects/p1/devices")
  })
})
