/**
 * Project activity page — redirect-shim test.
 *
 * The standalone activity page was folded into the project Overview. The
 * shim redirects to the real Overview route (NOT `?tab=signal`, a view that
 * does not exist). Coverage for the signal view lives in the ObservabilityPage
 * tests.
 */
import { describe, expect, it, vi } from "vitest"

vi.mock("next/navigation", () => ({
  redirect: vi.fn(),
}))

import { redirect } from "next/navigation"
import Page from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/activity/page"

describe("ProjectActivityPage (redirect shim)", () => {
  it("redirects to the project Overview /workspaces/{ws}/projects/{p}", async () => {
    await Page({ params: Promise.resolve({ ws: "ws-1", p: "p-1" }) })
    expect(redirect).toHaveBeenCalledWith("/workspaces/ws-1/projects/p-1")
  })
})
