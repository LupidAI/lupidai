/**
 * Workspace firings page — Task 11.1 permanent redirect tests.
 *
 * Verifies the legacy `/workspaces/[ws]/firings` server component
 * issues a `permanentRedirect` (308) to `/workspaces/[ws]/alerts`,
 * preserving any query string verbatim.
 */
import { describe, expect, it, vi } from "vitest"

vi.mock("next/navigation", () => ({
  permanentRedirect: vi.fn(() => {
    throw new Error("REDIRECT")
  }),
}))

import { permanentRedirect } from "next/navigation"
import Page from "@/app/(dashboard)/workspaces/[ws]/firings/page"

describe("WorkspaceFiringsPage (permanent redirect to /alerts)", () => {
  it("redirects to /alerts preserving query string", async () => {
    await expect(
      Page({
        params: Promise.resolve({ ws: "ws-1" }),
        searchParams: Promise.resolve({ scope: "project:p1" }),
      }),
    ).rejects.toThrow("REDIRECT")
    expect(permanentRedirect).toHaveBeenCalledWith(
      "/workspaces/ws-1/alerts?scope=project%3Ap1",
    )
  })

  it("redirects to /alerts without query string when none provided", async () => {
    await expect(
      Page({
        params: Promise.resolve({ ws: "ws-1" }),
        searchParams: Promise.resolve({}),
      }),
    ).rejects.toThrow("REDIRECT")
    expect(permanentRedirect).toHaveBeenCalledWith("/workspaces/ws-1/alerts")
  })
})
