/**
 * N-6 — `/settings` must redirect to `/tenant/settings` instead of 404ing.
 */
import { describe, expect, it, vi } from "vitest"

const redirectMock = vi.fn()
vi.mock("next/navigation", () => ({
  redirect: (...a: unknown[]) => redirectMock(...a),
}))

import SettingsRedirectPage from "@/app/settings/page"

describe("/settings (N-6)", () => {
  it("redirects to /tenant/settings", () => {
    SettingsRedirectPage()
    expect(redirectMock).toHaveBeenCalledWith("/tenant/settings")
  })
})
