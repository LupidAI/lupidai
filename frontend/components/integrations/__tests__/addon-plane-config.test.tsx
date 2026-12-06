/**
 * AddonPlaneConfig — RTL tests (R42 Part 2, updated for INTEG-C1).
 *
 * INTEG-C1 removed the `isPreviewAddon` allowlist and the `enforcing`
 * overclaim. This module now renders ONLY a copy-paste config recipe for the
 * add-ons that have one; enforcement *posture* moved to the marketplace card
 * (driven by the backend `enforcement_status` field).
 *
 * Asserts:
 *   - The forward-proxy drawer renders the REAL PDP reverse-proxy config
 *     (the `7081/proxy/` string is present) and no "coming soon" copy.
 *   - The mcp-gateway config surfaces the agentum-mcp port (7072).
 *   - Add-ons with no recipe (framework-hooks / provider-webhooks) render
 *     nothing here — no fake config, no stray preview pill.
 */
import { render, screen } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import { AddonPlaneConfig } from "@/components/integrations/addon-plane-config"
import { getAddonPlaneMeta } from "@/components/integrations/addon-plane-meta"

describe("AddonPlaneConfig", () => {
  it("forward-proxy renders the real PDP proxy config (R22) and no coming-soon copy", () => {
    render(<AddonPlaneConfig addonId="addon.enforcement.forward-proxy" />)

    const block = screen.getByTestId(
      "addon-plane-config-addon.enforcement.forward-proxy",
    )
    expect(block).toBeInTheDocument()
    // The load-bearing assertion: the real base-URL routing endpoint.
    expect(block).toHaveTextContent("7081/proxy/")
    expect(block).toHaveTextContent("PDP_PROXY_LISTEN")
    expect(block).toHaveTextContent("AGENTUM_AUDIT_API_KEY")
    expect(block.textContent ?? "").not.toMatch(/coming soon/i)
  })

  it("mcp-gateway surfaces the agentum-mcp gateway port (7072)", () => {
    render(<AddonPlaneConfig addonId="addon.enforcement.mcp-gateway" />)
    const block = screen.getByTestId(
      "addon-plane-config-addon.enforcement.mcp-gateway",
    )
    expect(block).toHaveTextContent("7072")
  })

  it("renders nothing for add-ons without a copy-paste recipe", () => {
    const { container } = render(
      <AddonPlaneConfig addonId="addon.enforcement.framework-hooks" />,
    )
    expect(container).toBeEmptyDOMElement()
    expect(
      screen.queryByTestId(
        "addon-plane-config-addon.enforcement.framework-hooks",
      ),
    ).toBeNull()
  })

  it("getAddonPlaneMeta exposes a recipe only for the wired planes", () => {
    expect(getAddonPlaneMeta("addon.enforcement.forward-proxy")).not.toBeNull()
    expect(getAddonPlaneMeta("addon.enforcement.mcp-gateway")).not.toBeNull()
    expect(getAddonPlaneMeta("addon.policy.pii-advanced")).not.toBeNull()
    // Planned planes carry no recipe — posture lives on the card now.
    expect(getAddonPlaneMeta("addon.enforcement.framework-hooks")).toBeNull()
    expect(getAddonPlaneMeta("addon.enforcement.provider-webhooks")).toBeNull()
    expect(getAddonPlaneMeta("addon.sink.slack")).toBeNull()
  })
})
