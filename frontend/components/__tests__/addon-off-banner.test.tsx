import { describe, expect, it, vi } from "vitest"
import { render, screen } from "@testing-library/react"
import type { ReactNode } from "react"

import { AddonOffBanner, isAddonOn } from "@/components/addon-off-banner"
import type { EffectiveAddonsResponse } from "@/lib/types"

vi.mock("next/link", () => ({
  default: ({ href, children, ...rest }: { href: string; children?: ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

function addons(map: Record<string, boolean>): EffectiveAddonsResponse {
  return {
    project_id: "p-1",
    workspace_id: "ws-1",
    tenant_id: "t-1",
    addons: Object.fromEntries(Object.entries(map).map(([k, enabled]) => [k, { enabled }])),
  } as unknown as EffectiveAddonsResponse
}

describe("AddonOffBanner (W6-T9)", () => {
  it("says the add-on is off and links to turning it on", () => {
    render(
      <AddonOffBanner
        addon="addon.detection.alerts"
        label="Alerts"
        effectiveAddons={addons({})}
        enableHref="/workspaces/ws-1/projects/p-1/integrations"
      />,
    )
    const banner = screen.getByTestId("addon-off-banner")
    expect(banner).toHaveTextContent(
      "The Alerts add-on is off — nothing is collected here until you turn it on.",
    )
    expect(banner).toHaveAttribute("role", "status")
    const link = screen.getByTestId("addon-off-banner-enable")
    expect(link).toHaveTextContent("Turn on")
    expect(link).toHaveAttribute("href", "/workspaces/ws-1/projects/p-1/integrations")
  })

  it("renders nothing while the add-on is on", () => {
    const { container } = render(
      <AddonOffBanner
        addon="addon.policy.hitl"
        label="Approvals"
        effectiveAddons={addons({ "addon.policy.hitl": true })}
        enableHref="/x"
      />,
    )
    expect(container).toBeEmptyDOMElement()
  })

  it("treats a missing or disabled entry as off, like the sidebar lock", () => {
    expect(isAddonOn(addons({ a: true }), "a")).toBe(true)
    expect(isAddonOn(addons({ a: false }), "a")).toBe(false)
    expect(isAddonOn(addons({}), "a")).toBe(false)
    expect(isAddonOn(undefined, "a")).toBe(false)
  })
})
