/**
 * D-2 — on an endpoint project the console must show the agent that was
 * asked for, and must not present the declared project agent as an
 * unprotected agent that needs a starter policy.
 */
import { render, screen, within } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"

vi.mock("next/link", () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

import {
  EndpointAgentNotice,
  endpointAgentRole,
  agentTabHref,
} from "@/components/agent/endpoint-agent-identity"

const DEVICE_AGENTS = [
  { agent_id: "21a252e1", name: "device:lupid-local-agent", framework: "device" },
  { agent_id: "b0b0", name: "device:ip-172-31-11-49", framework: "device" },
]

describe("endpointAgentRole", () => {
  it("is 'web' outside endpoint projects", () => {
    expect(endpointAgentRole("agent", "custom")).toBe("web")
  })
  it("is 'device' for a device agent on an endpoint project", () => {
    expect(endpointAgentRole("endpoint", "device")).toBe("device")
  })
  it("is 'declared' for any other agent on an endpoint project", () => {
    expect(endpointAgentRole("endpoint", "custom")).toBe("declared")
  })
})

describe("agentTabHref", () => {
  it("keeps the requested agent when switching tabs", () => {
    expect(agentTabHref("/w/p/agent", "21a252e1", "audit")).toBe("/w/p/agent?agent=21a252e1&tab=audit")
  })
  it("omits the agent param for the project agent", () => {
    expect(agentTabHref("/w/p/agent", null, "audit")).toBe("/w/p/agent?tab=audit")
  })
})

describe("EndpointAgentNotice", () => {
  it("labels the declared agent as not enforced and links to each device agent", () => {
    render(<EndpointAgentNotice role="declared" agentHref="/w/p/agent" deviceAgents={DEVICE_AGENTS} />)
    const notice = screen.getByTestId("endpoint-declared-agent-notice")
    expect(notice).toHaveTextContent(/declared agent/i)
    expect(notice).toHaveTextContent(/not enforced here/i)
    const links = within(notice).getAllByRole("link")
    expect(links.map((l) => l.getAttribute("href"))).toEqual([
      "/w/p/agent?agent=21a252e1",
      "/w/p/agent?agent=b0b0",
    ])
    expect(links[0]).toHaveTextContent("lupid-local-agent")
    // No web-agent advice, no install-a-policy prompt.
    expect(notice.textContent).not.toMatch(/HTTPS_PROXY|starter permit|denies everything/i)
  })

  it("explains the device agent is the enforced principal", () => {
    render(<EndpointAgentNotice role="device" agentHref="/w/p/agent" deviceAgents={DEVICE_AGENTS} />)
    expect(screen.getByTestId("endpoint-device-agent-notice")).toHaveTextContent(/enforced on this device/i)
  })

  it("renders nothing for web agents", () => {
    const { container } = render(
      <EndpointAgentNotice role="web" agentHref="/w/p/agent" deviceAgents={[]} />,
    )
    expect(container).toBeEmptyDOMElement()
  })
})
