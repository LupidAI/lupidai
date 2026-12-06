/**
 * D-2 — endpoint agent identity on the agent page.
 *
 * An endpoint project has two kinds of agent:
 *   - the project's declared agent (e.g. `sre-agent`), created with the
 *     project. The engine does not enforce on it;
 *   - one device agent per enrolled device (`device:<hostname>`,
 *     `framework = "device"`). This is the principal the shield-proxy
 *     enforces, and the one that holds the Cedar policy, posture and
 *     revisions.
 *
 * The agent page uses this module to show the agent that was asked for
 * (`?agent=`), to say plainly which of the two it is, and to hide the
 * web-agent panels (proxy setup, starter policy, engine sidecar) that do not
 * apply.
 */
import Link from "next/link"
import { Info, ShieldCheck } from "lucide-react"

export type EndpointAgentRole = "web" | "device" | "declared"

/** Which agent this is, from the project kind and the agent's framework. */
export function endpointAgentRole(
  projectKind: string | undefined,
  framework: string | undefined,
): EndpointAgentRole {
  if (projectKind !== "endpoint") return "web"
  return framework === "device" ? "device" : "declared"
}

/** Agent-tab URL that keeps the requested agent across tab switches. */
export function agentTabHref(
  agentHref: string,
  requestedAgentId: string | null,
  tab: string,
): string {
  const params = new URLSearchParams()
  if (requestedAgentId) params.set("agent", requestedAgentId)
  params.set("tab", tab)
  return `${agentHref}?${params.toString()}`
}

/** URL of the agent page for a specific agent of this project. */
export function agentPageHref(agentHref: string, agentId: string): string {
  return `${agentHref}?${new URLSearchParams({ agent: agentId }).toString()}`
}

export interface DeviceAgentLink {
  agent_id: string
  name: string
  framework: string
}

function deviceLabel(name: string): string {
  return name.startsWith("device:") ? name.slice("device:".length) : name
}

export function EndpointAgentNotice({
  role,
  agentHref,
  deviceAgents,
}: {
  role: EndpointAgentRole
  agentHref: string
  deviceAgents: DeviceAgentLink[]
}) {
  if (role === "web") return null

  if (role === "device") {
    return (
      <div
        data-testid="endpoint-device-agent-notice"
        className="flex items-start gap-2 rounded-none border border-emerald-500/30 bg-emerald-500/5 px-4 py-3 text-body text-fg-secondary"
      >
        <ShieldCheck className="mt-0.5 size-4 shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden />
        <p>
          This is a device agent. Its policy and posture are enforced on this
          device by the Lupid shield.
        </p>
      </div>
    )
  }

  const devices = deviceAgents.filter((a) => a.framework === "device")
  return (
    <div
      data-testid="endpoint-declared-agent-notice"
      className="flex items-start gap-2 rounded-none border border-sky-500/30 bg-sky-500/5 px-4 py-3 text-body text-fg-secondary"
    >
      <Info className="mt-0.5 size-4 shrink-0 text-sky-600 dark:text-sky-400" aria-hidden />
      <div className="space-y-1.5">
        <p>
          This is the project&apos;s declared agent. It is not enforced here:
          on an endpoint project, Lupid enforces each device&apos;s own agent,
          which holds the policy, posture and revisions.
        </p>
        {devices.length > 0 ? (
          <ul className="flex flex-wrap gap-x-4 gap-y-1">
            {devices.map((a) => (
              <li key={a.agent_id}>
                <Link
                  href={agentPageHref(agentHref, a.agent_id)}
                  className="font-medium text-primary underline-offset-2 hover:underline"
                  data-testid={`endpoint-device-agent-link-${a.agent_id}`}
                >
                  {deviceLabel(a.name)}
                </Link>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-muted-foreground">
            No device is enrolled yet. Enrol a device to get a device agent.
          </p>
        )}
      </div>
    </div>
  )
}
