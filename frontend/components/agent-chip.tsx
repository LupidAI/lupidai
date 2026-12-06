/**
 * AgentChip — static, read-only display of the project's fixed agent.
 *
 * A project contains exactly one agent (`projects.agent_id`, 1:1, minted at
 * create), so agent-selection UI inside `/workspaces/[ws]/projects/[p]/**` is
 * out of scope. This chip replaces the old `AgentPicker` dropdowns: it shows
 * the agent name + short id in the picker's closed-trigger style, with no
 * dropdown affordance.
 *
 * Not a client component — it renders no interactivity, so it can be used from
 * either a Server or Client Component.
 */

import { cn } from "@/lib/utils"

export interface AgentChipProps {
  agentId: string
  /** Display name; falls back to the short id when absent. */
  agentName?: string
  /** Forwarded so existing e2e selectors (e.g. `store-agent-picker`) resolve. */
  "data-testid"?: string
  className?: string
}

export function AgentChip({
  agentId,
  agentName,
  "data-testid": testId,
  className,
}: AgentChipProps) {
  const shortId = agentId.slice(0, 8)
  const name = agentName && agentName.trim().length > 0 ? agentName : shortId

  return (
    <div
      data-testid={testId}
      aria-label={`Project agent ${name}`}
      className={cn(
        "h-8 px-2.5 flex items-center gap-2 text-left",
        "rounded-none border border-border bg-muted/30 text-sm",
        "w-full sm:w-64",
        className,
      )}
    >
      <span className="font-medium text-foreground truncate flex-1">{name}</span>
      <span className="text-meta text-muted-foreground font-mono shrink-0">
        {shortId}
      </span>
    </div>
  )
}
