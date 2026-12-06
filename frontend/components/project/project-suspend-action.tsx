"use client"

/**
 * Suspend / Resume for the project home's ⋯ overflow menu (UX-18, W3-T3).
 *
 * The project headers render through `PageHeader`, whose overflow menu takes
 * plain `{label, onSelect, destructive, testId}` items — so the control is a
 * hook rather than a button component. It keeps the W1-T8 mutation
 * (`useAgentActions(...).suspend` / `.activate`) and the test-ids
 * (`project-header-suspend` on the menu item, `project-suspend-dialog` on
 * the confirmation) and routes the confirmation through
 * `ConfirmActionDialog` (Principle 9: destructive actions live in ⋯ menus
 * and ask first).
 *
 * Returns no actions when suspending would have no effect or can't be
 * offered yet:
 *   - the project has no agent,
 *   - the operator lacks `ProjectSettingsWrite` at project scope,
 *   - the agent record has not loaded (its status is unknown — W1P-T2),
 *   - the agent is quarantined or decommissioned (handled on the agent page),
 *   - the agent is an endpoint *device* agent (devices are suspended per
 *     device). The endpoint project's own declared agent *is* offered, with
 *     a consequence line that says devices are not affected.
 */

import { useState, type ReactNode } from "react"
import { PlayCircle, ShieldOff } from "lucide-react"

import { endpointAgentRole } from "@/components/agent/endpoint-agent-identity"
import { ConfirmActionDialog } from "@/components/confirm-action-dialog"
import type { PageHeaderOverflowAction } from "@/components/page-header"
import { useAgentActions } from "@/hooks/use-agent-actions"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import type { Agent, Project } from "@/lib/types"

export interface ProjectSuspendActionOptions {
  workspaceId: string
  project: Project
  /** The project's agent record, once loaded. */
  agent: Agent | undefined
}

export interface ProjectSuspendAction {
  /** Zero or one item: Suspend (destructive) or Resume. */
  overflowActions: PageHeaderOverflowAction[]
  /** Mount once anywhere in the page — the Suspend confirmation. */
  dialog: ReactNode
  /** `"suspended" | "quarantined"` while the agent is halted, else null. */
  haltedStatus: "suspended" | "quarantined" | null
}

export function useProjectSuspendAction({
  workspaceId,
  project,
  agent,
}: ProjectSuspendActionOptions): ProjectSuspendAction {
  const agentId = project.agent_id ?? ""
  const agentName = agent?.name || project.name
  const scope = { kind: "project" as const, id: project.project_id }
  const { actions: allowed } = useEffectiveActions(scope)
  const { suspend, activate } = useAgentActions(workspaceId, project.project_id, agentId, agentName)
  const [open, setOpen] = useState(false)

  const haltedStatus: ProjectSuspendAction["haltedStatus"] =
    agent?.status === "suspended" || agent?.status === "quarantined" ? agent.status : null

  const role = endpointAgentRole(project.kind, agent?.framework)
  const canWrite = allowed !== undefined && allowed.has("ProjectSettingsWrite")
  const offer =
    agentId !== "" &&
    canWrite &&
    agent !== undefined &&
    role !== "device" &&
    agent.status !== "quarantined" &&
    agent.status !== "decommissioned"

  const consequence: ReactNode[] = [
    "Its tokens are revoked and every action is denied until you resume it.",
  ]
  if (role === "declared") {
    consequence.push(
      "Enrolled devices are not affected — this project's declared agent does not enforce on devices.",
    )
  }

  let overflowActions: PageHeaderOverflowAction[] = []
  if (offer && agent.status === "suspended") {
    overflowActions = [
      {
        label: activate.isPending ? "Resuming…" : "Resume",
        icon: PlayCircle,
        disabled: activate.isPending,
        onSelect: () => activate.mutate(),
        testId: "project-header-resume",
      },
    ]
  } else if (offer) {
    overflowActions = [
      {
        label: "Suspend",
        icon: ShieldOff,
        destructive: true,
        onSelect: () => setOpen(true),
        testId: "project-header-suspend",
      },
    ]
  }

  const dialog = offer ? (
    <ConfirmActionDialog
      open={open}
      onOpenChange={setOpen}
      title={`Suspend ${agentName}?`}
      consequence={consequence}
      confirmLabel={`Suspend ${agentName}`}
      cancelLabel="Don't suspend"
      tone="danger"
      applies="now"
      pending={suspend.isPending}
      onConfirm={() => suspend.mutateAsync()}
      testId="project-suspend-dialog"
    />
  ) : null

  return { overflowActions, dialog, haltedStatus }
}
