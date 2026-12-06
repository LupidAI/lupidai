"use client"

/**
 * UX-18 — the project header's Suspend / Resume control.
 *
 * Suspend calls `useAgentActions(...).suspend` (POST `/agents/:id/suspend`)
 * behind an AlertDialog that names the agent and the effect. While the agent
 * is suspended the header offers "Resume" (`activate`) instead.
 *
 * The control renders nothing when suspending would have no effect:
 *   - the project has no agent,
 *   - the principal is an endpoint device agent or the endpoint project's
 *     declared placeholder agent (`endpointAgentRole` ≠ "web"): the declared
 *     agent never enforces, and device agents are managed per device,
 *   - the agent is quarantined or decommissioned (handled on the agent page),
 *   - the agent record has not loaded yet: until its status is known we
 *     cannot tell Suspend from Resume (or from "no action"), so the header
 *     shows neither rather than flashing the wrong one (W1P-T2).
 *
 * The outer component is hook-free so callers can mount it unconditionally;
 * the hooks live in `SuspendControlInner`.
 */

import { useState } from "react"
import { PlayCircle, ShieldOff } from "lucide-react"

import { ActionGate } from "@/components/action-gate"
import { endpointAgentRole } from "@/components/agent/endpoint-agent-identity"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import { useAgentActions } from "@/hooks/use-agent-actions"
import type { Agent, Project } from "@/lib/types"

interface Props {
  workspaceId: string
  project: Project
  /** The project's agent record, once loaded. */
  agent: Agent | undefined
}

export function ProjectSuspendControl({ workspaceId, project, agent }: Props) {
  const agentId = project.agent_id
  if (!agentId) return null
  if (endpointAgentRole(project.kind, agent?.framework) !== "web") return null
  // Status unknown while the agent query is in flight — render nothing.
  if (!agent) return null
  if (agent.status === "quarantined" || agent.status === "decommissioned") return null
  return (
    <SuspendControlInner
      workspaceId={workspaceId}
      projectId={project.project_id}
      agentId={agentId}
      agentName={agent.name || project.name}
      suspended={agent.status === "suspended"}
    />
  )
}

function SuspendControlInner({
  workspaceId,
  projectId,
  agentId,
  agentName,
  suspended,
}: {
  workspaceId: string
  projectId: string
  agentId: string
  agentName: string
  suspended: boolean
}) {
  const scope = { kind: "project" as const, id: projectId }
  const { suspend, activate } = useAgentActions(workspaceId, projectId, agentId, agentName)
  const [open, setOpen] = useState(false)

  if (suspended) {
    return (
      <ActionGate action="ProjectSettingsWrite" scope={scope} fallback="hide">
        <Button
          variant="outline"
          size="sm"
          data-testid="project-header-resume"
          disabled={activate.isPending}
          onClick={() => activate.mutate()}
        >
          <PlayCircle className="size-3.5" aria-hidden />
          {activate.isPending ? "Resuming…" : "Resume"}
        </Button>
      </ActionGate>
    )
  }

  return (
    <ActionGate action="ProjectSettingsWrite" scope={scope} fallback="hide">
      <Button
        variant="outline"
        size="sm"
        data-testid="project-header-suspend"
        onClick={() => setOpen(true)}
      >
        <ShieldOff className="size-3.5" aria-hidden />
        Suspend
      </Button>
      <AlertDialog open={open} onOpenChange={setOpen}>
        <AlertDialogContent data-testid="project-suspend-dialog">
          <AlertDialogHeader>
            <AlertDialogTitle>Suspend {agentName}?</AlertDialogTitle>
            <AlertDialogDescription>
              Its tokens are revoked and every action is denied until you resume it.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={suspend.isPending}>Don&apos;t suspend</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              data-testid="project-suspend-confirm"
              disabled={suspend.isPending}
              onClick={() =>
                suspend.mutate(undefined, { onSuccess: () => setOpen(false) })
              }
            >
              {suspend.isPending ? "Suspending…" : `Suspend ${agentName}`}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </ActionGate>
  )
}
