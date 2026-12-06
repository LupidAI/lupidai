"use client"
/**
 * FiringActions — action affordances for the firing-detail triage wall.
 *
 * Phase 4.5 Task 4.5.1 (additive). Ships:
 *   - "Open in audit"   — deep-link with `event_id_in` carried through.
 *   - "Suppress firing" — PATCH /alerts/:id to status="suppressed".
 *     Hidden when the firing is already suppressed.
 *
 * Not yet wired (each blocked on a backend gap):
 *   - "Approve HITL"  — no `hitl_request_id` on the firing payload.
 *   - "Suspend agent" — no `agent_id` on the firing payload (only `device_id`).
 *   - "Mute rule 30m" — no `api.rules.mute(...)` endpoint.
 */
import Link from "next/link"
import { useMutation, useQueryClient } from "@tanstack/react-query"

import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import type { ProjectFiringDetail } from "@/lib/types"

export interface FiringActionsProps {
  firing: ProjectFiringDetail
  workspaceId: string
  projectId: string
}

const EVENT_ID_CAP = 200

const BUTTON_BASE_CLASSES =
  "inline-flex h-8 items-center justify-center rounded-md border border-input bg-background px-3 text-xs font-medium shadow-sm hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50"

export function FiringActions({
  firing,
  workspaceId,
  projectId,
}: FiringActionsProps) {
  const queryClient = useQueryClient()
  const eventIds = (firing.contributing_event_ids ?? []).slice(0, EVENT_ID_CAP)
  const audit = new URL(
    `/workspaces/${encodeURIComponent(workspaceId)}/projects/${encodeURIComponent(projectId)}/audit`,
    "http://placeholder",
  )
  if (eventIds.length > 0) {
    audit.searchParams.set("event_id_in", eventIds.join(","))
  }
  const auditHref = `${audit.pathname}${audit.search}`

  const suppressMutation = useMutation({
    mutationFn: () =>
      api.alerts.suppress(workspaceId, projectId, firing.alert_id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["alerts"] })
      queryClient.invalidateQueries({
        queryKey: ["project-firing", workspaceId, projectId, firing.alert_id],
      })
    },
  })

  const alreadySuppressed = firing.status === "suppressed"

  // TODO(#firing-actions-hitl): wire "Approve HITL" once the firing
  // payload carries a HITL request id (or the alerts API exposes a
  // lookup endpoint resolving rule_id → pending HITL requests).
  //
  // TODO(#firing-actions-suspend): wire "Suspend agent" once the firing
  // payload exposes an agent_id (today it only carries device_id, which
  // can map to multiple agents).
  //
  // TODO(#firing-actions-mute): wire "Mute rule 30m" once a mute-rule
  // endpoint exists (no `api.rules.mute(...)` today).

  return (
    <div
      data-testid="firing-actions"
      className="flex flex-wrap items-center justify-end gap-2"
    >
      {!alreadySuppressed && (
        <button
          type="button"
          data-testid="firing-actions-suppress"
          disabled={suppressMutation.isPending}
          onClick={() => {
            if (suppressMutation.isPending) return
            if (
              typeof window !== "undefined" &&
              !window.confirm(
                "Suppress this firing? Future occurrences of the rule are unaffected.",
              )
            ) {
              return
            }
            suppressMutation.mutate()
          }}
          className={BUTTON_BASE_CLASSES}
        >
          {suppressMutation.isPending ? "Suppressing…" : "Suppress firing"}
        </button>
      )}
      <Link
        data-testid="firing-actions-open-in-audit"
        href={auditHref}
        className={cn(BUTTON_BASE_CLASSES)}
      >
        Open in audit
      </Link>
    </div>
  )
}
