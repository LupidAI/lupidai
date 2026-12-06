"use client"

/**
 * Inline HITL approve/deny queue.
 *
 * Top 3 pending HITL requests for the project rendered inline with
 * approve/deny buttons that call `api.hitl.decide(request_id, approved,
 * reason?)`. Below them, an "Open queue →" link to the project's full
 * `/hitl` page.
 *
 * The widget is gated on the `addon.policy.hitl` add-on being enabled
 * (same gate as the legacy `HitlCard` and the project tab strip's HITL
 * badge). When the add-on is disabled the component renders nothing.
 *
 * Approve/deny actions are gated on `ProjectRevisionApprove`, the same
 * approve-class action the backend `/hitl/requests/:id/decide` route
 * requires. Viewers (who hold only `ProjectHitlView`) see the queue but
 * not the buttons, instead of buttons that would answer 403.
 *
 * Optimistic invalidation: on success we invalidate the scoped
 * `hitlKeys.root(ws, p)` prefix (catches both this inline-queue widget and
 * the full HITL page list) plus `["project-stats"]` / `["project-badges"]`
 * for the 4-stat grid and the tab-strip badge.
 */

import Link from "next/link"
import { UserCheck } from "lucide-react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"

import { api } from "@/lib/api"
import { hitlKeys } from "@/lib/query-keys"
import { useHitlSse } from "@/hooks/use-hitl-sse"
import type { EffectiveAddonsResponse } from "@/lib/types"
import { ActionGate } from "@/components/action-gate"
import { Button } from "@/components/ui/button"

import { DashboardCard } from "./dashboard-card"

interface Props {
  projectId: string
  agentId: string | null
  workspaceId: string
  effectiveAddons: EffectiveAddonsResponse
}

const HITL_ADDON_ID = "addon.policy.hitl"

export function InlineHitlQueue({
  projectId,
  agentId,
  workspaceId,
  effectiveAddons,
}: Props) {
  const qc = useQueryClient()
  const enabled = effectiveAddons.addons?.[HITL_ADDON_ID]?.enabled === true
  const live = enabled && !!agentId

  // Real-time queue updates via the project-scoped HITL SSE stream (same
  // wiring as the full HITL page). The poll below is now just a backstop in
  // case the stream drops (HITL-FE-B).
  useHitlSse({ workspaceId, projectId, enabled: live })

  const { data, isLoading } = useQuery({
    queryKey: hitlKeys.inlineQueue(workspaceId, projectId),
    queryFn: () => api.hitl.list(workspaceId, projectId),
    enabled: live,
    refetchInterval: 60_000,
    staleTime: 15_000,
  })

  const decide = useMutation({
    mutationFn: ({
      requestId,
      approved,
    }: {
      requestId: string
      approved: boolean
    }) => api.hitl.decide(workspaceId, projectId, requestId, approved),
    onSuccess: () => {
      // Scoped to this workspace+project. `hitlKeys.root` is a prefix of both
      // `hitlKeys.list` (full HITL page) and `hitlKeys.inlineQueue` (this
      // widget), so one invalidation busts both via TanStack prefix-match.
      qc.invalidateQueries({ queryKey: hitlKeys.root(workspaceId, projectId) })
      qc.invalidateQueries({ queryKey: ["project-stats"] })
      qc.invalidateQueries({ queryKey: ["project-badges"] })
    },
  })

  if (!enabled) return null

  const pending = (data?.requests ?? [])
    .filter((r) => r.status === "pending")
    .slice(0, 3)

  const cta =
    pending.length > 0 ? (
      <span
        data-testid="hitl-queue-pending-pill"
        className="inline-flex items-center gap-1 rounded-full bg-amber-500/15 px-2 py-0.5 text-xs text-amber-700 dark:text-amber-400"
      >
        <span className="size-1.5 rounded-full bg-amber-500" aria-hidden />
        {pending.length} pending
      </span>
    ) : undefined

  const title = (
    <span className="inline-flex items-center gap-2">
      <UserCheck className="size-3.5" aria-hidden />
      HITL queue
    </span>
  )

  return (
    <DashboardCard title={title} cta={cta} testId="inline-hitl-queue">
      {isLoading ? (
        <div className="py-3 text-sm text-muted-foreground">Loading…</div>
      ) : pending.length === 0 ? (
        <div
          className="py-3 text-sm text-muted-foreground"
          data-testid="hitl-queue-empty"
        >
          No approvals pending.
        </div>
      ) : (
        <div className="flex flex-col gap-2">
          <ul
            className="flex flex-col gap-2"
            data-testid="hitl-queue-list"
          >
            {pending.map((req) => (
              <li
                key={req.request_id}
                data-testid="hitl-queue-row"
                className="flex items-center justify-between gap-2 border-b border-border pb-2 last:border-0"
              >
                <div className="min-w-0">
                  <div className="flex items-baseline gap-2">
                    <span className="truncate font-mono text-xs text-foreground">
                      {req.action || req.request_id.slice(0, 12)}
                    </span>
                  </div>
                  <div className="mt-0.5 truncate text-xs text-muted-foreground">
                    {req.resource || "—"}
                  </div>
                </div>
                <ActionGate
                  action="ProjectRevisionApprove"
                  scope={{ kind: "project", id: projectId }}
                  fallback="hide"
                >
                  <div className="flex shrink-0 gap-1">
                    <Button
                      size="sm"
                      variant="ghost"
                      data-testid={`hitl-queue-deny-${req.request_id}`}
                      disabled={decide.isPending}
                      onClick={() =>
                        decide.mutate({
                          requestId: req.request_id,
                          approved: false,
                        })
                      }
                    >
                      Deny
                    </Button>
                    <Button
                      size="sm"
                      data-testid={`hitl-queue-approve-${req.request_id}`}
                      disabled={decide.isPending}
                      onClick={() =>
                        decide.mutate({
                          requestId: req.request_id,
                          approved: true,
                        })
                      }
                    >
                      Approve
                    </Button>
                  </div>
                </ActionGate>
              </li>
            ))}
          </ul>
          <Link
            href={`/workspaces/${workspaceId}/projects/${projectId}/hitl`}
            data-testid="hitl-queue-open-all"
            className="text-xs text-muted-foreground hover:text-foreground"
          >
            Open queue →
          </Link>
        </div>
      )}
    </DashboardCard>
  )
}
