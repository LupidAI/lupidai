"use client"

/**
 * SURF-5 — Shadow / orphan agent review + promote surface.
 *
 * Two sections on one workspace-scoped page:
 *
 *   1. Shadow agents  — tenant-aggregate unregistered agents observed at the
 *      gateway probe (`GET /shadow`). An Admin operator can PROMOTE one
 *      (`POST /shadow/{id}/promote`) to mark it as a known/registered agent.
 *      The shadow surface is tenant-wide (not workspace-scoped) on the
 *      backend — we render it here alongside orphans because operators review
 *      both "unknown, active" and "known, dormant" agents in the same pass.
 *
 *   2. Orphaned agents — registered agents in THIS workspace that have been
 *      inactive past a threshold (`GET /workspaces/{ws}/orphans`). This is a
 *      READ/REVIEW surface: the backend exposes no per-agent promote/dismiss
 *      action for orphans (only a side-effecting `/orphans/detect` that
 *      materializes alerts), so there is no per-row action here.
 *
 * Both queries poll on a 30s cadence. Empty states name the absence as a
 * system fact ("no shadow agents detected") rather than leaving the surface
 * blank — quiet ≠ blind.
 */

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useParams } from "next/navigation"
import { toast } from "sonner"
import { Ghost, UserX } from "lucide-react"

import { EmptyState } from "@/components/empty-state"
import { ErrorState } from "@/components/error-state"
import { PageOpener } from "@/components/page-opener"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { api } from "@/lib/api"
import { fmtDateTime, fmtRelative } from "@/lib/format"

const ORPHAN_THRESHOLD_DAYS = 30

function SectionSkeleton() {
  return (
    <div className="space-y-2" aria-hidden>
      {[0, 1, 2].map((i) => (
        <Skeleton key={i} className="h-10 w-full" />
      ))}
    </div>
  )
}

function ShadowSection() {
  const queryClient = useQueryClient()

  const { data, isLoading, isError, refetch } = useQuery({
    queryKey: ["shadow"],
    queryFn: () => api.shadow.list(),
    refetchInterval: 30_000,
    staleTime: 15_000,
  })

  const promoteMutation = useMutation({
    mutationFn: (shadowId: string) => api.shadow.promote(shadowId),
    onSuccess: (_res, shadowId) => {
      toast.success("Shadow agent promoted", {
        description: `${shadowId} is now a known agent.`,
      })
      queryClient.invalidateQueries({ queryKey: ["shadow"] })
      // The dashboard posture tile counts un-promoted shadow agents.
      queryClient.invalidateQueries({ queryKey: ["posture-stats"] })
    },
    onError: (err: unknown) => {
      const message = err instanceof Error ? err.message : "Promote failed"
      toast.error("Could not promote shadow agent", { description: message })
    },
  })

  // Un-promoted only: a promoted shadow agent is already a known agent.
  const pending = (data?.shadow_agents ?? []).filter((s) => !s.promoted)

  return (
    <section className="space-y-3" data-testid="shadow-agents-section">
      <div className="flex items-center gap-2">
        <Ghost className="size-4 text-muted-foreground" strokeWidth={1.75} aria-hidden />
        <h2 className="text-body font-medium text-fg-secondary">Shadow agents</h2>
        {pending.length > 0 && (
          <Badge variant="secondary" data-testid="shadow-agents-count">
            {pending.length}
          </Badge>
        )}
      </div>

      {isLoading ? (
        <SectionSkeleton />
      ) : isError ? (
        <ErrorState
          title="Failed to load shadow agents"
          description="The shadow-detection endpoint didn't return data."
          onRetry={() => refetch()}
        />
      ) : pending.length === 0 ? (
        <EmptyState
          icon={Ghost}
          eyebrow="all clear"
          title="No shadow agents detected"
          description="Every agent seen at the gateway is registered. Unregistered agents observed talking through the gateway would appear here for review."
        />
      ) : (
        <div className="overflow-x-auto border border-border">
          <Table data-testid="shadow-agents-table">
            <TableHeader>
              <TableRow>
                <TableHead>Source IP</TableHead>
                <TableHead>Framework</TableHead>
                <TableHead>Endpoint</TableHead>
                <TableHead>First seen</TableHead>
                <TableHead>Last seen</TableHead>
                <TableHead className="text-right">Requests</TableHead>
                <TableHead className="text-right">Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pending.map((s) => (
                <TableRow key={s.shadow_id} data-testid={`shadow-agent-row-${s.shadow_id}`}>
                  <TableCell className="font-mono text-body">{s.source_ip ?? "—"}</TableCell>
                  <TableCell>{s.detected_framework ?? "unknown"}</TableCell>
                  <TableCell className="max-w-[20rem] truncate font-mono text-body" title={s.endpoint}>
                    {s.endpoint ?? "—"}
                  </TableCell>
                  <TableCell title={fmtDateTime(s.first_seen)}>{fmtRelative(s.first_seen)}</TableCell>
                  <TableCell title={fmtDateTime(s.last_seen)}>{fmtRelative(s.last_seen)}</TableCell>
                  <TableCell className="text-right tabular-nums">{s.request_count}</TableCell>
                  <TableCell className="text-right">
                    <Button
                      size="sm"
                      variant="outline"
                      data-testid={`shadow-agent-promote-${s.shadow_id}`}
                      disabled={
                        promoteMutation.isPending &&
                        promoteMutation.variables === s.shadow_id
                      }
                      onClick={() => promoteMutation.mutate(s.shadow_id)}
                    >
                      Promote
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </section>
  )
}

function OrphanSection({ wsId }: { wsId: string }) {
  const { data, isLoading, isError, refetch } = useQuery({
    queryKey: ["orphans", wsId, { threshold_days: ORPHAN_THRESHOLD_DAYS }],
    queryFn: () => api.orphans.list(wsId, ORPHAN_THRESHOLD_DAYS),
    enabled: Boolean(wsId),
    refetchInterval: 30_000,
    staleTime: 15_000,
  })

  const orphans = data?.orphans ?? []

  return (
    <section className="space-y-3" data-testid="orphan-agents-section">
      <div className="flex items-center gap-2">
        <UserX className="size-4 text-muted-foreground" strokeWidth={1.75} aria-hidden />
        <h2 className="text-body font-medium text-fg-secondary">Orphaned agents</h2>
        {orphans.length > 0 && (
          <Badge variant="secondary" data-testid="orphan-agents-count">
            {orphans.length}
          </Badge>
        )}
        <span className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
          inactive &gt; {ORPHAN_THRESHOLD_DAYS}d
        </span>
      </div>

      {isLoading ? (
        <SectionSkeleton />
      ) : isError ? (
        <ErrorState
          title="Failed to load orphaned agents"
          description="The orphan-detection endpoint didn't return data."
          onRetry={() => refetch()}
        />
      ) : orphans.length === 0 ? (
        <EmptyState
          icon={UserX}
          eyebrow="all clear"
          title="No orphaned agents"
          description={`Every registered agent in this workspace has been active within the last ${ORPHAN_THRESHOLD_DAYS} days.`}
        />
      ) : (
        <div className="overflow-x-auto border border-border">
          <Table data-testid="orphan-agents-table">
            <TableHeader>
              <TableRow>
                <TableHead>Agent</TableHead>
                <TableHead>Owner</TableHead>
                <TableHead>Last active</TableHead>
                <TableHead>Registered</TableHead>
                <TableHead className="text-right">Days inactive</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {orphans.map((o) => (
                <TableRow key={o.agent_id} data-testid={`orphan-agent-row-${o.agent_id}`}>
                  <TableCell>
                    <div className="font-medium text-fg-secondary">{o.name}</div>
                    <div className="font-mono text-eyebrow text-muted-foreground">{o.agent_id}</div>
                  </TableCell>
                  <TableCell>{o.owner_email}</TableCell>
                  <TableCell title={o.last_active ? fmtDateTime(o.last_active) : "never"}>
                    {o.last_active ? fmtRelative(o.last_active) : "never"}
                  </TableCell>
                  <TableCell title={fmtDateTime(o.created_at)}>{fmtRelative(o.created_at)}</TableCell>
                  <TableCell className="text-right tabular-nums">{o.days_inactive}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      {data?.truncated && (
        <p className="text-eyebrow text-muted-foreground">
          Showing the first {orphans.length} orphaned agents — the result was truncated.
        </p>
      )}
    </section>
  )
}

export default function WorkspaceOrphansPage() {
  const params = useParams<{ ws: string }>()
  const wsId = params?.ws ?? ""

  return (
    <div className="flex flex-col gap-6" data-testid="orphans-review-page">
      <PageOpener
        eyebrow={["workspace", "review"]}
        title="Shadow & orphaned agents"
        description="Unregistered agents seen at the gateway, and registered agents that have gone dormant. Promote a shadow agent to bring it under governance."
      />
      <ShadowSection />
      <OrphanSection wsId={wsId} />
    </div>
  )
}
