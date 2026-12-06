"use client"

import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { RefreshCw, Trash2, Loader2 } from "lucide-react"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Skeleton } from "@/components/ui/skeleton"
import { api } from "@/lib/api"
import { fmtDateTime } from "@/lib/format"

function DlqActionButtons({ id }: { id: string }) {
  const qc = useQueryClient()

  const retryMutation = useMutation({
    mutationFn: () => api.tenant.siem.retryDlq(id),
    onSuccess: () => {
      toast.success("Event retried")
      qc.invalidateQueries({ queryKey: ["siem-dlq"] })
      qc.invalidateQueries({ queryKey: ["siem-status"] })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const discardMutation = useMutation({
    mutationFn: () => api.tenant.siem.discardDlq(id),
    onSuccess: () => {
      toast.success("Event discarded")
      qc.invalidateQueries({ queryKey: ["siem-dlq"] })
      qc.invalidateQueries({ queryKey: ["siem-status"] })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const busy = retryMutation.isPending || discardMutation.isPending

  return (
    <div className="flex items-center gap-1.5">
      <Button
        variant="outline"
        size="sm"
        className="h-7 text-xs gap-1 hover:bg-green-400/10 hover:text-emerald-700 dark:text-emerald-400 hover:border-emerald-500/30"
        onClick={() => retryMutation.mutate()}
        disabled={busy}
      >
        {retryMutation.isPending ? (
          <Loader2 className="h-3 w-3 animate-spin" />
        ) : (
          <RefreshCw className="h-3 w-3" />
        )}
        Retry
      </Button>
      <Button
        variant="outline"
        size="sm"
        className="h-7 text-xs gap-1 hover:bg-destructive/10 hover:text-destructive hover:border-destructive/30"
        onClick={() => discardMutation.mutate()}
        disabled={busy}
      >
        {discardMutation.isPending ? (
          <Loader2 className="h-3 w-3 animate-spin" />
        ) : (
          <Trash2 className="h-3 w-3" />
        )}
        Discard
      </Button>
    </div>
  )
}

export function DeadLetterQueue() {
  const qc = useQueryClient()

  const { data, isLoading, isError, refetch } = useQuery({
    queryKey: ["siem-dlq"],
    queryFn: () => api.tenant.siem.dlq(),
  })

  /* Bespoke layout — no Card+CardHeader+CardTitle+CardDescription stack
     (was generic shadcn boilerplate per the cliché audit).  Operator-
     grade DLQ panel: mono eyebrow + name + count chip + refresh in a
     single header row; table renders bare without a card wrapper so it
     shares the page chrome's surface.  Empty state is typography-only,
     no Inbox icon (icon-as-decoration anti-pattern). */

  if (isLoading) {
    return (
      <section className="space-y-4">
        <Skeleton className="h-5 w-40" />
        <div className="space-y-2">
          {Array.from({ length: 3 }).map((_, i) => (
            <Skeleton key={i} className="h-12 w-full" />
          ))}
        </div>
      </section>
    )
  }

  const entries = data?.entries ?? []
  const count = data?.total ?? entries.length

  return (
    <section className="space-y-4">
      {/* Header — mono eyebrow + name + count chip + refresh.  Replaces
          the generic CardHeader stack. */}
      <div className="flex items-end justify-between gap-4 flex-wrap">
        <div className="space-y-1">
          <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
            SIEM
          </div>
          <div className="flex items-baseline gap-2.5">
            <h2 className="text-base font-semibold tracking-tight">Dead-letter queue</h2>
            {count > 0 && (
              <span className="px-1.5 py-0.5 text-meta font-mono tabular-nums border border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400">
                {count} pending
              </span>
            )}
          </div>
          <p className="text-meta text-muted-foreground">
            Events that failed delivery to the configured SIEM. Retry replays the
            payload; discard drops it permanently.
          </p>
        </div>
        <Button
          variant="ghost"
          size="sm"
          className="text-muted-foreground hover:text-foreground gap-1.5"
          aria-label="Refresh dead-letter queue"
          onClick={() => {
            qc.invalidateQueries({ queryKey: ["siem-dlq"] })
            refetch()
          }}
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </Button>
      </div>

      {/* Body — error / empty / data */}
      {isError ? (
        <div className="border border-destructive/40 bg-destructive/5 px-4 py-3 space-y-2">
          <div className="text-eyebrow uppercase tracking-[0.04em] text-destructive">
            Error
          </div>
          <p className="text-sm text-fg-secondary">Failed to load DLQ entries.</p>
          <Button variant="outline" size="sm" onClick={() => refetch()}>Retry</Button>
        </div>
      ) : entries.length === 0 ? (
        <div className="border border-border bg-card px-4 py-6">
          <p className="text-sm text-fg-secondary">DLQ is empty.</p>
          <p className="text-meta text-muted-foreground mt-1">
            Every SIEM event in the current window has been delivered successfully.
          </p>
        </div>
      ) : (
        <div className="border border-border overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">Trigger</TableHead>
                <TableHead className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">Tenant</TableHead>
                <TableHead className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">Error</TableHead>
                <TableHead className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">Failed at</TableHead>
                <TableHead className="text-right text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {entries.map((entry) => (
                <TableRow key={entry.id}>
                  <TableCell>
                    <Badge variant="outline" className="text-xs font-mono">
                      {entry.trigger_type.replace(/_/g, " ")}
                    </Badge>
                  </TableCell>
                  <TableCell>
                    <span className="text-xs font-mono text-fg-secondary">{entry.tenant || "default"}</span>
                  </TableCell>
                  <TableCell>
                    <span
                      className="text-xs text-destructive font-mono truncate block max-w-[280px]"
                      title={entry.error}
                    >
                      {entry.error}
                    </span>
                  </TableCell>
                  <TableCell>
                    <span className="text-xs font-mono tabular-nums text-muted-foreground">
                      {fmtDateTime(entry.created_at)}
                    </span>
                  </TableCell>
                  <TableCell className="text-right">
                    <DlqActionButtons id={entry.id} />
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
