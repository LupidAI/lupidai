"use client"

/**
 * WebhookDlq — collapsed register of alert webhook deliveries that
 * failed. Entries drain on the server once a retry succeeds; this is a
 * passive status view with copy-as-JSON per entry.
 */

import { useEffect, useRef, useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Check, Copy, MailWarning, RefreshCw } from "lucide-react"

import { EmptyState } from "@/components/empty-state"
import { SectionCard } from "@/components/section-card"
import { Button } from "@/components/ui/button"
import { useProjectContext } from "@/contexts/project-context"
import { api } from "@/lib/api"
import { fmtDateTime } from "@/lib/format"
import { humanizeEventType } from "@/lib/humanize"

export function WebhookDlq() {
  const { project } = useProjectContext()
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const queryKey = ["project", project.project_id, "alerts-dlq"]
  const { data, isLoading, refetch } = useQuery({
    queryKey,
    queryFn: () => api.tenant.alerts.dlq(),
    enabled: open,
  })
  const total = data?.total ?? 0

  return (
    <SectionCard
      title="Failed webhook deliveries"
      icon={MailWarning}
      description="Alert webhooks that could not be delivered. Entries clear on their own once a retry succeeds."
      meta={
        open && data ? (
          <span className="font-sans text-meta tabular-nums text-fg-tertiary">
            {total} {total === 1 ? "failure" : "failures"}
          </span>
        ) : undefined
      }
      actions={
        <div className="flex items-center gap-1">
          {open && (
            <Button
              variant="ghost"
              size="icon-xs"
              aria-label="Refresh failed deliveries"
              onClick={() => {
                qc.invalidateQueries({ queryKey })
                void refetch()
              }}
            >
              <RefreshCw aria-hidden />
            </Button>
          )}
          <Button variant="ghost" size="xs" onClick={() => setOpen((v) => !v)} aria-expanded={open} data-testid="alerts-dlq-toggle">
            {open ? "Hide" : "Show"}
          </Button>
        </div>
      }
      contentClassName="p-0"
      testId="alerts-dlq"
    >
      {!open ? null : isLoading ? (
        <div className="space-y-px p-2">
          <div className="h-10 rounded bg-surface-2" />
          <div className="h-10 rounded bg-surface-2/70" />
        </div>
      ) : !data?.dlq?.length ? (
        <EmptyState
          variant="inline"
          tone="success"
          title="All webhook deliveries succeeded"
          description="Nothing is waiting for a retry."
          testId="alerts-dlq-empty"
        />
      ) : (
        <div>{data.dlq.map((entry, i) => <DlqEntry key={i} entry={entry} index={i} />)}</div>
      )}
    </SectionCard>
  )
}

function DlqEntry({ entry, index }: { entry: Record<string, unknown>; index: number }) {
  const [copied, setCopied] = useState(false)
  const [expanded, setExpanded] = useState(false)
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  useEffect(
    () => () => {
      if (timerRef.current) clearTimeout(timerRef.current)
    },
    [],
  )

  const ts = typeof entry.ts === "string" ? entry.ts : null
  const atype = typeof entry.alert_type === "string" ? entry.alert_type : null
  const err =
    typeof entry.error === "string" ? entry.error : typeof entry.last_error === "string" ? entry.last_error : null

  return (
    <div className="border-b border-border/60 last:border-b-0">
      <div className="flex items-center gap-3 px-4 py-2.5">
        <span className="w-6 shrink-0 font-sans text-meta tabular-nums text-fg-tertiary">#{index + 1}</span>
        {atype && <span className="flex-1 truncate font-sans text-meta text-foreground">{humanizeEventType(atype)}</span>}
        {ts && (
          <span className="shrink-0 font-mono text-meta tabular-nums text-fg-tertiary">{fmtDateTime(ts)}</span>
        )}
        <Button variant="ghost" size="xs" onClick={() => setExpanded((v) => !v)} aria-expanded={expanded}>
          {expanded ? "Collapse" : "Expand"}
        </Button>
        <Button
          variant="ghost"
          size="icon-xs"
          aria-label="Copy entry as JSON"
          onClick={() => {
            void navigator.clipboard.writeText(JSON.stringify(entry, null, 2))
            setCopied(true)
            if (timerRef.current) clearTimeout(timerRef.current)
            timerRef.current = setTimeout(() => setCopied(false), 2000)
          }}
        >
          {copied ? <Check aria-hidden className="text-status-ok-fg" /> : <Copy aria-hidden />}
        </Button>
      </div>
      {err && <p className="truncate px-4 pb-2 font-mono text-meta text-status-danger-fg">{err}</p>}
      {expanded && (
        <pre className="overflow-x-auto border-t border-border/60 bg-surface-2 px-4 py-3 font-mono text-meta leading-relaxed text-fg-secondary">
          {JSON.stringify(entry, null, 2)}
        </pre>
      )}
    </div>
  )
}
