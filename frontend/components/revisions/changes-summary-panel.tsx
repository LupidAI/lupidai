/**
 * Changes summary panel.
 *
 * Three-counter widened/narrowed/neutral summary card with a CTA
 * linking to the full diff page.
 *
 * Sources counts from `Revision.changes` (`ChangesSummary`,
 * denormalised). Empty / parent-less rows render `—` for each counter.
 */
"use client"

import { widenNote } from "@/components/revisions/revision-summary"
import Link from "next/link"
import { ArrowRight, AlertTriangle } from "lucide-react"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { buttonVariants } from "@/components/ui/button"
import { cn } from "@/lib/utils"
import type { Revision } from "@/lib/types"

interface Props {
  rev: Revision
  /**
   * Project-scoped diff route href. The page passes the resolved URL so
   * this component does not need to know about wsId / projectId.
   */
  diffHref: string
}

export function ChangesSummaryPanel({ rev, diffHref }: Props) {
  const c = rev.changes
  const isEmpty =
    c.widened === 0 && c.narrowed === 0 && c.neutral === 0 && !rev.parent_revision_id

  return (
    <Card data-testid="revision-changes-panel" className="bg-card">
      <CardHeader className="flex flex-row items-center justify-between gap-4 pb-3">
        <CardTitle className="text-sm font-medium">Changes</CardTitle>
        <Link
          href={diffHref}
          data-testid="revision-action-review-diff-inline"
          className={cn(buttonVariants({ variant: "outline", size: "sm" }))}
        >
          Open full diff
          <ArrowRight className="size-3.5" />
        </Link>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="flex items-center gap-6 text-sm">
          <Counter kind="widened" count={c.widened} isEmpty={isEmpty} />
          <Counter kind="narrowed" count={c.narrowed} isEmpty={isEmpty} />
          <Counter kind="neutral" count={c.neutral} isEmpty={isEmpty} />
        </div>
        {c.widened > 0 && (
          <p className="text-xs text-muted-foreground flex items-center gap-2">
            <AlertTriangle className="size-3.5 text-rose-600 shrink-0" />
            <span>{widenNote(c.widened)}</span>
          </p>
        )}
      </CardContent>
    </Card>
  )
}

function Counter({
  kind,
  count,
  isEmpty,
}: {
  kind: "widened" | "narrowed" | "neutral"
  count: number
  isEmpty: boolean
}) {
  const dotClass =
    kind === "widened"
      ? "bg-rose-500"
      : kind === "narrowed"
        ? "bg-emerald-500"
        : "bg-muted-foreground/60"
  return (
    <span
      data-testid={`revision-changes-${kind}`}
      className="inline-flex items-center gap-2"
    >
      <span
        aria-hidden
        className={`inline-block size-2 rounded-sm ${dotClass}`}
      />
      <span className="tabular-nums font-medium">
        {isEmpty ? "—" : count}
      </span>
      <span className="text-muted-foreground">{kind}</span>
    </span>
  )
}
