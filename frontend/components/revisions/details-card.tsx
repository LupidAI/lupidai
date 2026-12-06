/**
 * Revision details card.
 *
 * Right-rail metadata `<dl>` with revision id, manifest-hash (the
 * canonical-bytes attestation hex), based-on parent revision id, and
 * the proposed-via channel in plain words.
 *
 * The hero block already surfaces the submitted_by + submitted_at; this
 * card is for things you scan-with-eyes (revision identity / parent
 * chain / attestation) rather than read.
 */
"use client"

import Link from "next/link"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import type { Revision } from "@/lib/types"

interface Props {
  rev: Revision
  /** Resolved href to the parent revision page, or null if no parent. */
  parentHref: string | null
}

export function DetailsCard({ rev, parentHref }: Props) {
  return (
    <Card data-testid="revision-details-card" className="bg-card">
      <CardHeader className="pb-3">
        <CardTitle className="text-sm font-medium">Details</CardTitle>
      </CardHeader>
      <CardContent>
        <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-2 text-xs font-mono">
          <Row label="Revision id" value={rev.revision_id} mono />
          <Row label="Manifest hash" value={rev.manifest_hash_hex} mono truncate />
          <Row
            label="Based on"
            value={
              rev.parent_revision_id ? (
                parentHref ? (
                  <Link
                    href={parentHref}
                    className="text-foreground hover:underline"
                  >
                    {rev.parent_revision_id.slice(0, 8)}…
                  </Link>
                ) : (
                  <span>{rev.parent_revision_id.slice(0, 8)}…</span>
                )
              ) : (
                <span className="text-muted-foreground">—</span>
              )
            }
          />
          {/* R-7: printer version / binding mode are internal compiler terms
              and are not shown to operators. */}
          <Row label="Proposed via" value={proposedViaLabel(rev.proposed_via)} />
        </dl>
      </CardContent>
    </Card>
  )
}

/** R-7: plain label for the channel a revision was proposed through. */
export function proposedViaLabel(via: string): string {
  switch (via) {
    case "console":
      return "Console"
    case "cli":
      return "CLI (lupid revision push)"
    case "revision_rollback":
      return "Rollback"
    case "revision_emergency_rollback":
      return "Emergency rollback"
    case "":
      return "—"
    default:
      return via.replace(/_/g, " ")
  }
}

function Row({
  label,
  value,
  mono,
  truncate,
}: {
  label: string
  value: React.ReactNode
  mono?: boolean
  truncate?: boolean
}) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd
        className={
          (mono ? "font-mono " : "") +
          (truncate ? "truncate min-w-0 " : "") +
          "text-foreground"
        }
        title={typeof value === "string" ? value : undefined}
      >
        {value}
      </dd>
    </>
  )
}
