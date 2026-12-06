"use client";

import { Clock } from "lucide-react";
import Link from "next/link";

import { Alert, AlertTitle, AlertDescription } from "@/components/ui/alert";
import { cn } from "@/lib/utils";

export interface QueuedForApprovalBannerProps {
  /** The `revision_id` from the 202 `queued_awaiting_approval` envelope. */
  revisionId: string;
  /** Link to the approvals queue (GOV-1). Omitted until that surface ships. */
  queueHref?: string;
  className?: string;
}

/**
 * Foundation B (Wave 0) — the canonical banner shown when a critical change
 * returns `202 queued_awaiting_approval` (detected via
 * {@link import("@/lib/governance").queuedRevisionId}). It makes the
 * two-person gate VISIBLE: the change is recorded but not live until a
 * different operator approves. Rendered INSTEAD OF a "Saved" toast — never
 * alongside one. Uses the amber `--audit-outcome-flag` token (pending, not a
 * deny). Consumed by the P0-6 SoD editor, SEC-3, SURF-4, ENG-5.
 */
export function QueuedForApprovalBanner({
  revisionId,
  queueHref,
  className,
}: QueuedForApprovalBannerProps) {
  return (
    <Alert
      data-testid="queued-for-approval-banner"
      // ENT-9: this banner replaces a success toast on a critical two-person
      // change — announce it to assistive tech so SR users learn the write was
      // queued, not applied. role=status + polite (non-interruptive).
      role="status"
      aria-live="polite"
      className={cn("border-[color:var(--audit-outcome-flag)]", className)}
    >
      <Clock className="text-[color:var(--audit-outcome-flag)]" />
      <AlertTitle>Change queued — awaiting a second approver</AlertTitle>
      <AlertDescription>
        <p>
          This is a two-person (segregation-of-duties) change. It was recorded
          as revision{" "}
          <code className="font-mono" data-testid="queued-for-approval-revision">
            {revisionId.slice(0, 8)}…
          </code>{" "}
          and will <strong>not take effect</strong> until a different operator
          approves it.
        </p>
        {queueHref ? (
          <Link href={queueHref} data-testid="queued-for-approval-open-queue">
            Open approvals →
          </Link>
        ) : null}
      </AlertDescription>
    </Alert>
  );
}
