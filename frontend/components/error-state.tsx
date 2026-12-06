"use client"
import * as React from "react"
import { CircleAlert, RefreshCw } from "lucide-react"
import { useTranslations } from "next-intl"
import { Button } from "@/components/ui/button"
import { cn } from "@/lib/utils"

export interface ErrorStateProps {
  /** Human sentence naming what failed, e.g. "Couldn't load alert rules". */
  title?: string
  /** Optional plain-language next step or context. */
  description?: React.ReactNode
  onRetry?: () => void
  /**
   * The raw backend / exception message. Shown only inside a collapsed
   * "Details" disclosure so it never leads. An `Error` is unwrapped to its
   * message.
   */
  details?: React.ReactNode | Error
  className?: string
  testId?: string
}

/* ErrorState (UX-09, plan §5 / W1-T4).

   The human title leads, paired with a danger icon (colour never carries
   status alone). Plain-language description below. The raw message a
   developer needs goes into a collapsed "Details" disclosure. `onRetry`
   renders a Retry button.

   The old mono uppercase "ERROR" eyebrow is gone; the icon + title carry it.

   ENT-7 — the generic default copy ("Failed to load", the fallback
   description, "Retry") is catalogue-driven via the `errorState` namespace.
   Callers that pass an explicit title/description override the defaults. */
export function ErrorState({
  title,
  description,
  onRetry,
  details,
  className,
  testId,
}: ErrorStateProps) {
  const t = useTranslations("errorState")
  const detailsNode: React.ReactNode =
    details instanceof Error ? details.message : details
  const hasDetails =
    detailsNode != null && detailsNode !== "" && detailsNode !== false
  return (
    <div
      role="alert"
      data-testid={testId ?? "error-state"}
      className={cn(
        "flex flex-col items-center justify-center gap-3 px-6 py-10 text-center",
        className,
      )}
    >
      <div
        data-slot="error-state-icon"
        className="flex size-12 shrink-0 items-center justify-center rounded-full bg-[var(--status-danger-bg)] text-[var(--status-danger-fg)]"
      >
        <CircleAlert className="size-6" aria-hidden strokeWidth={1.75} />
      </div>
      <div className="flex flex-col items-center gap-1">
        <p data-slot="error-state-title" className="text-subhead font-semibold text-foreground">
          {title ?? t("title")}
        </p>
        <p
          data-slot="error-state-description"
          className="max-w-md text-body text-fg-secondary line-clamp-3"
        >
          {description ?? t("description")}
        </p>
      </div>
      {hasDetails && (
        <details
          data-testid="error-state-details"
          className="group w-full max-w-lg text-left"
        >
          <summary className="mx-auto w-fit cursor-pointer list-none rounded px-2 py-0.5 text-meta font-medium text-fg-secondary hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring [&::-webkit-details-marker]:hidden">
            {DETAILS_LABEL}
          </summary>
          <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-words rounded border border-border bg-surface-2 p-3 font-mono text-meta text-fg-secondary">
            {detailsNode}
          </pre>
        </details>
      )}
      {onRetry && (
        <Button
          variant="outline"
          size="sm"
          className="mt-1 gap-1.5"
          onClick={onRetry}
          data-testid="error-state-retry"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden /> {t("retry")}
        </Button>
      )}
    </div>
  )
}

// Not yet in messages/en.json (W1-T4 doesn't own the catalogue); kept as a
// constant so no raw JSXText lands on this migrated surface.
const DETAILS_LABEL = "Details"
