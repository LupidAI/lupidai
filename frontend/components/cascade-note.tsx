"use client"

/**
 * Cascade explanations.
 *
 * Two shapes, one source of copy styling:
 *
 *   - `<CascadeNote>` — the two-line info banner. Still used on workspace
 *     settings, where the banner explains what the cascade toggle below it
 *     currently does.
 *   - `<CascadeInfo>` — an (i) popover for a table header (UX-52). The
 *     members pages explain the cascade exactly once, next to the Source
 *     column, instead of a banner plus a sidebar card plus a sub-card.
 *
 * Both carry `data-testid="cascade-note"` (the explanation moved; its
 * test-id moved with it), so e2e tests can assert "the cascade is
 * explained here" at any consumer site.
 *
 * Colours come from the status tokens (`lib/status.ts`), never raw
 * Tailwind hues (Principle 3).
 */

import type { ReactNode } from "react"
import Link from "next/link"
import { Info } from "lucide-react"

import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { intentClasses } from "@/lib/status"
import { cn } from "@/lib/utils"

interface CascadeNoteProps {
  title: string
  body: ReactNode
  settingsHref?: string
  settingsLabel?: string
  tone?: "info" | "warn"
  className?: string
}

export function CascadeNote({
  title,
  body,
  settingsHref,
  settingsLabel,
  tone = "info",
  className,
}: CascadeNoteProps) {
  const intent = tone === "warn" ? "warn" : "info"

  return (
    <div
      className={cn(
        "flex gap-3 rounded-md border px-3 py-2.5",
        intentClasses(intent),
        className,
      )}
      data-testid="cascade-note"
      data-tone={tone}
    >
      <Info className="mt-0.5 size-4 shrink-0" aria-hidden />
      <div className="min-w-0 flex-1 text-sm">
        <div className="font-medium text-foreground">{title}</div>
        <div className="mt-1 text-xs leading-relaxed text-fg-secondary">
          {body}
        </div>
      </div>
      {settingsHref && settingsLabel && (
        <Link
          href={settingsHref}
          className="self-start whitespace-nowrap rounded-md border border-border bg-background px-2.5 py-1 text-xs text-fg-secondary hover:text-foreground"
          data-testid="cascade-note-action"
        >
          {settingsLabel}
        </Link>
      )}
    </div>
  )
}

interface CascadeInfoProps {
  /** Accessible name of the (i) trigger. */
  label?: string
  /** The explanation: one or two short sentences. */
  children: ReactNode
  /** Optional "where to change this" link at the bottom of the popover. */
  href?: string
  hrefLabel?: string
  testId?: string
  className?: string
}

/** Compact (i) popover that explains the cascade next to a column header. */
export function CascadeInfo({
  label = "How inherited access works",
  children,
  href,
  hrefLabel,
  testId = "cascade-note",
  className,
}: CascadeInfoProps) {
  return (
    <Popover>
      <PopoverTrigger
        render={
          <button
            type="button"
            aria-label={label}
            data-testid={testId}
            className={cn(
              "inline-flex size-5 shrink-0 items-center justify-center rounded-full text-fg-tertiary outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50",
              className,
            )}
          />
        }
      >
        <Info aria-hidden className="size-3.5" />
      </PopoverTrigger>
      <PopoverContent
        align="start"
        className="w-80 space-y-2 text-body font-normal normal-case tracking-normal text-fg-secondary"
        data-testid={`${testId}-content`}
      >
        <div>{children}</div>
        {href && hrefLabel && (
          <Link
            href={href}
            className="inline-block text-meta text-primary underline-offset-4 hover:underline"
            data-testid={`${testId}-action`}
          >
            {hrefLabel}
          </Link>
        )}
      </PopoverContent>
    </Popover>
  )
}
