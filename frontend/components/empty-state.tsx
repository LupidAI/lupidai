"use client"
import * as React from "react"
import Link from "next/link"
import { CircleCheck, Inbox, Lock, type LucideIcon } from "lucide-react"
import { Button } from "@/components/ui/button"
import { cn } from "@/lib/utils"

// EmptyState v2 (UX-09, plan §5 / W1-T4).
//
// Empty is a designed state: it names what is absent, says why when that
// isn't obvious, and offers the next step. Anatomy:
//
//   * a 24px icon in a 48px circle tinted by `tone`
//       neutral  — the caller's icon (or an inbox) on surface-2
//       success  — a check on the ok tint ("All clear")
//       waiting  — a pulsing dot on the info tint (data is on its way)
//       locked   — a lock on surface-2 (not available on this plan / kind)
//   * title (text-subhead), description (text-body fg-secondary, ≤2 lines)
//   * a row of up to two actions (primary + secondary)
//
// There is no default eyebrow any more (the old mono "NOTHING TO SHOW" read
// as a system error). An explicit `eyebrow` is still accepted and renders as a
// sans, sentence-weight label above the title.
//
// Back-compat: `action` (one ReactNode) maps to `primaryAction`; `headline` /
// `body` / `command` / `doc` absorb the retired EmptyDoc props (0 callers when
// it was deleted), so an empty state can still show a literal command plus a
// docs link.

export type EmptyStateTone = "neutral" | "success" | "waiting" | "locked"
export type EmptyStateVariant = "page" | "panel" | "inline"

/** A described action. A ReactNode is also accepted for full control. */
export interface EmptyStateActionSpec {
  label: string
  onClick?: () => void
  /** Renders the button as a Next.js link. */
  href?: string
  icon?: LucideIcon
  testId?: string
}

export type EmptyStateAction = EmptyStateActionSpec | React.ReactNode

export interface EmptyStateProps {
  icon?: LucideIcon
  /** Required for non-success tones; `success` defaults to "All clear". */
  title?: string
  description?: React.ReactNode
  primaryAction?: EmptyStateAction
  secondaryAction?: EmptyStateAction
  tone?: EmptyStateTone
  variant?: EmptyStateVariant
  /** Optional label above the title. Rendered sans, never mono. */
  eyebrow?: string
  /** A literal command to run next (mono, selectable). */
  command?: string
  /** A docs link shown under the actions. */
  doc?: { label: string; href: string }
  className?: string
  testId?: string
  "data-testid"?: string
  /** @deprecated use `primaryAction`. */
  action?: React.ReactNode
  /** @deprecated EmptyDoc alias of `title`. */
  headline?: string
  /** @deprecated EmptyDoc alias of `description`. */
  body?: React.ReactNode
}

const TONE_DEFAULT_TITLE: Partial<Record<EmptyStateTone, string>> = {
  success: "All clear",
}

const TONE_CIRCLE: Record<EmptyStateTone, string> = {
  neutral: "bg-surface-2 text-fg-tertiary",
  success: "bg-[var(--status-ok-bg)] text-[var(--status-ok-fg)]",
  waiting: "bg-[var(--status-info-bg)] text-[var(--status-info-fg)]",
  locked: "bg-surface-2 text-fg-tertiary",
}

const VARIANT_WRAP: Record<EmptyStateVariant, string> = {
  page: "py-16 gap-4",
  panel: "py-10 gap-3",
  inline: "py-4 gap-2",
}

function isActionSpec(a: EmptyStateAction): a is EmptyStateActionSpec {
  return (
    typeof a === "object" &&
    a !== null &&
    !React.isValidElement(a) &&
    !Array.isArray(a) &&
    "label" in a &&
    typeof (a as { label: unknown }).label === "string"
  )
}

function ActionButton({
  action,
  weight,
}: {
  action: EmptyStateAction
  weight: "primary" | "secondary"
}) {
  if (!isActionSpec(action)) return action
  const Icon = action.icon
  const variant = weight === "primary" ? "default" : "outline"
  const content = (
    <>
      {Icon && <Icon className="size-3.5" aria-hidden />}
      {action.label}
    </>
  )
  if (action.href) {
    return (
      <Button
        variant={variant}
        size="sm"
        data-testid={action.testId}
        nativeButton={false}
        render={<Link href={action.href} onClick={action.onClick} />}
      >
        {content}
      </Button>
    )
  }
  return (
    <Button
      type="button"
      variant={variant}
      size="sm"
      data-testid={action.testId}
      onClick={action.onClick}
    >
      {content}
    </Button>
  )
}

function ToneGlyph({
  tone,
  icon: Icon,
  size,
}: {
  tone: EmptyStateTone
  icon?: LucideIcon
  size: "md" | "sm"
}) {
  const iconClass = size === "md" ? "size-6" : "size-4"
  let glyph: React.ReactNode
  if (tone === "waiting") {
    glyph = (
      <span className="relative flex size-2.5" aria-hidden data-testid="empty-state-waiting-dot">
        <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-[var(--status-info-fg)] opacity-60" />
        <span className="relative inline-flex size-2.5 rounded-full bg-[var(--status-info-fg)]" />
      </span>
    )
  } else {
    const Glyph = tone === "success" ? CircleCheck : tone === "locked" ? Lock : (Icon ?? Inbox)
    glyph = <Glyph className={iconClass} aria-hidden strokeWidth={1.75} />
  }
  return (
    <div
      data-slot="empty-state-icon"
      data-tone={tone}
      className={cn(
        "flex shrink-0 items-center justify-center rounded-full",
        size === "md" ? "size-12" : "size-8",
        TONE_CIRCLE[tone],
      )}
    >
      {glyph}
    </div>
  )
}

export function EmptyState({
  icon,
  title,
  description,
  primaryAction,
  secondaryAction,
  tone = "neutral",
  variant = "panel",
  eyebrow,
  command,
  doc,
  className,
  testId,
  "data-testid": dataTestId,
  action,
  headline,
  body,
}: EmptyStateProps) {
  const resolvedTitle = title ?? headline ?? TONE_DEFAULT_TITLE[tone] ?? ""
  const resolvedDescription = description ?? body
  const primary = primaryAction ?? action
  const hasActions = primary != null || secondaryAction != null
  const inline = variant === "inline"

  const text = (
    <div className={cn("flex flex-col gap-1", inline ? "items-start text-left" : "items-center")}>
      {eyebrow && (
        <p className="font-sans text-eyebrow font-semibold uppercase tracking-[0.04em] text-fg-tertiary">
          {eyebrow}
        </p>
      )}
      {resolvedTitle && (
        <p
          data-slot="empty-state-title"
          className={cn("font-semibold text-foreground", inline ? "text-body" : "text-subhead")}
        >
          {resolvedTitle}
        </p>
      )}
      {resolvedDescription != null && resolvedDescription !== "" && (
        <p
          data-slot="empty-state-description"
          className="max-w-md text-body text-fg-secondary line-clamp-2"
          title={typeof resolvedDescription === "string" ? resolvedDescription : undefined}
        >
          {resolvedDescription}
        </p>
      )}
    </div>
  )

  const extras = (
    <>
      {command && (
        <pre
          data-slot="empty-state-command"
          className="max-w-full overflow-x-auto rounded border border-border bg-surface-2 px-2.5 py-1 font-mono text-meta text-foreground select-all"
        >
          {command}
        </pre>
      )}
      {hasActions && (
        <div className={cn("flex flex-wrap items-center gap-2", !inline && "justify-center")}>
          {primary != null && <ActionButton action={primary} weight="primary" />}
          {secondaryAction != null && <ActionButton action={secondaryAction} weight="secondary" />}
        </div>
      )}
      {doc && (
        <a
          href={doc.href}
          className="text-meta text-fg-secondary underline underline-offset-[3px] decoration-border hover:text-foreground"
        >
          {doc.label} ↗
        </a>
      )}
    </>
  )

  return (
    <div
      data-testid={dataTestId ?? testId ?? "empty-state"}
      data-tone={tone}
      data-variant={variant}
      className={cn(
        "flex",
        inline
          ? "flex-row items-start text-left"
          : "flex-col items-center justify-center text-center",
        VARIANT_WRAP[variant],
        inline && "gap-3",
        className,
      )}
    >
      <ToneGlyph tone={tone} icon={icon} size={inline ? "sm" : "md"} />
      {inline ? (
        <div className="flex min-w-0 flex-col gap-2">
          {text}
          {extras}
        </div>
      ) : (
        <>
          {text}
          {extras}
        </>
      )}
    </div>
  )
}
