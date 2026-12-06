"use client"

/**
 * PageHeader — the one page header every console page uses (UX plan §5,
 * Principle 6: PageContainer → PageHeader → SectionCards).
 *
 * Anatomy, left to right:
 *   [icon tile]  eyebrow
 *                title  [status]
 *                description (one line, clamps at two)
 *                meta row
 *                                   [secondary] [primary] [⋯ overflow]
 *   tabs (full width, below)
 *
 * - `icon` is the page's entity icon (lib/entity-icons): 20px glyph in a 36px
 *   `bg-surface-2` tile.  Decorative — the title carries the name.
 * - `overflowActions` render a ⋯ menu.  Destructive items are always sorted
 *   last, after a separator, in the destructive colour (Principle 9 — never at
 *   primary weight next to a CTA).
 * - Below `md` the action cluster stacks under the title block.  From `md`
 *   up the row wraps: the title block keeps a 28rem basis, so a wide action
 *   cluster drops onto its own line instead of squeezing the title column
 *   (and clamping the description) — it never shrinks the title below that.
 */

import * as React from "react"
import { MoreHorizontal, type LucideIcon } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { cn } from "@/lib/utils"

/** The single allowed uppercase treatment (Principle 2): sans, 0.04em. */
export const EYEBROW_CLASS =
  "font-sans text-eyebrow font-semibold uppercase tracking-[0.04em] text-fg-tertiary"

/** A lucide icon component, or an already-rendered element. */
export type PageHeaderIcon = LucideIcon | React.ReactElement

export interface PageHeaderOverflowAction {
  label: React.ReactNode
  onSelect: () => void
  /** Rendered last, after a separator, in the destructive colour. */
  destructive?: boolean
  disabled?: boolean
  icon?: LucideIcon
  testId?: string
}

export interface PageHeaderProps {
  icon?: PageHeaderIcon
  /** Short context line above the title (e.g. "Tenant settings"). */
  eyebrow?: React.ReactNode
  title: React.ReactNode
  /** Inline next to the title: a StatusBadge, chip or dot. */
  status?: React.ReactNode
  /** One line of plain-language context.  Long explainers go in a popover. */
  description?: React.ReactNode
  /** Small secondary facts below the description (last updated, id, …). */
  meta?: React.ReactNode
  /** The one primary action; rendered rightmost before the overflow menu. */
  primaryAction?: React.ReactNode
  /** Secondary buttons, rendered before the primary action. */
  secondaryActions?: React.ReactNode
  overflowActions?: PageHeaderOverflowAction[]
  /** Accessible name of the ⋯ trigger. */
  overflowLabel?: string
  /** Sub-tab strip rendered full-width under the header. */
  tabs?: React.ReactNode
  /** Heading level; `h2` for headers nested inside an already-titled page. */
  as?: "h1" | "h2"
  /** Root test-id; sub-parts derive `<testId>-row|-actions|-overflow|-tabs`. */
  testId?: string
  className?: string
}

function renderIcon(icon: PageHeaderIcon): React.ReactNode {
  if (React.isValidElement(icon)) return icon
  const Icon = icon as LucideIcon
  return <Icon className="size-5" strokeWidth={1.75} />
}

export function PageHeader({
  icon,
  eyebrow,
  title,
  status,
  description,
  meta,
  primaryAction,
  secondaryActions,
  overflowActions,
  overflowLabel = "More actions",
  tabs,
  as: Heading = "h1",
  testId = "page-header",
  className,
}: PageHeaderProps) {
  const overflow = React.useMemo(() => {
    const items = overflowActions ?? []
    return {
      regular: items.filter((a) => !a.destructive),
      destructive: items.filter((a) => a.destructive),
    }
  }, [overflowActions])
  const hasOverflow = overflow.regular.length + overflow.destructive.length > 0
  const hasActions = Boolean(primaryAction || secondaryActions || hasOverflow)

  const renderItem = (a: PageHeaderOverflowAction, i: number) => {
    const ItemIcon = a.icon
    return (
      <DropdownMenuItem
        key={a.testId ?? i}
        variant={a.destructive ? "destructive" : "default"}
        disabled={a.disabled}
        onClick={() => a.onSelect()}
        data-testid={a.testId}
        className={cn(a.destructive && "text-destructive")}
      >
        {ItemIcon && <ItemIcon aria-hidden />}
        {a.label}
      </DropdownMenuItem>
    )
  }

  return (
    <header data-testid={testId} className={cn("flex flex-col gap-4", className)}>
      <div
        className="flex flex-col gap-3 md:flex-row md:flex-wrap md:items-start md:justify-between md:gap-x-6 md:gap-y-3"
        data-testid={`${testId}-row`}
      >
        <div className="flex min-w-0 items-start gap-3 md:flex-1 md:basis-[28rem]">
          {icon && (
            <div
              aria-hidden
              data-testid={`${testId}-icon`}
              className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-surface-2 text-fg-secondary [&_svg:not([class*='size-'])]:size-5"
            >
              {renderIcon(icon)}
            </div>
          )}
          <div className="min-w-0 space-y-1">
            {eyebrow && (
              <div className={EYEBROW_CLASS} data-testid={`${testId}-eyebrow`}>
                {eyebrow}
              </div>
            )}
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
              <Heading className="min-w-0 text-title font-display font-semibold text-foreground">
                {title}
              </Heading>
              {status && (
                <div className="flex flex-wrap items-center gap-2" data-testid={`${testId}-status`}>
                  {status}
                </div>
              )}
            </div>
            {description && (
              <p className="max-w-3xl text-body text-fg-secondary line-clamp-2">{description}</p>
            )}
            {meta && (
              <div
                className="flex flex-wrap items-center gap-x-3 gap-y-1 text-meta text-fg-secondary"
                data-testid={`${testId}-meta`}
              >
                {meta}
              </div>
            )}
          </div>
        </div>

        {hasActions && (
          <div
            className="flex max-w-full flex-wrap items-center gap-2 md:shrink-0 md:justify-end"
            data-testid={`${testId}-actions`}
          >
            {secondaryActions}
            {primaryAction}
            {hasOverflow && (
              <DropdownMenu>
                <DropdownMenuTrigger
                  render={
                    <Button
                      variant="outline"
                      size="icon"
                      aria-label={overflowLabel}
                      data-testid={`${testId}-overflow`}
                    />
                  }
                >
                  <MoreHorizontal aria-hidden />
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="w-auto min-w-44">
                  {overflow.regular.map(renderItem)}
                  {overflow.regular.length > 0 && overflow.destructive.length > 0 && (
                    <DropdownMenuSeparator data-testid={`${testId}-overflow-separator`} />
                  )}
                  {overflow.destructive.map(renderItem)}
                </DropdownMenuContent>
              </DropdownMenu>
            )}
          </div>
        )}
      </div>

      {tabs && <div data-testid={`${testId}-tabs`}>{tabs}</div>}
    </header>
  )
}
