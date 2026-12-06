"use client"

/**
 * SectionCard — the one content card (UX plan §5, Principle 6).
 *
 *   [icon] Title (i)  meta                         [actions]
 *   one-line description
 *   ─────────────────────────────────────────────────────────
 *   children
 *   ─────────────────────────────────────────────────────────
 *   footer
 *
 * - `info` is for long explainers: it renders an (i) popover next to the
 *   title instead of a paragraph above the content (Principle 1).
 * - `collapsible` puts a disclosure button (`aria-expanded`/`aria-controls`)
 *   inside the title heading (WAI disclosure pattern — the heading stays in
 *   heading navigation); the body stays mounted (hidden) so its queries and
 *   local state survive a collapse.
 * - `testId` is the root test-id (default `section-card`); sub-parts derive
 *   `<testId>-toggle|-info|-content|-footer`.
 */

import * as React from "react"
import { ChevronDown, Info, type LucideIcon } from "lucide-react"

import {
  Card,
  CardContent,
  CardFooter,
  CardHeader,
} from "@/components/ui/card"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { cn } from "@/lib/utils"

export type SectionCardIcon = LucideIcon | React.ReactElement

export interface SectionCardProps {
  title: React.ReactNode
  icon?: SectionCardIcon
  /** One line of `text-meta` context under the title. */
  description?: React.ReactNode
  /** Long explainer, shown in an (i) popover next to the title. */
  info?: React.ReactNode
  /** Small inline fact next to the title (a count, a timestamp, a badge). */
  meta?: React.ReactNode
  /** Header-right actions (a "View all" link, a button, a menu). */
  actions?: React.ReactNode
  footer?: React.ReactNode
  collapsible?: boolean
  /** Initial open state when `collapsible`; default true. */
  defaultOpen?: boolean
  /** Element for the title; `div` keeps legacy cards heading-free. */
  titleAs?: "h2" | "h3" | "h4" | "div"
  testId?: string
  className?: string
  headerClassName?: string
  contentClassName?: string
  children?: React.ReactNode
}

function renderIcon(icon: SectionCardIcon): React.ReactNode {
  if (React.isValidElement(icon)) return icon
  const Icon = icon as LucideIcon
  return <Icon className="size-4" strokeWidth={1.75} />
}

export function SectionCard({
  title,
  icon,
  description,
  info,
  meta,
  actions,
  footer,
  collapsible = false,
  defaultOpen = true,
  titleAs: TitleTag = "h3",
  testId = "section-card",
  className,
  headerClassName,
  contentClassName,
  children,
}: SectionCardProps) {
  const [open, setOpen] = React.useState(defaultOpen)
  const contentId = React.useId()
  const expanded = !collapsible || open

  const iconEl = icon ? (
    <span
      aria-hidden
      className="flex shrink-0 items-center text-fg-secondary [&_svg:not([class*='size-'])]:size-4"
    >
      {renderIcon(icon)}
    </span>
  ) : null

  const titleClass = "min-w-0 text-subhead font-semibold text-foreground"

  // Collapsible: WAI disclosure pattern — the heading stays on the outside
  // (so it remains in heading navigation) and wraps the toggle button; a
  // button may only hold phrasing content, so the heading never goes inside.
  const titleEl = collapsible ? (
    <TitleTag data-slot="card-title" className={cn(titleClass, "flex")}>
      <button
        type="button"
        aria-expanded={open}
        aria-controls={contentId}
        onClick={() => setOpen((v) => !v)}
        data-testid={`${testId}-toggle`}
        className="-mx-1 flex min-w-0 items-center gap-2 rounded-md px-1 text-left outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
      >
        <ChevronDown
          aria-hidden
          className={cn(
            "size-4 shrink-0 text-fg-tertiary transition-transform duration-150",
            !open && "-rotate-90",
          )}
        />
        {iconEl}
        <span className="min-w-0 truncate">{title}</span>
      </button>
    </TitleTag>
  ) : (
    <TitleTag data-slot="card-title" className={cn(titleClass, "truncate")}>
      {title}
    </TitleTag>
  )

  const infoLabel = typeof title === "string" ? `About ${title}` : "More information"

  return (
    <Card
      data-testid={testId}
      data-collapsible={collapsible || undefined}
      data-state={collapsible ? (open ? "open" : "closed") : undefined}
      className={cn(!expanded && "gap-0", className)}
    >
      <CardHeader className={cn("flex flex-row items-start justify-between gap-3", headerClassName)}>
        <div className="min-w-0 flex-1 space-y-0.5">
          <div className="flex min-w-0 items-center gap-2">
            {collapsible ? (
              titleEl
            ) : (
              <>
                {iconEl}
                {titleEl}
              </>
            )}
            {info && (
              <Popover>
                <PopoverTrigger
                  render={
                    <button
                      type="button"
                      aria-label={infoLabel}
                      data-testid={`${testId}-info`}
                      className="inline-flex size-5 shrink-0 items-center justify-center rounded-full text-fg-tertiary outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50"
                    />
                  }
                >
                  <Info aria-hidden className="size-3.5" />
                </PopoverTrigger>
                <PopoverContent align="start" className="w-80 text-body text-fg-secondary">
                  {info}
                </PopoverContent>
              </Popover>
            )}
            {meta && (
              <div className="flex shrink-0 items-center gap-2 text-meta text-fg-secondary">{meta}</div>
            )}
          </div>
          {description && (
            <div data-slot="card-description" className="text-meta text-fg-secondary">
              {description}
            </div>
          )}
        </div>
        {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
      </CardHeader>
      <CardContent
        id={contentId}
        hidden={!expanded}
        data-testid={`${testId}-content`}
        className={contentClassName}
      >
        {children}
      </CardContent>
      {footer && expanded && (
        <CardFooter data-testid={`${testId}-footer`}>{footer}</CardFooter>
      )}
    </Card>
  )
}
