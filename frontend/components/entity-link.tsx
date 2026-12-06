"use client"

import Link from "next/link"
import { createElement, type ReactNode } from "react"
import type { LucideProps } from "lucide-react"

import { CopyValueButton } from "@/components/ui/key-value-list"
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import { iconFor, type EntityKind, type PlaneKind } from "@/lib/entity-icons"
import { humanizeIdentifier } from "@/lib/humanize"
import { cn } from "@/lib/utils"

/**
 * Names, not IDs (UX plan §2 principle 7).
 *
 * Renders an entity as its concept icon + human name (sans), with an
 * optional secondary line. The raw ID is never the label: it's available
 * through the tooltip (mono, normal case) and, with `copyable`, a copy
 * button. When no name is known the first 8 characters of the ID stand in,
 * in mono, with the full ID in the tooltip.
 */
export interface EntityLinkProps {
  kind: EntityKind | PlaneKind | (string & {})
  id: string
  name?: string | null
  href?: string
  secondary?: ReactNode
  copyable?: boolean
  className?: string
  testId?: string
}

export const ENTITY_ID_PREVIEW_LENGTH = 8

/** The concept icon for an entity/plane kind (lib/entity-icons). */
export function EntityIcon({
  kind,
  className,
  testId,
}: {
  kind: string
  className?: string
  testId?: string
}) {
  const props: LucideProps & { "data-testid"?: string } = {
    className: cn("size-4 shrink-0 text-fg-tertiary", className),
    "aria-hidden": true,
    "data-testid": testId,
  }
  return createElement(iconFor(kind), props)
}

export function EntityLink({
  kind,
  id,
  name,
  href,
  secondary,
  copyable = false,
  className,
  testId,
}: EntityLinkProps) {
  const displayName = name?.trim()
  const hasName = Boolean(displayName)
  const shortId = humanizeIdentifier(id).slice(0, ENTITY_ID_PREVIEW_LENGTH)

  const labelClass = cn(
    "min-w-0 truncate",
    hasName ? "font-sans font-medium text-foreground" : "font-mono text-meta normal-case tracking-normal text-foreground",
    href && "rounded-sm underline-offset-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
  )
  const label = hasName ? displayName : shortId || id

  return (
    <span
      data-slot="entity-link"
      data-entity-kind={kind}
      data-entity-id={id}
      data-testid={testId}
      className={cn("inline-flex min-w-0 max-w-full items-center gap-2", className)}
    >
      <EntityIcon kind={kind} testId="entity-link-icon" />
      <span className="flex min-w-0 flex-col">
        <span className="flex min-w-0 items-center gap-1">
          <Tooltip>
            <TooltipTrigger
              render={
                href
                  ? <Link href={href} className={labelClass} data-testid="entity-link-label" />
                  : <span className={labelClass} data-testid="entity-link-label" />
              }
            >
              {label}
            </TooltipTrigger>
            <TooltipContent>
              <span className="font-mono normal-case tracking-normal" data-testid="entity-link-tooltip-id">
                {id}
              </span>
            </TooltipContent>
          </Tooltip>
          {copyable && (
            <CopyValueButton
              value={id}
              label="Copy ID"
              testId="entity-link-copy"
              className="size-5"
            />
          )}
        </span>
        {secondary != null && secondary !== "" && (
          <span className="min-w-0 truncate text-meta text-fg-secondary" data-testid="entity-link-secondary">
            {secondary}
          </span>
        )}
      </span>
    </span>
  )
}
