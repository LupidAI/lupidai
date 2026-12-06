"use client"

import * as React from "react"
import { Check, Copy, type LucideIcon } from "lucide-react"

import { cn } from "@/lib/utils"

/* ── CopyValueButton ────────────────────────────────────────────────────
   Small icon button that copies a literal value (ID, hash, command).
   Shared by KeyValueList rows and EntityLink. Never throws: a blocked
   clipboard just leaves the icon unchanged. */

export interface CopyValueButtonProps {
  value: string
  /** Accessible name, e.g. "Copy device ID". */
  label?: string
  className?: string
  testId?: string
}

export function CopyValueButton({
  value,
  label = "Copy",
  className,
  testId,
}: CopyValueButtonProps) {
  const [copied, setCopied] = React.useState(false)
  const timer = React.useRef<ReturnType<typeof setTimeout> | null>(null)

  React.useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current)
  }, [])

  const onClick = React.useCallback(
    async (e: React.MouseEvent<HTMLButtonElement>) => {
      e.preventDefault()
      e.stopPropagation()
      try {
        await navigator.clipboard.writeText(value)
        setCopied(true)
        if (timer.current) clearTimeout(timer.current)
        timer.current = setTimeout(() => setCopied(false), 1500)
      } catch {
        // Clipboard unavailable (insecure context / permission denied).
      }
    },
    [value],
  )

  const Icon = copied ? Check : Copy
  return (
    <button
      type="button"
      onClick={onClick}
      aria-label={copied ? "Copied" : label}
      title={copied ? "Copied" : label}
      data-testid={testId}
      data-copied={copied ? "true" : undefined}
      className={cn(
        "inline-flex size-6 shrink-0 items-center justify-center rounded-md text-fg-tertiary transition-colors hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
        className,
      )}
    >
      <Icon className="size-3.5" aria-hidden />
    </button>
  )
}

/* ── KeyValueList ───────────────────────────────────────────────────────
   The detail-view primitive (UX plan §2 principle 6, §5). Labels are
   sans meta in fg-secondary; values are body text, monospace only when
   the item says it's a literal machine value. Missing values read
   "Not reported" in italic fg-tertiary instead of a bare dash. */

export interface KeyValueItem {
  label: string
  value: React.ReactNode
  /** 16px concept icon before the label (use lib/entity-icons). */
  icon?: LucideIcon
  /** `true` copies the value (when it's a string/number); a string copies that text. */
  copy?: boolean | string
  /** Render the value in monospace — only for IDs, hashes, commands. */
  mono?: boolean
  /** Text shown when the value is empty. Defaults to "Not reported". */
  empty?: string
  testId?: string
}

export type KeyValueLayout = "horizontal" | "stacked"

export interface KeyValueListProps {
  items: KeyValueItem[]
  /** Number of columns from `md` up (1–3). Defaults to 1. */
  columns?: 1 | 2 | 3
  /** `horizontal`: label left, value right. `stacked`: label above value. */
  layout?: KeyValueLayout
  className?: string
  testId?: string
}

export const KV_EMPTY_LABEL = "Not reported"

function isEmptyValue(value: React.ReactNode): boolean {
  if (value === null || value === undefined || value === false) return true
  if (typeof value === "string") {
    const v = value.trim()
    return v === "" || v === "—" || v === "-"
  }
  if (Array.isArray(value)) return value.length === 0
  return false
}

function copyText(item: KeyValueItem): string | null {
  if (typeof item.copy === "string") return item.copy || null
  if (item.copy !== true) return null
  if (typeof item.value === "string" || typeof item.value === "number") {
    return String(item.value)
  }
  return null
}

const COLUMN_CLASS: Record<1 | 2 | 3, string> = {
  1: "grid-cols-1",
  2: "grid-cols-1 md:grid-cols-2",
  3: "grid-cols-1 md:grid-cols-2 xl:grid-cols-3",
}

export function KeyValueList({
  items,
  columns = 1,
  layout = "horizontal",
  className,
  testId,
}: KeyValueListProps) {
  return (
    <dl
      data-slot="key-value-list"
      data-layout={layout}
      data-testid={testId}
      className={cn("grid gap-x-8 gap-y-3", COLUMN_CLASS[columns], className)}
    >
      {items.map((item, i) => {
        const empty = isEmptyValue(item.value)
        const toCopy = empty ? null : copyText(item)
        const Icon = item.icon
        return (
          <div
            key={`${item.label}-${i}`}
            data-slot="key-value-item"
            data-testid={item.testId}
            className={cn(
              "min-w-0",
              layout === "horizontal"
                ? "grid grid-cols-[minmax(7rem,40%)_minmax(0,1fr)] items-baseline gap-3"
                : "flex flex-col gap-1",
            )}
          >
            <dt className="flex min-w-0 items-center gap-1.5 text-meta text-fg-secondary">
              {Icon && <Icon className="size-4 shrink-0 text-fg-tertiary" aria-hidden />}
              <span className="truncate">{item.label}</span>
            </dt>
            <dd className="flex min-w-0 items-center gap-1 text-body text-foreground">
              {empty ? (
                <span className="italic text-fg-tertiary">{item.empty ?? KV_EMPTY_LABEL}</span>
              ) : (
                <span
                  className={cn(
                    "min-w-0 break-words",
                    item.mono && "font-mono text-meta normal-case tracking-normal break-all",
                  )}
                >
                  {item.value}
                </span>
              )}
              {toCopy && (
                <CopyValueButton
                  value={toCopy}
                  label={`Copy ${item.label.toLowerCase()}`}
                  className="-my-1"
                />
              )}
            </dd>
          </div>
        )
      })}
    </dl>
  )
}
