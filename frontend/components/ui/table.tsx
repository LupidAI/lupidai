"use client"

import * as React from "react"

import { cn } from "@/lib/utils"

/**
 * Row status intent. Structurally identical to `Intent` in `lib/status.ts`
 * (UX plan §5), declared here so the primitive has no hard dependency on
 * the registry module.
 */
export type TableRowIntent =
  | "ok"
  | "warn"
  | "danger"
  | "info"
  | "neutral"
  | "pending"

export type TableDensity = "compact" | "default"

const TableDensityContext = React.createContext<TableDensity>("default")

/** 3px status accent on the row's leading edge (inset shadow on the first
 *  cell, so it never shifts column widths). `pending` shares the info hue. */
const ROW_INTENT_CLASS: Record<TableRowIntent, string> = {
  ok: "[&>td:first-child]:shadow-[inset_3px_0_0_var(--status-ok-fg)]",
  warn: "[&>td:first-child]:shadow-[inset_3px_0_0_var(--status-warn-fg)]",
  danger: "[&>td:first-child]:shadow-[inset_3px_0_0_var(--status-danger-fg)]",
  info: "[&>td:first-child]:shadow-[inset_3px_0_0_var(--status-info-fg)]",
  pending: "[&>td:first-child]:shadow-[inset_3px_0_0_var(--status-info-fg)]",
  neutral: "[&>td:first-child]:shadow-[inset_3px_0_0_var(--status-neutral-fg)]",
}

interface TableProps extends React.ComponentProps<"table"> {
  /** Row height: `compact` ≈ 36px, `default` ≈ 44px. */
  density?: TableDensity
  /** Classes for the scroll container. Give it a max height plus
   *  `overflow-auto` to make a `sticky` header stick inside it. */
  containerClassName?: string
}

function Table({
  className,
  density = "default",
  containerClassName,
  ...props
}: TableProps) {
  return (
    <TableDensityContext.Provider value={density}>
      <div
        data-slot="table-container"
        className={cn("relative w-full overflow-x-auto", containerClassName)}
      >
        <table
          data-slot="table"
          data-density={density}
          className={cn("w-full caption-bottom text-sm", className)}
          {...props}
        />
      </div>
    </TableDensityContext.Provider>
  )
}

interface TableHeaderProps extends React.ComponentProps<"thead"> {
  /** Pin the header row to the top of the nearest scroll container. */
  sticky?: boolean
}

function TableHeader({ className, sticky = false, ...props }: TableHeaderProps) {
  return (
    <thead
      data-slot="table-header"
      data-sticky={sticky ? "true" : undefined}
      className={cn(
        "[&_tr]:border-b [&_tr]:border-border [&_tr]:bg-surface-2 [&_tr:hover]:bg-surface-2",
        sticky && "sticky top-0 z-10 bg-surface-2",
        className
      )}
      {...props}
    />
  )
}

function TableBody({ className, ...props }: React.ComponentProps<"tbody">) {
  return (
    <tbody
      data-slot="table-body"
      className={cn("[&_tr:last-child]:border-0", className)}
      {...props}
    />
  )
}

function TableFooter({ className, ...props }: React.ComponentProps<"tfoot">) {
  return (
    <tfoot
      data-slot="table-footer"
      className={cn(
        "border-t bg-muted/50 font-medium [&>tr]:last:border-b-0",
        className
      )}
      {...props}
    />
  )
}

interface TableRowProps extends React.ComponentProps<"tr"> {
  /** Paints a 3px status-coloured bar on the row's leading edge. */
  statusIntent?: TableRowIntent
}

function TableRow({ className, statusIntent, ...props }: TableRowProps) {
  return (
    <tr
      data-slot="table-row"
      data-status-intent={statusIntent}
      className={cn(
        "border-b border-border/40 transition-colors duration-100 hover:bg-muted/40 data-[state=selected]:bg-muted/70",
        statusIntent && ROW_INTENT_CLASS[statusIntent],
        className
      )}
      {...props}
    />
  )
}

function TableHead({ className, ...props }: React.ComponentProps<"th">) {
  return (
    <th
      data-slot="table-head"
      className={cn(
        "h-9 px-3 text-left align-middle text-meta font-medium normal-case text-fg-secondary whitespace-nowrap [&:has([role=checkbox])]:pr-0",
        className
      )}
      {...props}
    />
  )
}

function TableCell({ className, ...props }: React.ComponentProps<"td">) {
  const density = React.useContext(TableDensityContext)
  return (
    <td
      data-slot="table-cell"
      className={cn(
        "px-3 align-middle whitespace-nowrap [&:has([role=checkbox])]:pr-0",
        density === "compact" ? "h-9 py-1.5" : "h-11 py-2.5",
        className
      )}
      {...props}
    />
  )
}

function TableCaption({
  className,
  ...props
}: React.ComponentProps<"caption">) {
  return (
    <caption
      data-slot="table-caption"
      className={cn("mt-4 text-sm text-muted-foreground", className)}
      {...props}
    />
  )
}

export {
  Table,
  TableHeader,
  TableBody,
  TableFooter,
  TableHead,
  TableRow,
  TableCell,
  TableCaption,
}
