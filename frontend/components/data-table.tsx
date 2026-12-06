"use client"

import {
  ColumnDef, flexRender, getCoreRowModel, useReactTable,
  getPaginationRowModel, getSortedRowModel, getFilteredRowModel,
  SortingState, ColumnFiltersState,
} from "@tanstack/react-table"
import { useMemo, useState, type ReactNode } from "react"
import {
  ChevronUp, ChevronDown, ChevronsUpDown,
} from "lucide-react"
import { EmptyState } from "@/components/empty-state"
import { ErrorState } from "@/components/error-state"
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
  type TableDensity, type TableRowIntent,
} from "@/components/ui/table"
import { Input } from "@/components/ui/input"
import { Skeleton } from "@/components/ui/skeleton"
import { Pagination } from "@/components/pagination"
import { cn } from "@/lib/utils"

/** Number of placeholder rows rendered while loading. */
export const DATA_TABLE_SKELETON_ROWS = 6

interface DataTableProps<T> {
  columns: ColumnDef<T>[]
  data: T[]
  isLoading?: boolean
  /** Alias of `isLoading` (UX plan §5 contract name). */
  loading?: boolean
  isError?: boolean
  onRetry?: () => void
  searchKey?: string
  searchPlaceholder?: string
  pageSize?: number
  emptyMessage?: string
  /** Replaces the default empty-state block when there are no rows. */
  emptyState?: ReactNode
  /** Per-row status → 3px coloured accent on the row's leading edge. */
  statusAccessor?: (row: T) => TableRowIntent | null | undefined
  /** Drop data columns whose every value is null, undefined, '' or '—'. */
  hideEmptyColumns?: boolean
  density?: TableDensity
}

/** A value that carries no information for the reader. */
export function isEmptyCellValue(value: unknown): boolean {
  if (value === null || value === undefined) return true
  if (typeof value === "string") {
    const v = value.trim()
    return v === "" || v === "—"
  }
  return false
}

export function DataTable<T>({
  columns,
  data,
  isLoading = false,
  loading = false,
  isError,
  onRetry,
  searchKey,
  searchPlaceholder,
  pageSize = 20,
  emptyMessage = "No matches.",
  emptyState,
  statusAccessor,
  hideEmptyColumns = false,
  density = "default",
}: DataTableProps<T>) {
  const [sorting, setSorting] = useState<SortingState>([])
  const [columnFilters, setColumnFilters] = useState<ColumnFiltersState>([])

  const busy = isLoading || loading
  const effectiveSearchKey = searchKey

  const table = useReactTable({
    data,
    columns,
    getCoreRowModel: getCoreRowModel(),
    getPaginationRowModel: getPaginationRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getFilteredRowModel: getFilteredRowModel(),
    onSortingChange: setSorting,
    onColumnFiltersChange: setColumnFilters,
    state: { sorting, columnFilters },
    initialState: { pagination: { pageSize } },
  })

  // Columns to drop because no row has a value for them. Only accessor
  // (data) columns are candidates — display columns such as row actions
  // have no value and are always kept. With no rows nothing is hidden, so
  // the header still explains what the table would contain.
  const coreRows = table.getCoreRowModel().rows
  const leafColumns = table.getAllLeafColumns()
  const hiddenColumnIds = useMemo(() => {
    const hidden = new Set<string>()
    if (!hideEmptyColumns || coreRows.length === 0) return hidden
    for (const col of leafColumns) {
      if (!col.accessorFn) continue
      if (coreRows.every(r => isEmptyCellValue(r.getValue(col.id)))) {
        hidden.add(col.id)
      }
    }
    return hidden
  }, [hideEmptyColumns, coreRows, leafColumns])

  const visibleColumnCount = Math.max(1, columns.length - hiddenColumnIds.size)

  const totalFiltered = table.getFilteredRowModel().rows.length
  const pageCount = table.getPageCount()
  const pageIndex = table.getState().pagination.pageIndex

  return (
    <div className="space-y-3">
      {/* Toolbar: search left, row count right */}
      {effectiveSearchKey && (
        <div className="flex items-center justify-between gap-3">
          <Input
            placeholder={searchPlaceholder ?? "Filter..."}
            value={(table.getColumn(effectiveSearchKey)?.getFilterValue() as string) ?? ""}
            onChange={e => table.getColumn(effectiveSearchKey!)?.setFilterValue(e.target.value)}
            className="max-w-64 h-8 text-sm"
          />
          {!busy && (
            <p className="text-meta text-fg-secondary tabular-nums shrink-0">
              {totalFiltered} {totalFiltered === 1 ? "row" : "rows"}
            </p>
          )}
        </div>
      )}

      {/* Bordered panel on the card surface; header row on surface-2
          (from the Table primitive), sentence-case meta labels. */}
      <div className="rounded-lg border border-border bg-card overflow-hidden">
        <Table density={density}>
          <TableHeader sticky>
            {table.getHeaderGroups().map(hg => (
              <TableRow key={hg.id}>
                {hg.headers.filter(h => !hiddenColumnIds.has(h.column.id)).map(h => {
                  const isSortable = h.column.getCanSort()
                  const sortDir = h.column.getIsSorted()
                  return (
                    <TableHead
                      key={h.id}
                      aria-sort={
                        !isSortable ? undefined
                          : sortDir === "asc" ? "ascending"
                          : sortDir === "desc" ? "descending"
                          : "none"
                      }
                      className={cn(
                        "select-none",
                        isSortable && "cursor-pointer hover:text-foreground transition-colors duration-100",
                        h.id === "actions" && "w-12",
                      )}
                      onClick={isSortable ? h.column.getToggleSortingHandler() : undefined}
                    >
                      <span className="inline-flex items-center gap-1">
                        {h.isPlaceholder ? null : flexRender(h.column.columnDef.header, h.getContext())}
                        {isSortable && (
                          <span className="opacity-50 ml-0.5">
                            {sortDir === "asc"  ? <ChevronUp      className="h-3 w-3" /> :
                             sortDir === "desc" ? <ChevronDown     className="h-3 w-3" /> :
                                                  <ChevronsUpDown  className="h-3 w-3" />}
                          </span>
                        )}
                      </span>
                    </TableHead>
                  )
                })}
              </TableRow>
            ))}
          </TableHeader>
          <TableBody aria-busy={busy} aria-live="polite">
            {busy ? (
              Array.from({ length: DATA_TABLE_SKELETON_ROWS }).map((_, i) => (
                <TableRow key={i} data-testid="data-table-skeleton-row" className="hover:bg-transparent">
                  {Array.from({ length: visibleColumnCount }).map((_, j) => (
                    <TableCell key={j}><Skeleton className="h-4 w-full" /></TableCell>
                  ))}
                </TableRow>
              ))
            ) : table.getRowModel().rows.length ? (
              table.getRowModel().rows.map(row => (
                <TableRow
                  key={row.id}
                  statusIntent={statusAccessor?.(row.original) ?? undefined}
                  className="cursor-default"
                >
                  {row.getVisibleCells().filter(c => !hiddenColumnIds.has(c.column.id)).map(cell => (
                    <TableCell key={cell.id}>
                      {flexRender(cell.column.columnDef.cell, cell.getContext())}
                    </TableCell>
                  ))}
                </TableRow>
              ))
            ) : isError ? (
              <TableRow className="hover:bg-transparent">
                <TableCell colSpan={visibleColumnCount} className="whitespace-normal">
                  <ErrorState onRetry={onRetry} />
                </TableCell>
              </TableRow>
            ) : (
              <TableRow className="hover:bg-transparent">
                <TableCell colSpan={visibleColumnCount} className="whitespace-normal">
                  {emptyState ?? <EmptyState title={emptyMessage} />}
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </div>

      {/* Pagination — only shown when more than one page exists.  page is
          1-based for the primitive; tanstack's pageIndex is 0-based, so we
          convert at the boundary. */}
      {pageCount > 1 && (
        <Pagination
          page={pageIndex + 1}
          pageSize={table.getState().pagination.pageSize}
          totalItems={totalFiltered}
          onPageChange={(p) => table.setPageIndex(p - 1)}
          isLoading={busy}
          className="border-t-0 px-0"
        />
      )}
    </div>
  )
}
