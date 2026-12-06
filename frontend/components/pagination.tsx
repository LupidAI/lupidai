"use client"

import * as React from "react"
import { useCallback, useMemo } from "react"
import { ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight } from "lucide-react"
import { cn } from "@/lib/utils"

// Operator-grade pagination primitive.
//
// Replaces the per-page hand-rolled "[page 2 of 5]" or hardcoded
// "limit: 500 fetch-all" patterns scattered across the dashboard.
//
// Two modes:
//   * Server mode — caller knows totalItems (or totalPages); component
//     renders absolute "27–50 of 1,234" range and full prev/next/jump
//     controls.  Used when the API supports offset+limit + total count.
//
//   * Client mode — caller has a single fetched dataset and is paging
//     through it locally; pass `mode="client"` and the component
//     derives totalPages from items.length / pageSize.
//
// Visual register: matches /alerts FeedFooter — mono, no pill chrome,
// 2-character page-size selector, foreground-when-active.

export interface PaginationProps {
  /** 1-based current page number. */
  page: number
  pageSize: number
  /** Total items across all pages.  Undefined = page count unknown
   *  (cursor-style endpoint).  In that case prev/next operate purely
   *  on whether the current page is full. */
  totalItems?: number
  onPageChange: (page: number) => void
  pageSizeOptions?: number[]
  onPageSizeChange?: (size: number) => void
  /** When set, renders "27–50 of 1,234 {labelPlural}" instead of
   *  "27–50 of 1,234 items". */
  labelSingular?: string
  labelPlural?: string
  /** Disable controls during in-flight page transition. */
  isLoading?: boolean
  /** When true, the prev/next chevrons stay visible even at the
   *  endpoints (greyed out).  Default: hide at endpoints to reduce
   *  scan noise.  Operator preference, configurable. */
  showEndpointControls?: boolean
  className?: string
}

const DEFAULT_PAGE_SIZE_OPTIONS = [25, 50, 100, 200]

export function Pagination({
  page,
  pageSize,
  totalItems,
  onPageChange,
  pageSizeOptions = DEFAULT_PAGE_SIZE_OPTIONS,
  onPageSizeChange,
  labelSingular = "item",
  labelPlural = "items",
  isLoading = false,
  showEndpointControls = true,
  className,
}: PaginationProps) {
  const totalPages = totalItems !== undefined
    ? Math.max(1, Math.ceil(totalItems / pageSize))
    : undefined

  const fromIdx = (page - 1) * pageSize + 1
  const toIdx = totalItems !== undefined
    ? Math.min(page * pageSize, totalItems)
    : page * pageSize

  const canPrev = page > 1
  const canNext = totalPages !== undefined ? page < totalPages : true

  const handlePrev = useCallback(() => {
    if (canPrev && !isLoading) onPageChange(page - 1)
  }, [canPrev, isLoading, page, onPageChange])

  const handleNext = useCallback(() => {
    if (canNext && !isLoading) onPageChange(page + 1)
  }, [canNext, isLoading, page, onPageChange])

  const handleFirst = useCallback(() => {
    if (page !== 1 && !isLoading) onPageChange(1)
  }, [page, isLoading, onPageChange])

  const handleLast = useCallback(() => {
    if (totalPages !== undefined && page !== totalPages && !isLoading) {
      onPageChange(totalPages)
    }
  }, [page, totalPages, isLoading, onPageChange])

  // No pagination needed when there's a single page or no data.  Still
  // render the row when totalItems === 0 so empty-state pages show
  // "0 items" honestly rather than disappearing the row.
  const showJumpControls = totalPages !== undefined && totalPages > 1

  return (
    <div
      className={cn(
        "flex items-center justify-between px-3 py-1.5",
        "border-t border-border bg-muted/20",
        className,
      )}
    >
      {/* Range — "27–50 of 1,234 alerts" or "27–50 of …" if unknown */}
      <span className="text-meta font-mono text-fg-secondary tabular-nums">
        {totalItems === 0 ? (
          <>0 {labelPlural}</>
        ) : totalItems !== undefined ? (
          <>
            {fromIdx.toLocaleString()}<span className="text-fg-tertiary">–</span>{toIdx.toLocaleString()}
            {/* R95-6 — real spaces (not just margin) so the text reads "1–1 of 1". */}
            <span className="text-fg-tertiary">{" of "}</span>
            {totalItems.toLocaleString()} {totalItems === 1 ? labelSingular : labelPlural}
          </>
        ) : (
          <>
            {fromIdx.toLocaleString()}<span className="text-fg-tertiary">–</span>{toIdx.toLocaleString()}
            <span className="text-fg-tertiary">{` ${labelPlural}`}</span>
          </>
        )}
      </span>

      {/* Page-size selector + nav controls.  Right-aligned, mono,
          no pill chrome. */}
      <div className="flex items-center gap-3">
        {onPageSizeChange && (
          <PageSizeChooser
            value={pageSize}
            options={pageSizeOptions}
            onChange={onPageSizeChange}
            isLoading={isLoading}
          />
        )}

        {(showJumpControls || (totalItems === undefined && (canPrev || canNext))) && (
          <div className="flex items-center gap-px">
            {showEndpointControls && totalPages !== undefined && (
              <NavButton
                onClick={handleFirst}
                disabled={!canPrev || isLoading}
                aria-label="First page"
              >
                <ChevronsLeft className="h-3 w-3" />
              </NavButton>
            )}
            <NavButton
              onClick={handlePrev}
              disabled={!canPrev || isLoading}
              aria-label="Previous page"
            >
              <ChevronLeft className="h-3 w-3" />
            </NavButton>

            {/* Center: "page X of Y" or just "page X" when total unknown */}
            <span className="px-2 text-meta font-mono text-fg-secondary tabular-nums select-none">
              {totalPages !== undefined ? (
                <>{page}<span className="text-fg-tertiary mx-1">/</span>{totalPages}</>
              ) : (
                <>page {page}</>
              )}
            </span>

            <NavButton
              onClick={handleNext}
              disabled={!canNext || isLoading}
              aria-label="Next page"
            >
              <ChevronRight className="h-3 w-3" />
            </NavButton>
            {showEndpointControls && totalPages !== undefined && (
              <NavButton
                onClick={handleLast}
                disabled={!canNext || isLoading}
                aria-label="Last page"
              >
                <ChevronsRight className="h-3 w-3" />
              </NavButton>
            )}
          </div>
        )}
      </div>
    </div>
  )
}

function NavButton({
  children,
  onClick,
  disabled,
  ...rest
}: React.ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      className={cn(
        "size-6 inline-flex items-center justify-center",
        "text-fg-secondary hover:text-foreground hover:bg-muted/40",
        "transition-colors duration-100",
        "disabled:opacity-30 disabled:hover:bg-transparent disabled:cursor-not-allowed",
      )}
      {...rest}
    >
      {children}
    </button>
  )
}

function PageSizeChooser({
  value,
  options,
  onChange,
  isLoading,
}: {
  value: number
  options: number[]
  onChange: (n: number) => void
  isLoading: boolean
}) {
  return (
    <span className="inline-flex items-center gap-1.5 text-meta font-mono text-fg-tertiary">
      <span>per page</span>
      <span className="inline-flex items-center gap-1.5">
        {options.map(n => {
          const active = n === value
          return (
            <button
              key={n}
              type="button"
              onClick={() => onChange(n)}
              disabled={isLoading}
              className={cn(
                "tabular-nums transition-colors duration-100",
                active ? "text-foreground font-semibold" : "text-fg-tertiary hover:text-fg-secondary",
                "disabled:opacity-50 disabled:cursor-not-allowed",
              )}
              aria-pressed={active}
            >
              {n}
            </button>
          )
        })}
      </span>
    </span>
  )
}

/**
 * Companion hook — provides page+pageSize state with optional URL
 * search-params sync.  When `urlKey` is set, the state syncs to
 * `?{urlKey}=<page>&{urlKey}_size=<pageSize>` so operators can
 * bookmark and share specific page views.
 */
export interface UsePaginationOptions {
  defaultPage?: number
  defaultPageSize?: number
  /** Reset to page 1 when this dependency changes (filter changes etc.) */
  resetOn?: unknown
}

export interface UsePaginationReturn {
  page: number
  pageSize: number
  setPage: (p: number) => void
  setPageSize: (s: number) => void
  /** offset for server-side limit/offset endpoints. */
  offset: number
  /** Slice helper for client-side pagination of an in-memory array. */
  paginate: <T>(items: T[]) => T[]
}

export function usePagination({
  defaultPage = 1,
  defaultPageSize = 50,
  resetOn,
}: UsePaginationOptions = {}): UsePaginationReturn {
  const [page, setPageRaw] = React.useState(defaultPage)
  const [pageSize, setPageSizeRaw] = React.useState(defaultPageSize)

  // Reset to page 1 when filters/search change so operators don't
  // see "page 4 of 0" after narrowing filters.
  React.useEffect(() => {
    if (resetOn !== undefined) setPageRaw(1)
  }, [resetOn])

  const setPage = useCallback((p: number) => setPageRaw(Math.max(1, p)), [])
  const setPageSize = useCallback((s: number) => {
    setPageSizeRaw(s)
    setPageRaw(1) // size change resets to page 1 — operator expectation
  }, [])

  const offset = (page - 1) * pageSize

  const paginate = useCallback(<T,>(items: T[]): T[] => {
    return items.slice(offset, offset + pageSize)
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [offset, pageSize])

  return useMemo(
    () => ({ page, pageSize, setPage, setPageSize, offset, paginate }),
    [page, pageSize, setPage, setPageSize, offset, paginate],
  )
}
