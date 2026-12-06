/**
 * PageSkeleton — the loading state that keeps the page chrome (Principle 10):
 * a header bar, a row of 4 stat tiles and 6 list rows.  `variant="content"`
 * drops the header, for use under an already-rendered PageHeader.
 */

import * as React from "react"

import { Skeleton } from "@/components/ui/skeleton"
import { cn } from "@/lib/utils"

export interface PageSkeletonProps {
  variant?: "page" | "content"
  className?: string
  testId?: string
}

export function PageSkeleton({
  variant = "page",
  className,
  testId = "page-skeleton",
}: PageSkeletonProps) {
  return (
    <div
      data-testid={testId}
      data-variant={variant}
      aria-busy="true"
      aria-live="polite"
      className={cn("flex flex-col gap-6", className)}
    >
      <span className="sr-only">Loading…</span>
      {variant === "page" && (
        <div className="flex items-start gap-3" data-testid={`${testId}-header`}>
          <Skeleton className="size-9 shrink-0 rounded-lg" />
          <div className="flex min-w-0 flex-1 flex-col gap-2">
            <Skeleton className="h-6 w-56 max-w-full" />
            <Skeleton className="h-4 w-96 max-w-full" />
          </div>
          <Skeleton className="hidden h-8 w-28 md:block" />
        </div>
      )}
      <div
        className="grid grid-cols-[repeat(auto-fit,minmax(200px,1fr))] gap-3"
        data-testid={`${testId}-tiles`}
      >
        {Array.from({ length: 4 }).map((_, i) => (
          <Skeleton key={i} className="h-24 rounded-lg" />
        ))}
      </div>
      <div className="flex flex-col gap-2" data-testid={`${testId}-rows`}>
        {Array.from({ length: 6 }).map((_, i) => (
          <Skeleton key={i} className="h-10 rounded-md" />
        ))}
      </div>
    </div>
  )
}
