/**
 * PageContainer — the layout-owned page frame (UX plan Principle 6): one
 * gutter, one max-width and one vertical rhythm for every console page.
 *
 *   width="default" → max-w-[1440px]
 *   width="narrow"  → max-w-5xl (forms, settings)
 *   width="full"    → no max-width, gutters kept
 *   bleed           → no padding and no max-width (explorers, canvases)
 */

import * as React from "react"

import { cn } from "@/lib/utils"

export type PageContainerWidth = "default" | "narrow" | "full"

export interface PageContainerProps extends React.ComponentProps<"div"> {
  /** Edge-to-edge: drops the gutter padding and the max-width. */
  bleed?: boolean
  width?: PageContainerWidth
}

const WIDTH_CLASS: Record<PageContainerWidth, string> = {
  default: "max-w-[1440px]",
  narrow: "max-w-5xl",
  full: "max-w-none",
}

export function PageContainer({
  bleed = false,
  width = "default",
  className,
  children,
  ...props
}: PageContainerProps) {
  return (
    <div
      data-testid="page-container"
      data-width={bleed ? "bleed" : width}
      className={cn(
        "mx-auto flex w-full flex-col gap-6",
        bleed ? "max-w-none p-0" : cn(WIDTH_CLASS[width], "px-4 py-5 md:px-6"),
        className,
      )}
      {...props}
    >
      {children}
    </div>
  )
}
