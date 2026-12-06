"use client"

/**
 * Shared card chrome for project-home cards.
 *
 * Thin alias of `<SectionCard>` (components/section-card.tsx) with three
 * legacy slots:
 *   - `title`    — card title (required)
 *   - `subtitle` — optional one-liner under the title
 *   - `cta`      — optional inline CTA (e.g. "View all →") rendered in
 *                  the header right
 *
 * Used by RecentActivityCard, HealthCard, AlertsCard, HitlCard. Keeps
 * those cards consistent in spacing + typography so the dashboard reads
 * as a single composed surface.
 */

import type { ReactNode } from "react"

import { SectionCard } from "@/components/section-card"
import { cn } from "@/lib/utils"

interface DashboardCardProps {
  title: ReactNode
  subtitle?: ReactNode
  cta?: ReactNode
  children: ReactNode
  className?: string
  /** data-testid suffix; the card root gets `dashboard-card-<testid>`. */
  testId?: string
}

export function DashboardCard({
  title,
  subtitle,
  cta,
  children,
  className,
  testId,
}: DashboardCardProps) {
  return (
    <SectionCard
      title={title}
      description={subtitle}
      actions={cta}
      titleAs="div"
      className={cn("h-full", className)}
      testId={testId ? `dashboard-card-${testId}` : "dashboard-card"}
    >
      {children}
    </SectionCard>
  )
}
