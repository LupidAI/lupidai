"use client"

/**
 * StatCard — legacy name for `<StatTile>` (components/ui/stat-tile.tsx).
 *
 * Kept so the project home, workspace home and tenant landing keep their
 * props and their `stat-card-${testId}` test-ids. New code should use
 * StatTile directly.
 *
 * `tone` is now the intent a NON-ZERO value takes (StatTile's
 * `positiveIntent`), so a 0 reads as neutral grey automatically
 * (Principle 3). `foot` renders as StatTile's sans caption (the old mono
 * uppercase foot is gone). The off-palette `indigo` tone maps to info.
 */

import type { LucideIcon } from "lucide-react"

import { StatTile, type StatIntent } from "@/components/ui/stat-tile"

export type StatTone = "green" | "blue" | "amber" | "red" | "indigo" | "neutral"

interface StatCardProps {
  icon: LucideIcon
  tone: StatTone
  value: string | number
  label: string
  foot?: string
  delta?: string
  /** Optional link to the filtered view behind the number. */
  href?: string
  /** data-testid suffix — root gets `stat-card-${testId}`. */
  testId?: string
  className?: string
}

export const STAT_TONE_INTENT: Record<StatTone, StatIntent> = {
  green: "ok",
  blue: "info",
  amber: "warn",
  red: "danger",
  indigo: "info",
  neutral: "neutral",
}

export function StatCard({
  icon,
  tone,
  value,
  label,
  foot,
  delta,
  href,
  testId,
  className,
}: StatCardProps) {
  return (
    <StatTile
      icon={icon}
      label={label}
      value={value}
      positiveIntent={STAT_TONE_INTENT[tone]}
      caption={foot}
      delta={delta}
      href={href}
      testId={testId ? `stat-card-${testId}` : "stat-card"}
      className={className}
    />
  )
}
