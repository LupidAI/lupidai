"use client"

/**
 * AddonOffBanner — the "this add-on is off" notice for a page that is
 * still reachable by URL while its add-on is turned off (UX plan §2
 * principle 10: unavailable features are shown with how to enable them,
 * never silently rendered as if they were collecting data).
 *
 * The sidebar already shows the item as locked; a direct visit keeps the
 * full page (history, empty states) but leads with this banner and a
 * "Turn on" link to the project's Add-ons page.
 *
 * Renders nothing while the add-on is on. The enabled check mirrors the
 * nav resolver (`lib/nav/resolve.ts::addonEnabled`): only an explicit
 * `enabled === true` counts as on, so the banner and the sidebar lock can
 * never disagree.
 */

import Link from "next/link"
import { Lock } from "lucide-react"

import { Button } from "@/components/ui/button"
import type { EffectiveAddonsResponse } from "@/lib/types"
import { cn } from "@/lib/utils"

export interface AddonOffBannerProps {
  /** Add-on key, e.g. `addon.detection.alerts`. */
  addon: string
  /** Display name used in the copy ("The Alerts add-on is off …"). */
  label: string
  effectiveAddons: EffectiveAddonsResponse | null | undefined
  /** Where the add-on is turned on (the project's Add-ons page). */
  enableHref: string
  className?: string
  testId?: string
}

/** True when the add-on is explicitly on for this project. Exported for tests. */
export function isAddonOn(
  effectiveAddons: EffectiveAddonsResponse | null | undefined,
  addon: string,
): boolean {
  return effectiveAddons?.addons?.[addon]?.enabled === true
}

export function AddonOffBanner({
  addon,
  label,
  effectiveAddons,
  enableHref,
  className,
  testId = "addon-off-banner",
}: AddonOffBannerProps) {
  if (isAddonOn(effectiveAddons, addon)) return null
  return (
    <div
      role="status"
      data-testid={testId}
      data-addon={addon}
      className={cn(
        "flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg border px-4 py-3",
        "border-status-info-border bg-status-info-bg text-status-info-fg",
        className,
      )}
    >
      <Lock aria-hidden className="size-4 shrink-0" />
      <p className="min-w-0 flex-1 text-body">
        <span className="font-medium">The {label} add-on is off</span>
        {" — nothing is collected here until you turn it on."}
      </p>
      <Button
        size="sm"
        render={<Link href={enableHref} />}
        nativeButton={false}
        data-testid={`${testId}-enable`}
        className="shrink-0"
      >
        Turn on
      </Button>
    </div>
  )
}
