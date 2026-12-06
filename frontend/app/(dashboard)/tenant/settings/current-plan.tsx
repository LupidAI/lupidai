"use client"

/**
 * Read-only "Current plan" indicator for the tenant settings header. The
 * settings page is a Server Component; this small client child reads the
 * tenant tier via `useTenantTier()` (operator-self-readable
 * `GET /tenants/:id`). No plan-change UI — billing is a v1.5 follow-up.
 *
 * The tier links to Plan & usage, the one place the plan and its limits are
 * shown in full (UX-60). Renders an em-dash while the tier is loading /
 * unavailable (fail-open, mirroring the integration-card advisory posture).
 */

import Link from "next/link"

import { useTenantTier } from "@/hooks/use-tenant-tier"

function capitalize(s: string): string {
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : ""
}

export function CurrentPlan() {
  const tier = useTenantTier()
  return (
    <p className="text-meta text-fg-secondary">
      Current plan:{" "}
      {tier ? (
        <Link
          href="/tenant/settings/plan"
          className="font-medium text-foreground underline-offset-4 hover:underline"
          data-testid="tenant-settings-tier"
        >
          {capitalize(tier)}
        </Link>
      ) : (
        <span className="font-medium text-foreground" data-testid="tenant-settings-tier">
          —
        </span>
      )}
    </p>
  )
}
