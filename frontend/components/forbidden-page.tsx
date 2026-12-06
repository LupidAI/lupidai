"use client"

/**
 * In-place 403 surface for tenant-section pages the operator's role does
 * not authorize (UX-16). The caller decides whether to render it (from
 * `useAuth()`), so the surrounding chrome — sidebar, top bar, settings
 * sub-nav — stays in place and the URL does not change.
 *
 * Copy follows Principle 10: say which role is missing (via
 * `humanizeRole`, never a raw enum) and who can grant it. Platform-only
 * pages name the platform super-admin; everything else names the tenant
 * owner/admin. The "Switch workspace" escape hatch is hidden on tenant
 * routes, where switching workspace cannot restore access.
 *
 * Sibling to `<AccessDeniedPanel>`, which handles mid-session 403s from
 * queries/mutations.
 */

import Link from "next/link"
import { usePathname } from "next/navigation"
import { ShieldAlert } from "lucide-react"

import { buttonVariants } from "@/components/ui/button"
import { humanizeRole } from "@/lib/humanize"
import { WORKSPACE_PICKER_HREF } from "@/lib/nav/config"
import { cn } from "@/lib/utils"

export interface ForbiddenPageProps {
  /** Role the page needs. Defaults to the platform super-admin. */
  requiredRole?: string
  /** The signed-in operator's role, shown so they know what they have. */
  currentRole?: string | null
  /** Optional override for the heading. */
  title?: string
  testId?: string
}

function isPlatformRole(role: string): boolean {
  const key = role.trim().toLowerCase().replace(/[\s_.:-]+/g, "")
  return key === "superadmin" || key.startsWith("platform")
}

export function ForbiddenPage({
  requiredRole = "superadmin",
  currentRole,
  title,
  testId = "forbidden-page",
}: ForbiddenPageProps) {
  const pathname = usePathname() ?? ""
  const onTenantRoute = pathname.startsWith("/tenant")
  const platform = isPlatformRole(requiredRole)
  const requiredLabel = humanizeRole(requiredRole)

  const heading = title ?? (platform ? "This page is for platform operators" : "You can't view this page")
  const ask = platform
    ? "Ask a platform super-admin for access."
    : "Ask a tenant owner or admin for access."

  return (
    <div
      className="flex flex-col items-center justify-center gap-4 py-16 text-center"
      data-testid={testId}
      role="status"
    >
      <div className="flex size-12 items-center justify-center rounded-lg bg-surface-2">
        <ShieldAlert className="size-6 text-fg-secondary" aria-hidden />
      </div>
      <div className="max-w-md space-y-1">
        <h1 className="text-title font-semibold tracking-tight">{heading}</h1>
        <p className="text-body text-foreground" data-testid={`${testId}-ask`}>
          {ask}
        </p>
        <p className="text-meta text-fg-secondary" data-testid={`${testId}-role`}>
          This needs the {requiredLabel} role
          {currentRole ? (
            <>
              {" "}
              — you are signed in as {humanizeRole(currentRole)}
            </>
          ) : null}
          .
        </p>
      </div>
      <div className="flex flex-wrap items-center justify-center gap-2">
        <Link
          href="/tenant"
          className={cn(buttonVariants({ variant: "default", size: "sm" }))}
          data-testid="forbidden-back-link"
        >
          Back to Tenant overview
        </Link>
        {onTenantRoute ? null : (
          <Link
            href={WORKSPACE_PICKER_HREF}
            className={cn(buttonVariants({ variant: "outline", size: "sm" }))}
            data-testid="forbidden-switch-workspace"
          >
            Switch workspace
          </Link>
        )}
      </div>
    </div>
  )
}
