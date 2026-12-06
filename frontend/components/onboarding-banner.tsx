"use client"

/**
 * First-run onboarding banner for SuperAdmins (T2.8).
 *
 * Shown ONLY when:
 *   - The current operator is a SuperAdmin (typically `admin@agentum.local`).
 *   - There are no real (non-system) tenants yet — i.e. fresh install.
 *   - The operator has not dismissed the banner in this browser.
 *
 * Purpose: nudge platform operators away from the antipattern of using the
 * SuperAdmin account to mint agent keys directly. The right shape is:
 *   1. Create a real tenant for the customer / project.
 *   2. Invite the tenant Owner (one-per-tenant root account).
 *   3. Hand off — the Owner self-services from there.
 *
 * Production notes:
 *   - The tenant probe hits `/api/v1/tenants?limit=2` (cheap, 2 rows max).
 *   - Dismissal is stored in `localStorage` so subsequent reloads in this
 *     browser don't re-show. Re-show fires automatically as soon as the
 *     real-tenant count hits 0 again (e.g. tenant deleted) — that's
 *     intentional, the nudge should re-appear when the platform is empty.
 */

import { useEffect, useState } from "react"
import Link from "next/link"
import { useQuery } from "@tanstack/react-query"
import { X, ArrowRight } from "lucide-react"
import { useAuth } from "@/hooks/use-auth"
import { SYSTEM_TENANT_ID } from "@/lib/types"

const DISMISS_KEY = "agentum.onboarding.dismissed.v1"

interface TenantsResponse {
  tenants: Array<{ tenant_id: string }>
  total: number
}

export function OnboardingBanner() {
  const { isSuperAdmin } = useAuth()
  const [dismissed, setDismissed] = useState(false)

  useEffect(() => {
    if (typeof window === "undefined") return
    setDismissed(localStorage.getItem(DISMISS_KEY) === "1")
  }, [])

  const { data } = useQuery<TenantsResponse>({
    queryKey: ["onboarding-tenants-probe"],
    queryFn: async () => {
      const res = await fetch("/api/v1/tenants?limit=2", { credentials: "same-origin" })
      if (!res.ok) throw new Error(`tenants probe failed: ${res.status}`)
      return res.json()
    },
    enabled: isSuperAdmin,
    staleTime: 60_000,
    retry: false,
  })

  // Real tenants = tenants minus the system tenant. The system tenant is
  // always present; we want to know whether any *customer* tenants exist.
  const realTenantCount = data
    ? data.tenants.filter(t => t.tenant_id !== SYSTEM_TENANT_ID).length
    : null

  if (!isSuperAdmin) return null
  if (dismissed) return null
  if (realTenantCount === null) return null // still loading
  if (realTenantCount > 0) return null

  const handleDismiss = () => {
    localStorage.setItem(DISMISS_KEY, "1")
    setDismissed(true)
  }

  // Operator-grade onboarding strip — replaces the gradient marketing
  // banner ("Create your first tenant" + violet/fuchsia gradient) with
  // a hairline-bordered region in the Lupid register: mono eyebrow,
  // numbered ordered list with no Lucide chrome, no "first" CTA copy.
  // Per Lupid Design Playbook §10: marketing CTAs read as untrustworthy
  // to platform operators evaluating the surface for work.
  return (
    <div className="border border-border bg-card">
      <div className="px-5 py-4 border-b border-border flex items-baseline justify-between gap-3">
        <div className="space-y-0.5">
          <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
            superadmin · setup
          </div>
          <h2 className="text-subhead font-semibold tracking-tight">No tenants provisioned</h2>
          <p className="text-meta text-fg-secondary max-w-2xl">
            SuperAdmin is for managing the platform, not for running agents.
            Provision a customer tenant, hand off to its Owner, and step back.
          </p>
        </div>
        <button
          onClick={handleDismiss}
          aria-label="Dismiss onboarding banner"
          className="shrink-0 -mt-1 p-1 text-fg-tertiary hover:text-fg-secondary transition-colors"
        >
          <X className="h-4 w-4" />
        </button>
      </div>
      <ol className="px-5 py-3 space-y-1.5 text-body text-fg-secondary list-none">
        <li className="flex items-baseline gap-3">
          <span className="font-mono text-meta tabular-nums text-fg-secondary w-4">01</span>
          <span><span className="font-medium">Provision a tenant</span> — one per customer or workload.</span>
        </li>
        <li className="flex items-baseline gap-3">
          <span className="font-mono text-meta tabular-nums text-fg-secondary w-4">02</span>
          <span><span className="font-medium">Invite the Owner</span> — the tenant&apos;s single root operator.</span>
        </li>
        <li className="flex items-baseline gap-3">
          <span className="font-mono text-meta tabular-nums text-fg-secondary w-4">03</span>
          <span><span className="font-medium">Hand off</span> — the Owner mints SDK keys and onboards from there.</span>
        </li>
      </ol>
      <div className="px-5 py-3 border-t border-border flex items-center gap-3">
        <Link
          href="/tenant/platform/tenants"
          className="inline-flex h-8 items-center gap-1.5 bg-foreground text-background px-3.5 text-body font-medium transition-opacity hover:opacity-90"
        >
          Provision a tenant
          <ArrowRight className="h-3.5 w-3.5" />
        </Link>
        <button
          onClick={handleDismiss}
          className="text-meta text-fg-tertiary hover:text-fg-secondary transition-colors"
        >
          Skip for now
        </button>
      </div>
    </div>
  )
}
