"use client"

import { PageSkeleton } from "@/components/page-skeleton"
import { ForbiddenPage } from "@/components/forbidden-page"
import { useAuth } from "@/hooks/use-auth"

import { SettingsFrame } from "../settings/layout"

/**
 * Platform-plane layout — platform super-admin only (UX-16).
 *
 * Pages under `/tenant/platform/*` are cross-tenant (tenant management,
 * identity provider config, SIEM forwarders). They share the tenant
 * settings frame (left sub-nav, narrow content column) so the Platform
 * group reads as one more settings section.
 *
 * Non-super-admins get an in-place `<ForbiddenPage>` inside the same
 * frame — the sidebar, top bar and settings sub-nav stay put and the URL
 * does not change — instead of the old silent `router.replace("/")`.
 * Auth state can briefly be `loading` on cold loads: keep the chrome and
 * show a skeleton until it resolves.
 */
export default function PlatformLayout({ children }: { children: React.ReactNode }) {
  const { isSuperAdmin, isLoading, role } = useAuth()

  return (
    <SettingsFrame>
      {isLoading ? (
        <PageSkeleton testId="platform-layout-loading" />
      ) : !isSuperAdmin ? (
        <ForbiddenPage requiredRole="superadmin" currentRole={role} />
      ) : (
        children
      )}
    </SettingsFrame>
  )
}
