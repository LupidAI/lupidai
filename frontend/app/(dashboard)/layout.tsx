import { getTranslations } from "next-intl/server"
import { AppTopBar } from "@/components/app-top-bar"
import { CommandPalette } from "@/components/command-palette"
import { NavShortcutsProvider } from "@/components/nav-shortcuts-provider"
import { ShortcutLegend } from "@/components/shortcut-legend"
import { OnboardingBanner } from "@/components/onboarding/onboarding-banner"
import { AccessDeniedBoundary } from "@/components/access-denied-boundary"
import { LupiShell } from "@/components/lupi-shell"
import { LupiShellProvider } from "@/components/lupi-shell-context"
import { RouteReorgCacheClear } from "@/components/route-reorg-cache-clear"

/**
 * Dashboard layout.
 *
 * LupiShell is the global sidebar. `AppTopBar` is the ONE sticky top bar on
 * every dashboard route (crumbs, ⌘K, approvals pill, bell, account menu) and
 * renders inside LupiShell's content column, above the onboarding banner, so
 * no page header or tab strip can ever sit underneath its controls (UX-24).
 */
export default async function DashboardLayout({ children }: { children: React.ReactNode }) {
  // ENT-7 — skip-nav label is catalogue-driven (server-side getTranslations).
  const tNav = await getTranslations("nav")
  return (
    <NavShortcutsProvider>
      <RouteReorgCacheClear />
      <LupiShellProvider>
        {/* Skip-link — keyboard users bypass the rail with one Tab press */}
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:absolute focus:z-[60] focus:top-2 focus:left-2 focus:px-4 focus:py-2 focus:rounded-md focus:bg-sidebar-primary focus:text-white focus:text-sm focus:font-medium focus:shadow-lg"
        >
          {tNav("skipNavigation")}
        </a>

        <LupiShell>
          <AppTopBar />

          {/* 3-step onboarding banner. */}
          <OnboardingBanner />

          <AccessDeniedBoundary>{children}</AccessDeniedBoundary>
        </LupiShell>

        <CommandPalette />
        <ShortcutLegend />
      </LupiShellProvider>
    </NavShortcutsProvider>
  )
}
