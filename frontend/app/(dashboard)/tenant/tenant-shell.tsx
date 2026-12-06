"use client"

/**
 * Client shell for the tenant section.
 *
 * The sidebar and top bar are global (`LupiShell` / `AppTopBar`, UX plan
 * §3a). This shell owns the scope-level chrome below them: the sub-tab row
 * (`SectionTabs`, driven by `TENANT_NAV`) and the `PageContainer` every
 * tenant page renders into. The parent `layout.tsx` stays a Server
 * Component (it must, to call `auth()`); this client child carries the
 * interactive nav chrome.
 */

import { SectionTabs, useSectionNav } from "@/components/nav/section-tabs"
import { PageContainer } from "@/components/page-container"

export function TenantShell({ children }: { children: React.ReactNode }) {
  const { bleed } = useSectionNav("tenant")
  return (
    <div
      className="flex flex-1 min-h-0 flex-col min-w-0"
      data-testid="tenant-layout"
    >
      <SectionTabs scope="tenant" />
      <div className="flex-1 min-h-0 min-w-0">
        <PageContainer bleed={bleed}>{children}</PageContainer>
      </div>
    </div>
  )
}
