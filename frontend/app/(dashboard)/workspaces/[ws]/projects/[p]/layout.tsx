/**
 * Project layout.
 *
 * Loads BOTH the project record AND the full effective add-on state and
 * exposes them via `useProjectContext()` (nav gating + catalog).
 *
 * Chrome (UX plan §3a, W2-T5): the sidebar and top bar are global
 * (`LupiShell` / `AppTopBar`). This layout owns the scope-level chrome
 * below them — the sub-tab row (`SectionTabs`, driven by `PROJECT_NAV`),
 * the observe-mode banner and the `PageContainer` every project page
 * renders into.
 *
 * UX-09: the chrome never waits for data. While the project / add-on
 * queries are in flight the sub-tabs render from what is already known
 * (kind-gated items hide until the kind is known, add-on-gated ones stay
 * visible) and the container shows a content skeleton. A deep link
 * therefore shows navigation immediately; only the page body loads.
 *
 * CLIENT component on purpose — see the note in the workspace layout: the
 * BFF HMAC is injected by `proxy.ts` on browser→Next requests only, so the
 * fetch must run client-side, not during SSR.
 */
"use client"

import { use } from "react"
import { useQuery } from "@tanstack/react-query"
import { notFound } from "next/navigation"

import { api } from "@/lib/api"
import { ProjectContextProvider } from "@/contexts/project-context"
import { SectionTabs, useSectionNav } from "@/components/nav/section-tabs"
import { PageContainer } from "@/components/page-container"
import { PageSkeleton } from "@/components/page-skeleton"
import { ObserveModeBanner } from "@/components/banners/observe-mode-banner"

export default function ProjectLayout({
  params,
  children,
}: {
  params: Promise<{ ws: string; p: string }>
  children: React.ReactNode
}) {
  const { ws, p } = use(params)
  const projectQ = useQuery({
    queryKey: ["projects", ws, p],
    queryFn: () => api.projects.get(ws, p),
    retry: false,
    staleTime: 30_000,
  })
  const addonsQ = useQuery({
    queryKey: ["project", p, "addons", "effective"],
    queryFn: () => api.addons.getEffective(p),
    retry: false,
    staleTime: 30_000,
  })

  const ready = Boolean(projectQ.data && addonsQ.data)
  // Older fixtures / stale cache rows may omit `kind`; "agent" keeps the
  // legacy SDK-project nav for them. `undefined` while loading hides
  // kind-gated items instead of guessing.
  const navOpts = {
    kind: projectQ.data ? (projectQ.data.kind ?? "agent") : undefined,
    effectiveAddons: addonsQ.data,
  }
  const { bleed } = useSectionNav("project", navOpts)

  if (
    projectQ.isError ||
    addonsQ.isError ||
    (projectQ.isSuccess && !projectQ.data) ||
    (addonsQ.isSuccess && !addonsQ.data)
  ) {
    notFound()
  }

  const body = (
    <PageContainer bleed={bleed}>
      {ready ? (
        children
      ) : (
        <div data-testid="project-layout-loading">
          <PageSkeleton variant="content" />
        </div>
      )}
    </PageContainer>
  )

  return (
    <div className="flex flex-col flex-1 min-h-0 min-w-0" data-testid="project-layout">
      <SectionTabs scope="project" {...navOpts} />
      {ready && <ObserveModeBanner ws={ws} project={p} />}
      <div className="flex-1 min-h-0 min-w-0">
        {ready && projectQ.data && addonsQ.data ? (
          <ProjectContextProvider project={projectQ.data} effectiveAddons={addonsQ.data}>
            {body}
          </ProjectContextProvider>
        ) : (
          body
        )}
      </div>
    </div>
  )
}
