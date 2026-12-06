/**
 * Workspace layout.
 *
 * Fetches the workspace via `api.workspaces.get(ws)` and exposes it through
 * `<WorkspaceContextProvider>` so nested pages read it via
 * `useWorkspaceContext()` without a refetch.
 *
 * CLIENT component on purpose: the BFF (`/api/v1`) authenticates via the
 * operator HMAC header that `proxy.ts` injects on browser→Next requests.
 * A server-component `fetch` of the relative `/api/v1` URL has no origin
 * and never passes through `proxy.ts`, so it fails during SSR. Fetching
 * client-side routes through the working browser→proxy→backend path.
 *
 * U6 (perf): at project scope, this layout used to gate `{children}` behind
 * its own `isLoading` — the nested `ProjectLayout` (and its `["projects", ws,
 * p]` / addons queries) couldn't even mount, let alone fetch, until THIS
 * workspace query resolved. Over a high-latency link (e.g. the SSH-tunnelled
 * on-prem lab, ~0.6-1s per round trip) that serialised what should be two
 * independent GETs into a strict waterfall. We now kick off a non-blocking
 * `prefetchQuery` for the project + its effective add-ons as soon as the URL
 * tells us we're in project scope, in parallel with the workspace fetch
 * below. `ProjectLayout`'s own `useQuery` calls use the identical query keys,
 * so by the time it mounts it either finds a warm cache entry or joins the
 * already-in-flight request — no mount-order change, no duplicate fetch.
 *
 * UX-15: the prefetch keys off the UUID-validated `projectId` from
 * `scopeIdsFromPath`, never the raw segment, so static siblings of `[p]`
 * (`/projects/new`, the create-agent wizard) don't fire
 * `GET /projects/new` — whose 403 used to blank the wizard behind the
 * global access-denied panel. `/projects/new` is also not project scope: it
 * keeps the workspace chrome.
 *
 * Chrome (UX plan §3a, W2-T5): the sidebar and top bar are global. At
 * workspace scope this layout renders the sub-tab row (`SectionTabs`,
 * driven by `WORKSPACE_NAV`) and the `PageContainer`; while the workspace
 * loads it keeps that chrome and shows a page skeleton (UX-09). The
 * workspace name lives in the crumbs now, so there is no header block.
 * It also records the workspace as the last one visited (`/` redirects
 * there, §3e).
 *
 * Stale last workspace (W2P-T5): `/` redirects to the remembered workspace
 * without checking it still exists (it can't — see above). If THAT
 * workspace is now unreachable, the operator lands on the `/workspaces`
 * picker and the memory is forgotten, so `/` never loops:
 *   - 404 (deleted): this layout forgets it and replaces the URL.
 *   - 403 (access lost): usually a shell query (sidebar project list, bell)
 *     403s first, before this layout's own fetch, so the recovery lives in
 *     `AccessDeniedBoundary`, which re-checks the workspace and does the same
 *     forget + replace instead of showing the panel. The branch below covers
 *     the case where this layout's 403 is the only one.
 * Any other workspace id — a typed-in or stale-bookmark URL — keeps the real
 * 404 / access-denied panel.
 */
"use client"

import { use, useEffect, useMemo } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { notFound, usePathname, useRouter } from "next/navigation"

import { api } from "@/lib/api"
import { AccessDeniedError, isApiStatus } from "@/lib/errors"
import { forgetWorkspace, isLastWorkspace, rememberWorkspace } from "@/lib/nav/last-workspace"
import { ACCESS_DENIED_LOCAL } from "@/components/access-denied-boundary"
import { scopeIdsFromPath } from "@/hooks/use-active-scope"
import { WorkspaceContextProvider } from "@/contexts/workspace-context"
import { SectionTabs, useSectionNav } from "@/components/nav/section-tabs"
import { PageContainer } from "@/components/page-container"
import { PageSkeleton } from "@/components/page-skeleton"

/** Static routes that sit beside `projects/[p]` — not a project id. */
const STATIC_PROJECT_SEGMENTS = new Set(["new"])

/** The workspace is gone (404) or no longer visible to this operator (403). */
function isUnreachableWorkspace(err: unknown): boolean {
  return err instanceof AccessDeniedError || isApiStatus(err, 404)
}

export default function WorkspaceLayout({
  params,
  children,
}: {
  params: Promise<{ ws: string }>
  children: React.ReactNode
}) {
  const { ws } = use(params)
  const pathname = usePathname() ?? ""
  // At project scope the project layout renders its own sub-tabs and
  // container. Rendering the workspace chrome here too would double-stack
  // it — workspace chrome is suppressed at project scope. We still mount
  // WorkspaceContextProvider so any nested hook that wants the workspace
  // record can read it without a refetch.
  const { projectSegment, projectId } = scopeIdsFromPath(pathname)
  const isProjectScope =
    pathname.startsWith(`/workspaces/${ws}/projects/`) &&
    !STATIC_PROJECT_SEGMENTS.has(projectSegment ?? "")
  const queryClient = useQueryClient()
  const router = useRouter()
  // Is this the remembered last workspace (`/` sends the operator here)?
  // Read on the client only; it never affects markup, so SSR is unaffected.
  const isRemembered = useMemo(() => isLastWorkspace(ws), [ws])
  const {
    data: workspace,
    isLoading,
    isError,
    error,
    failureReason,
  } = useQuery({
    queryKey: ["workspaces", ws],
    queryFn: () => api.workspaces.get(ws),
    retry: false,
    staleTime: 30_000,
    // A 403 on the remembered workspace is recovered (→ picker), so it must
    // not also blank the page behind the global access-denied panel. Best
    // effort only: other observers of this key (the sidebar) can overwrite
    // the shared query's meta, which is why `AccessDeniedBoundary` does the
    // same recovery for any 403 inside the remembered workspace.
    meta: isRemembered ? { accessDenied: ACCESS_DENIED_LOCAL } : undefined,
  })
  // `failureReason` too: the sidebar observes this same key without
  // `retry: false`, so the query may still be in its retry backoff (~7s with
  // the app's default `retry: 3`). A first-attempt 403/404 on the workspace
  // record is already the answer, so recover without waiting the retries out.
  const staleRemembered =
    isRemembered &&
    ((isError && isUnreachableWorkspace(error)) || isUnreachableWorkspace(failureReason))
  const { bleed } = useSectionNav("workspace")

  // Fire-and-forget: warms the exact query keys `ProjectLayout` (and the
  // addons effective-config fetch it also owns) will mount with, in
  // parallel with the workspace fetch above instead of after it.
  // `prefetchQuery` no-ops against a fresh cache entry, so this is safe to
  // run on every render/path change.
  useEffect(() => {
    if (!isProjectScope || !projectId) return
    void queryClient.prefetchQuery({
      queryKey: ["projects", ws, projectId],
      queryFn: () => api.projects.get(ws, projectId),
      staleTime: 30_000,
    })
    void queryClient.prefetchQuery({
      queryKey: ["project", projectId, "addons", "effective"],
      queryFn: () => api.addons.getEffective(projectId),
      staleTime: 30_000,
    })
  }, [isProjectScope, projectId, ws, queryClient])

  // Last-visited workspace (§3e): only once the workspace is known to exist.
  useEffect(() => {
    if (workspace) rememberWorkspace(workspace.workspace_id)
  }, [workspace])

  // Stale last workspace (W2P-T5): forget it and land on the picker.
  useEffect(() => {
    if (!staleRemembered) return
    forgetWorkspace(ws)
    router.replace("/workspaces")
  }, [staleRemembered, ws, router])

  if (!isLoading && (isError || !workspace) && !staleRemembered) {
    notFound()
  }

  if (isProjectScope) {
    if (!workspace) {
      // The project layout owns the chrome here and is already fetching;
      // pages below need the workspace record, so hold them on a skeleton.
      return (
        <div className="flex flex-1 min-h-0 flex-col min-w-0" data-testid="workspace-layout-loading">
          <PageContainer>
            <PageSkeleton variant="page" />
          </PageContainer>
        </div>
      )
    }
    return (
      <WorkspaceContextProvider workspace={workspace}>
        {children}
      </WorkspaceContextProvider>
    )
  }

  // One stable shell node for both states so the chrome never remounts
  // when the workspace lands (UX-09: loading keeps the chrome). The
  // provider wraps only the page body, so the node above it keeps its
  // identity across the loading → loaded transition.
  return (
    <div
      className="flex flex-1 min-h-0 flex-col min-w-0"
      data-testid="workspace-layout-shell"
    >
      <SectionTabs scope="workspace" />
      <div className="flex-1 min-h-0 min-w-0">
        {workspace ? (
          <WorkspaceContextProvider workspace={workspace}>
            <PageContainer bleed={bleed}>{children}</PageContainer>
          </WorkspaceContextProvider>
        ) : (
          <PageContainer bleed={bleed}>
            <div data-testid="workspace-layout-loading">
              <PageSkeleton variant="page" />
            </div>
          </PageContainer>
        )}
      </div>
    </div>
  )
}
