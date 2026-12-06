/**
 * Global mid-session 403 boundary.
 *
 * React error boundaries don't catch async errors from TanStack Query
 * natively. This boundary is a hybrid:
 *   - A class component (`SyncBoundary`) catches synchronous render
 *     errors of type `AccessDeniedError`.
 *   - An `AccessDeniedListener` subscribes to `QueryCache` and
 *     `MutationCache` events for async query/mutation errors.
 *
 * On 403, it swaps in `<AccessDeniedPanel>` in place; the parent dashboard
 * layout's sidebar + topnav remain visible.
 *
 * Blast radius (UX-15). A query 403 only escalates to the full-page panel
 * when BOTH hold:
 *   1. The query has an active observer (`query.getObserversCount() > 0`).
 *      Prefetch-only queries (`queryClient.prefetchQuery`, e.g. the
 *      workspace layout warming the project cache) have no observer, so a
 *      denied prefetch never blanks the page the operator actually asked for.
 *   2. The query did not opt out with `meta: { accessDenied: "local" }`.
 *
 * The `meta.accessDenied: "local"` convention: a widget whose data is
 * optional for the page (a card, a banner, a badge) sets
 *   useQuery({ queryKey, queryFn, meta: { accessDenied: "local" } })
 * and renders its own denied/empty state from `query.isError`. Its 403 then
 * degrades only that widget; the rest of the page keeps rendering. Leave
 * `meta` unset for the page's primary data, where a 403 really does mean
 * "you can't see this page".
 *
 * Mutations are unchanged: a 403 from an operator-initiated action escalates
 * unless the mutation sets the same `meta: { accessDenied: "local" }`.
 *
 * Remembered workspace lost (W2P-T5). `/` redirects to the remembered
 * workspace (`lupid_last_ws`) without being able to check it. If the operator
 * has since lost access to it, the first 403 usually comes from a shell query
 * (sidebar project list, bell, HITL badge), not from the workspace layout, and
 * those carry no `meta` and no `scope` (the backend's `permission_denied` body
 * is `{error, code, action}`). So a query 403 while the URL is inside the
 * remembered workspace does not escalate straight away: the listener first
 * re-checks the workspace record (`["workspaces", ws]`, the layout's key). If
 * that is 403/404 too, the workspace is out of reach: it forgets it and
 * replaces the URL with the `/workspaces` picker, so `/` cannot loop on the
 * panel. If the workspace still loads, the original 403 escalates as usual.
 * Any other workspace (typed-in URL, bookmark) keeps the panel.
 *
 * The panel is tied to the pathname it was raised on: navigating away (the
 * panel's own "Switch workspace" / "Go to dashboard" buttons, the sidebar)
 * clears it, and the next page's own 403s raise it again if they apply.
 *
 * Known limitation: the sidebar does NOT auto-drop items the operator just
 * lost access to. `useEffectiveActions` is `useMemo`-based today, not a
 * TanStack query, so there is no cache key to invalidate to force a sidebar
 * re-render. When the hook becomes a real query, this boundary will add:
 *   const qc = useQueryClient();
 *   qc.invalidateQueries({ queryKey: ["me", "effective-actions"] });
 * Until then, stale sidebar items are visible after a 403; clicking one
 * re-triggers this boundary (graceful failure mode).
 */
"use client"

import {
  Component,
  type ReactNode,
  useCallback,
  useEffect,
  useRef,
  useState,
} from "react"
import { type QueryClient, useQueryClient } from "@tanstack/react-query"
import { usePathname, useRouter } from "next/navigation"
import { api } from "@/lib/api"
import { AccessDeniedError, isApiStatus } from "@/lib/errors"
import {
  clearLeavingWorkspace,
  forgetWorkspace,
  isLastWorkspace,
  isLeavingWorkspace,
} from "@/lib/nav/last-workspace"
import { scopeIdsFromPath } from "@/hooks/use-active-scope"
import { AccessDeniedPanel } from "./access-denied-panel"

/** Value of `meta.accessDenied` that keeps a 403 local to its widget. */
export const ACCESS_DENIED_LOCAL = "local" as const

function isLocalDenial(meta: Record<string, unknown> | undefined): boolean {
  return meta?.accessDenied === ACCESS_DENIED_LOCAL
}

/**
 * Can the operator still load workspace `ws`? Uses the workspace layout's
 * query key and options, so it joins (or reuses) the layout's own fetch.
 * Marked local so its own 403 never re-enters the listener.
 */
async function workspaceIsReachable(qc: QueryClient, ws: string): Promise<boolean | null> {
  try {
    await qc.fetchQuery({
      queryKey: ["workspaces", ws],
      queryFn: () => api.workspaces.get(ws),
      retry: false,
      staleTime: 30_000,
      meta: { accessDenied: ACCESS_DENIED_LOCAL },
    })
    return true
  } catch (err) {
    if (err instanceof AccessDeniedError || isApiStatus(err, 404)) return false
    // Network / 5xx: unknown. The caller falls back to the panel.
    return null
  }
}

/**
 * Replaces the URL once, then reports back. Its own component so the
 * listener only needs the app router at the moment it recovers (the boundary
 * is also mounted in tests and pages without one).
 */
function ReplaceUrl({ href, onDone }: { href: string; onDone: () => void }) {
  const router = useRouter()
  useEffect(() => {
    router.replace(href)
    onDone()
  }, [router, href, onDone])
  return null
}

function AccessDeniedListener({
  onDenied,
}: {
  onDenied: (e: AccessDeniedError) => void
}) {
  const qc = useQueryClient()
  const pathname = usePathname() ?? ""
  // Set when the remembered workspace turned out to be unreachable.
  const [leaveTo, setLeaveTo] = useState<string | null>(null)
  const onLeft = useCallback(() => setLeaveTo(null), [])
  // Read from the cache subscription without resubscribing on every
  // navigation.
  const pathnameRef = useRef(pathname)
  // Workspaces whose reachability check is in flight.
  const checks = useRef(new Set<string>())
  useEffect(() => {
    pathnameRef.current = pathname
    // Leaving a workspace drops its check state, so a later visit (e.g. a
    // typed-in URL after we forgot it) is judged afresh.
    const current = scopeIdsFromPath(pathname).workspaceId?.toLowerCase() ?? null
    for (const ws of checks.current) {
      if (ws !== current) checks.current.delete(ws)
    }
    if (!current || !isLeavingWorkspace(current)) clearLeavingWorkspace()
  }, [pathname])

  useEffect(() => {
    /**
     * A query 403 while the URL is inside the remembered workspace: confirm
     * whether the workspace itself is out of reach before raising the panel.
     * Returns true when the denial was taken over here.
     */
    const recoverRememberedWorkspace = (err: AccessDeniedError): boolean => {
      const ws = scopeIdsFromPath(pathnameRef.current).workspaceId?.toLowerCase()
      if (!ws) return false
      // Already checking, or already leaving for the picker (forgotten here
      // or by the workspace layout): the verdict, or the navigation, handles
      // this denial too.
      if (checks.current.has(ws) || isLeavingWorkspace(ws)) return true
      if (!isLastWorkspace(ws)) return false
      checks.current.add(ws)
      void workspaceIsReachable(qc, ws).then((reachable) => {
        checks.current.delete(ws)
        if (reachable === false) {
          // Marks `ws` as leaving, so the 403s still arriving stay quiet.
          forgetWorkspace(ws)
          setLeaveTo("/workspaces")
          return
        }
        onDenied(err)
      })
      return true
    }

    // TanStack v5 `QueryCache.subscribe` fires for every state transition
    // (`added` / `removed` / `updated`). Filter to `updated` + `error`
    // status to drop false positives from cache mutations and from
    // transient error→success transitions when a refetch lands fresh data.
    const unsub = qc.getQueryCache().subscribe((event) => {
      if (event.type !== "updated") return
      const query = event.query
      if (query?.state.status !== "error") return
      const err = query.state.error
      if (!(err instanceof AccessDeniedError)) return
      // Prefetch-only queries have no observers: nothing on screen asked
      // for this data, so its 403 must not replace the page.
      if (query.getObserversCount() === 0) return
      // Widgets that degrade themselves opt out via meta.
      if (isLocalDenial(query.meta)) return
      if (recoverRememberedWorkspace(err)) return
      onDenied(err)
    })
    const unsubM = qc.getMutationCache().subscribe((event) => {
      if (event.type !== "updated") return
      const mutation = event.mutation
      if (mutation?.state.status !== "error") return
      const err = mutation.state.error
      if (!(err instanceof AccessDeniedError)) return
      if (isLocalDenial(mutation.meta)) return
      onDenied(err)
    })
    return () => {
      unsub()
      unsubM()
    }
  }, [qc, onDenied])
  return leaveTo ? <ReplaceUrl href={leaveTo} onDone={onLeft} /> : null
}

interface SyncBoundaryProps {
  children: ReactNode
  onError: (e: AccessDeniedError) => void
}
interface SyncBoundaryState {
  hasError: boolean
}

class SyncBoundary extends Component<SyncBoundaryProps, SyncBoundaryState> {
  state: SyncBoundaryState = { hasError: false }

  static getDerivedStateFromError(error: unknown): SyncBoundaryState {
    // Only swallow AccessDeniedError; let everything else propagate to
    // the next outer boundary (route-level `error.tsx`).
    return { hasError: error instanceof AccessDeniedError }
  }

  componentDidCatch(error: unknown) {
    if (error instanceof AccessDeniedError) {
      this.props.onError(error)
    } else {
      // Re-throw non-403 errors so the next outer boundary handles them.
      throw error
    }
  }

  render() {
    if (this.state.hasError) return null
    return this.props.children
  }
}

export function AccessDeniedBoundary({ children }: { children: ReactNode }) {
  const pathname = usePathname() ?? ""
  // The denial plus the pathname it was raised on. A denial only shows on
  // that pathname: navigating away clears it without an effect.
  const [deniedAt, setDeniedAt] = useState<{
    error: AccessDeniedError
    pathname: string
  } | null>(null)
  const pathnameRef = useRef(pathname)
  useEffect(() => {
    pathnameRef.current = pathname
  }, [pathname])

  const onDenied = useCallback((e: AccessDeniedError) => {
    setDeniedAt({ error: e, pathname: pathnameRef.current })
    // Ideally the sidebar would re-render without the item the operator just
    // lost. Today's `useEffectiveActions` is `useMemo`-based (NOT a TanStack
    // query), so there's no cache key to invalidate.
  }, [])

  // Navigated away from the denied page: drop the denial (adjusting state
  // during render, so the next page never paints the stale panel and coming
  // back to the same URL re-checks access instead of replaying it).
  if (deniedAt && deniedAt.pathname !== pathname) setDeniedAt(null)
  const denied = deniedAt && deniedAt.pathname === pathname ? deniedAt.error : null

  if (denied) {
    const scopeLabel = denied.scope
      ? `${
          denied.scope.kind === "project"
            ? "Project"
            : denied.scope.kind === "workspace"
              ? "Workspace"
              : denied.scope.kind === "tenant"
                ? "Tenant"
                : "Resource"
        }: ${denied.scope.id}`
      : undefined
    return (
      <AccessDeniedPanel
        reason={denied.reason}
        scopeLabel={scopeLabel}
        scopeKind={denied.scope?.kind}
      />
    )
  }

  return (
    <>
      <AccessDeniedListener onDenied={onDenied} />
      <SyncBoundary onError={onDenied}>{children}</SyncBoundary>
    </>
  )
}
