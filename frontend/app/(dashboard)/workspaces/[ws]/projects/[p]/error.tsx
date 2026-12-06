"use client"
import { ScopeErrorBoundary } from "@/components/scope-error-boundary"

/* DATA-4 — Project-scope error boundary. Keeps a deep throw contained to this
   scope instead of unmounting up to the shell. UI + ResponseShapeError
   discrimination + query-invalidation-on-retry live in ScopeErrorBoundary. */
export default function ProjectError({
  error,
  unstable_retry,
}: {
  error: Error & { digest?: string }
  unstable_retry: () => void
}) {
  return (
    <ScopeErrorBoundary
      error={error}
      reset={unstable_retry}
      scopeLabel="Project"
      homeHref="/workspaces"
      homeLabel="Back to workspaces"
    />
  )
}
