"use client"
import { ScopeErrorBoundary } from "@/components/scope-error-boundary"

/* DATA-4 — Tenant-scope error boundary. Keeps a deep throw contained to this
   scope instead of unmounting up to the shell. UI + ResponseShapeError
   discrimination + query-invalidation-on-retry live in ScopeErrorBoundary. */
export default function TenantError({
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
      scopeLabel="Tenant"
      homeHref="/"
      homeLabel="Back to dashboard home"
    />
  )
}
