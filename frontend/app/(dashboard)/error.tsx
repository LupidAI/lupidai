"use client"
import { useEffect } from "react"
import { useTranslations } from "next-intl"
import { Button } from "@/components/ui/button"
import Link from "next/link"

/* Dashboard-scope error boundary.  Mirrors the root /error.tsx voice but
   recoverable inside the shell — the "Back to dashboard home" link gives
   the operator a path that doesn't require unmounting the layout. */
export default function DashboardError({
  error,
  unstable_retry,
}: {
  error: Error & { digest?: string }
  unstable_retry: () => void
}) {
  const t = useTranslations("errors.dashboard")
  useEffect(() => {
    console.error("[dashboard] uncaught error:", error)
  }, [error])

  return (
    <div className="min-h-[60vh] flex items-center justify-center px-6">
      <div className="w-full max-w-md space-y-6">
        <div className="text-meta font-mono text-muted-foreground">
          {t("eyebrow")}
        </div>
        <h2 className="text-xl font-semibold tracking-tight leading-tight">
          {t("heading")}
        </h2>
        <p className="text-sm text-muted-foreground leading-relaxed">
          {error.message || t("fallback")}
        </p>
        {error.digest && (
          <div className="border border-border bg-card px-3 py-2 font-mono text-meta text-muted-foreground">
            <span className="text-fg-secondary">{t("ref")}</span>
            <span className="mx-2 text-fg-tertiary">·</span>
            <span className="select-all">{error.digest}</span>
          </div>
        )}
        <div className="flex items-center gap-2 pt-1">
          <Button onClick={unstable_retry} variant="outline">{t("retry")}</Button>
          <Link href="/" className="text-sm text-muted-foreground hover:text-foreground transition-colors">
            {t("backHome")}
          </Link>
        </div>
      </div>
    </div>
  )
}
