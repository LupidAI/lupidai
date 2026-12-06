"use client"
import { useEffect } from "react"
import Link from "next/link"
import { useTranslations } from "next-intl"
import { Button } from "@/components/ui/button"

/* Operator-grade error boundary.  No fortress iconography; the heading +
   reference digest carry the message.  Linear / Vercel / Stripe pattern:
   typography is the affordance.  When something is genuinely on fire,
   loud color belongs in the live data — not in chrome that the user sees
   on every JS exception. */
export default function RootError({
  error,
  unstable_retry,
}: {
  error: Error & { digest?: string }
  unstable_retry: () => void
}) {
  const t = useTranslations("errors.root")
  useEffect(() => {
    console.error("[root] uncaught error:", error)
  }, [error])

  return (
    <main className="min-h-screen flex items-center justify-center px-6 bg-background text-foreground">
      <div className="w-full max-w-md space-y-6">
        {/* Eyebrow — small, mono, muted.  Tells the reader what kind of
            surface this is without shouting. */}
        <div className="text-meta font-mono text-muted-foreground">
          {t("eyebrow")}
        </div>
        <h1 className="text-2xl font-semibold tracking-tight leading-tight">
          {t("heading")}
        </h1>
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
          <Button onClick={unstable_retry}>{t("retry")}</Button>
          <Link href="/" className="text-sm text-muted-foreground hover:text-foreground transition-colors">
            {t("backHome")}
          </Link>
        </div>
      </div>
    </main>
  )
}
