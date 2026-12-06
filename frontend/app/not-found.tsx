/**
 * N-6 — a genuinely unmatched route (no page, no closer `not-found.tsx` in
 * the segment) fell through to Next's bare, unstyled 404 with none of the
 * app's chrome (fonts, background, dark mode). This at least matches the
 * app's visual language instead of looking like a broken deploy.
 */
import Link from "next/link"

export default function NotFound() {
  return (
    <main className="flex min-h-screen flex-col items-center justify-center gap-3 bg-background px-6 text-center text-foreground">
      <p className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">404</p>
      <h1 className="text-2xl font-medium tracking-tight">This page doesn&apos;t exist</h1>
      <p className="max-w-sm text-sm text-muted-foreground">
        The link may be out of date, or the page may have moved.
      </p>
      <Link
        href="/workspaces"
        className="mt-2 text-sm font-medium underline underline-offset-2 hover:text-foreground"
      >
        Go to Workspaces
      </Link>
    </main>
  )
}
