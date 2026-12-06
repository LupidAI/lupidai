"use client"

import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { ThemeProvider } from "next-themes"
import { Toaster } from "@/components/ui/sonner"
import { SessionProvider } from "next-auth/react"
import { useState } from "react"

export function Providers({ children }: { children: React.ReactNode }) {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: { queries: { staleTime: 30_000, refetchOnWindowFocus: false } },
      }),
  )

  return (
    // SessionProvider is always present so useSession() never throws a missing-context error.
    // When NEXT_PUBLIC_NEXT_AUTH_ENABLED=false it fetches /api/auth/session once and
    // returns null — negligible overhead. When true, it provides the Zitadel session.
    // ENT-2a: refetchInterval polls the session every 5 min (+ on tab focus) so the
    // server-side jwt() idle check runs and a lapsed session is caught promptly
    // (proxy.ts also enforces on the next API request regardless).
    <SessionProvider refetchInterval={5 * 60} refetchOnWindowFocus={true}>
      <QueryClientProvider client={queryClient}>
        <ThemeProvider attribute="class" defaultTheme="dark" disableTransitionOnChange>
          {children}
          {/* Phase E — operator-grade toaster chrome.
              Was richColors + expand + closeButton.  Per Carbon Design,
              LogRocket UX research (2025), and the Linear / Stripe /
              Jira pattern: toasts are "gentle reassurance, not
              unmissable feedback".  Operators don't hunt for an X to
              dismiss; they auto-fade in 4-5s.  Stack-on-hover (`expand`)
              is a marketing flourish, not an operator affordance.
              richColors is Sonner's stock loud-tinted palette which
              clashes with the project's Copper-Forge semantic tones —
              tinting handled via toastOptions.classNames in
              ui/sonner.tsx instead.  */}
          <Toaster position="bottom-right" duration={4000} />
        </ThemeProvider>
      </QueryClientProvider>
    </SessionProvider>
  )
}
