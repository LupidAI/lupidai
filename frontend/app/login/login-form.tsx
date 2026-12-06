"use client"
import { useState, useEffect } from "react"
import { useSearchParams } from "next/navigation"
import { useTranslations } from "next-intl"
import { useForm } from "react-hook-form"
import { zodResolver } from "@hookform/resolvers/zod"
import { z } from "zod/v4"
import { toast } from "sonner"
import { LupidLogo } from "@/components/lupid-logo"
import { BrandIcon } from "@/components/brand/brand-icon"
import { Eye, EyeOff, Loader2, AlertTriangle, ArrowRight } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { useQueryClient } from "@tanstack/react-query"
import { cn } from "@/lib/utils"

// Lazy import — keeps this module compilable when next-auth is absent.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
let _signIn: ((...args: any[]) => Promise<any>) | null = null

// ENT-7 — zod messages are catalogue-driven. The schema is built inside the
// component so the resolved translator supplies the field-error copy; the
// message keys live under the `login.errors` namespace.
function buildLoginSchema(t: (key: string) => string) {
  return z.object({
    email: z.email(t("errors.invalidEmail")),
    password: z.string().min(1, t("errors.passwordRequired")),
  })
}

type LoginForm = { email: string; password: string }

// Build identifiers — injected at build time via NEXT_PUBLIC_BUILD_*
// env vars when the deployment pipeline sets them.  Local dev / Docker
// builds without those vars set fall through to the literal defaults so
// the login chrome doesn't render an empty version string.
const BUILD_VERSION = process.env.NEXT_PUBLIC_BUILD_VERSION || "v0.1.0"
const BUILD_DATE    = process.env.NEXT_PUBLIC_BUILD_DATE    || "dev"

export function LoginForm() {
  // ENT-7 — this is the ONE proof surface wired to the next-intl catalogue
  // (messages/en.json → `login` namespace). It proves the pipeline end-to-end;
  // the remaining ~1450 hardcoded strings are a deferred Wave-3 content task.
  const t = useTranslations("login")
  const loginSchema = buildLoginSchema(t)
  const searchParams = useSearchParams()
  const qc = useQueryClient()
  const [showPw, setShowPw] = useState(false)
  const [capsLock, setCapsLock] = useState(false)
  const [isLoading, setIsLoading] = useState(false)
  const [isSsoLoading, setIsSsoLoading] = useState(false)
  const [signInReady, setSignInReady] = useState(false)
  const [topError, setTopError] = useState<string | null>(null)

  // N18: `/login?reason=idle|expired` is set by proxy.ts / lib/api.ts when a
  // live session was cut off. Say so instead of a silent bounce. The toast
  // fires once per mount; the inline notice stays until the form is used.
  const signOutReason = searchParams.get("reason")
  const signedOutNotice =
    signOutReason === "idle"
      ? t("signedOut.idle")
      : signOutReason === "expired"
        ? t("signedOut.expired")
        : null
  useEffect(() => {
    if (signedOutNotice) toast.info(signedOutNotice)
  }, [signedOutNotice])

  // NEW-1: NextAuth redirects here with `?error=Configuration` when the IdP
  // callback can't be completed on this host — most commonly, the console
  // was opened on an address other than the canonical NEXTAUTH_URL/AUTH_URL
  // (e.g. 127.0.0.1 vs localhost), so the PKCE cookie set on the request
  // host never reaches the callback. Previously this silently re-rendered
  // the bare form with no explanation.
  const oidcError = searchParams.get("error")
  const oidcErrorNotice =
    oidcError === "Configuration" ? t("errors.oidcConfiguration") : null

  // Resolve the lazy import after mount to avoid SSR-time module access.
  useEffect(() => {
    let cancelled = false
    import("next-auth/react")
      .then((m) => {
        if (!cancelled) {
          _signIn = m.signIn
          setSignInReady(true)
        }
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [])

  const {
    register,
    handleSubmit,
    formState: { errors },
    setError,
  } = useForm<LoginForm>({
    resolver: zodResolver(loginSchema),
    // Validate on blur — Wroblewski 2009 / NN/g 2018: keystroke-time
    // validation is "premature validation" and produces higher cognitive load.
    mode: "onBlur",
  })

  // Caps-Lock detection — cheap, evidence-backed (NN/g, Baymard).  Reads the
  // modifier state from the keyboard event so we don't claim Caps Lock is on
  // until we've actually seen it.
  // Plain handler — no manual useCallback. setCapsLock is a stable dispatcher,
  // so the empty-dep useCallback was redundant memoization the React Compiler
  // could not preserve; the compiler memoizes this automatically.
  const checkCapsLock = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (typeof e.getModifierState === "function") {
      setCapsLock(e.getModifierState("CapsLock"))
    }
  }

  const onSsoClick = async () => {
    if (!_signIn) {
      toast.error(t("errors.ssoUnconfigured"))
      return
    }
    setIsSsoLoading(true)
    setTopError(null)
    try {
      const raw = searchParams.get("from") ?? "/"
      const callbackUrl = raw.startsWith("/") && !raw.startsWith("//") ? raw : "/"
      await _signIn("zitadel", { callbackUrl })
    } catch {
      toast.error(t("errors.ssoFailed"))
    } finally {
      setIsSsoLoading(false)
    }
  }

  const onSubmit = async (data: LoginForm) => {
    setIsLoading(true)
    setTopError(null)
    try {
      if (!_signIn) {
        toast.error(t("errors.authUnconfigured"))
        return
      }

      const raw = searchParams.get("from") ?? "/"
      const destination = raw.startsWith("/") && !raw.startsWith("//") ? raw : "/"

      const result = await _signIn("credentials", {
        email: data.email,
        password: data.password,
        redirect: false,
      })

      if (result?.error || result?.ok === false) {
        // OWASP-aligned ambiguous error.  Don't enumerate accounts by saying
        // "no such email" or "wrong password" separately.
        // L-1: render this once, inline under the password field — not also
        // in the top-of-form alert banner (that banner stays reserved for
        // network/SSO-config errors, which have no inline field to attach to).
        const msg = t("errors.invalidCredentials")
        setError("password", { message: msg })
        return
      }

      await qc.invalidateQueries({ queryKey: ["dashboard-auth"] })
      // Use assign() rather than mutating window.location.href directly —
      // same full-navigation behavior, but not flagged as an outside-scope
      // mutation by the React Compiler immutability rule.
      window.location.assign(destination)
    } catch {
      const msg = t("errors.network")
      setTopError(msg)
      toast.error(msg)
    } finally {
      setIsLoading(false)
    }
  }

  return (
    <main className="min-h-screen grid md:grid-cols-2 bg-background text-foreground">
      {/* ── Brand panel (md+) ─────────────────────────────────────────────
          Lives on the left; carries the visceral first-impression weight.
          On narrow screens this entire <aside> is hidden and a compact
          mobile mark renders inside the form column instead.
      */}
      <aside
        className={cn(
          "hidden md:flex flex-col",
          "p-10 lg:p-14 relative overflow-hidden",
          "border-r border-border",
          // Very low-chroma primary tint — calm, not loud.  Diagonal so the
          // brand line is naturally drawn toward the upper-left reading path.
          "bg-[radial-gradient(ellipse_70%_60%_at_30%_30%,color-mix(in_oklch,var(--primary)_8%,var(--background))_0%,var(--background)_60%)]",
        )}
        aria-hidden="true"
      >
        {/* Top-left: glyph + wordmark + version.  The logomark lives in the
            corner paired with the mono wordmark — Vercel / Linear / Stripe
            convention.  At ~20px the glyph reads as a companion to the
            wordmark, not a competitor to the headline.  Glyph carries higher
            opacity than the wordmark text so the eye reads them as
            "figure + label" rather than two equal elements. */}
        <div className="flex items-center justify-between text-xs font-mono">
          <span className="flex items-center gap-2.5">
            <LupidLogo
              className="h-5 w-auto text-fg-secondary"
              aria-label="Lupid"
            />
            <span className="tracking-display-mono text-fg-secondary">
              LUPID
            </span>
          </span>
          <span className="text-fg-secondary">{BUILD_VERSION}</span>
        </div>

        {/* Center: pure typography.  With the glyph moved to the corner,
            nothing competes with the headline for hierarchy — so it can
            scale up confidently to 5xl/6xl.  Tighter leading (1.02) suits
            the larger size; max-w-md preserves the deliberate two-line
            break "Govern what / reasons." */}
        <div className="flex-1 flex flex-col justify-center space-y-5 max-w-md">
          {/* L-3: decorative only — this whole panel is `aria-hidden`, and
              the document's one semantic h1 is the sr-only heading below.
              A second real `<h1>` here (even hidden from AX by the ancestor)
              still shows up as a duplicate top-level heading to tools that
              walk the raw DOM. */}
          <p className="text-5xl lg:text-6xl font-medium tracking-tight leading-[1.02]">
            {t("brandLine")}
          </p>
          <p className="text-base lg:text-lg text-muted-foreground leading-relaxed max-w-sm">
            {t("brandSub")}
          </p>
        </div>
      </aside>

      {/* ── Form column ──────────────────────────────────────────────── */}
      <section
        className={cn(
          "flex items-center justify-center",
          "px-6 py-10 md:p-12 lg:p-16",
          "bg-card",
        )}
      >
        <div className="w-full max-w-sm space-y-8 motion-safe:animate-in motion-safe:fade-in-0 motion-safe:duration-500">
          {/* Mobile-only brand row.  The brand panel is hidden < md so the
              wolf mark and tagline have to live somewhere on small screens.
              Kept compact: 32px mark + single line. */}
          <div className="flex items-center gap-3 md:hidden">
            <LupidLogo className="h-8 w-auto text-foreground" />
            <span className="text-sm font-medium tracking-tight">
              {t("brandLine")}
            </span>
          </div>

          {/* Heading: terse, declarative, no "Welcome back!".  The visible h2
              is small; the sr-only h1 above carries the page-level landmark
              for screen readers because the visible h1 lives in the brand
              panel which is aria-hidden on small screens. */}
          <header className="space-y-1.5">
            <h1 className="sr-only">{t("srHeading")}</h1>
            <h2 className="text-2xl font-medium tracking-tight">{t("heading")}</h2>
            <p className="text-sm text-muted-foreground">
              {t("subtitle")}
            </p>
          </header>

          {/* Top-of-form error region.  Mirrors the field-level error so
              screen readers announce login failure even when the user's
              focus has left the password field by the time the response
              lands.  WCAG 2.2 SC 3.3.1 + NN/g top-of-form summary pattern. */}
          {signedOutNotice && !topError && (
            <div
              role="status"
              aria-live="polite"
              data-testid="login-signed-out-notice"
              data-reason={signOutReason ?? undefined}
              className={cn(
                "flex items-start gap-2.5 rounded-none border border-border bg-muted/40 px-3 py-2.5 text-sm text-fg-secondary",
                "motion-safe:animate-in motion-safe:fade-in-0 motion-safe:duration-200",
              )}
            >
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 text-muted-foreground" aria-hidden />
              <span>{signedOutNotice}</span>
            </div>
          )}

          {topError && (
            <div
              role="alert"
              aria-live="polite"
              className={cn(
                "flex items-start gap-2.5 rounded-none border border-destructive/40 bg-destructive/5 px-3 py-2.5 text-sm text-destructive",
                "motion-safe:animate-in motion-safe:fade-in-0 motion-safe:duration-200",
              )}
            >
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden />
              <span>{topError}</span>
            </div>
          )}

          {oidcErrorNotice && !topError && (
            <div
              role="alert"
              aria-live="polite"
              data-testid="login-oidc-configuration-error"
              className={cn(
                "flex items-start gap-2.5 rounded-none border border-destructive/40 bg-destructive/5 px-3 py-2.5 text-sm text-destructive",
                "motion-safe:animate-in motion-safe:fade-in-0 motion-safe:duration-200",
              )}
            >
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden />
              <span>{oidcErrorNotice}</span>
            </div>
          )}

          {/* SSO — primary.  Monochromatic foreground-on-background instead
              of the saturated-primary default — Linear/Vercel/Stripe pattern.
              Brand color is reserved for accents (focus rings, status dots),
              not for the default-action surface, so the button reads as
              operator-grade rather than SaaS-template.  Trailing arrow signals
              "this navigates" because Zitadel SSO is a redirect. */}
          <Button
            type="button"
            size="lg"
            className={cn(
              "group relative w-full rounded-none font-medium tracking-tight",
              "bg-foreground text-background border border-foreground/15",
              "hover:bg-foreground/92 hover:border-foreground/25",
              "shadow-none",
              "motion-safe:transition-[background-color,border-color,transform] motion-safe:duration-150 active:scale-[0.99]",
            )}
            disabled={isSsoLoading || !signInReady}
            onClick={onSsoClick}
          >
            {isSsoLoading ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                {t("ssoRedirecting")}
              </>
            ) : (
              <>
                {/* Phase G — SSO brand mark.  Zitadel doesn't have a
                    canonical brand entry in our registries; BrandIcon
                    falls back to KeyRound, the SSO/identity convention. */}
                <BrandIcon name="zitadel" size={14} className="opacity-90" />
                <span>{t("ssoCta")}</span>
                <ArrowRight
                  className={cn(
                    "h-4 w-4 ml-1.5 opacity-60",
                    "motion-safe:transition-transform motion-safe:duration-200",
                    "group-hover:translate-x-0.5 group-hover:opacity-90",
                  )}
                  aria-hidden
                />
              </>
            )}
          </Button>

          {/* Divider — small, semantic.  "or with email" is more useful than
              "OR" because it tells the reader what the secondary path is. */}
          <div className="relative" aria-hidden="true">
            <div className="absolute inset-0 flex items-center">
              <div className="w-full border-t border-border" />
            </div>
            <div className="relative flex justify-start">
              <span className="bg-card pr-3 text-xs uppercase tracking-mono text-fg-secondary">
                {t("dividerEmail")}
              </span>
            </div>
          </div>

          {/* Email + password form.  Top-aligned labels (Penzo 2006, NN/g),
              autocomplete tokens (WCAG 2.1 SC 1.3.5), validate-on-blur. */}
          <form onSubmit={handleSubmit(onSubmit)} className="space-y-5" noValidate>
            <div className="space-y-1.5">
              <Label htmlFor="email" className="text-sm">
                {t("emailLabel")}
              </Label>
              <Input
                id="email"
                type="email"
                autoComplete="username"
                inputMode="email"
                spellCheck={false}
                placeholder={t("emailPlaceholder")}
                aria-invalid={!!errors.email || !!topError}
                aria-describedby={errors.email ? "email-error" : undefined}
                className={cn(
                  "h-10 rounded-none",
                  errors.email && "border-destructive/60 focus-visible:ring-destructive/30",
                )}
                {...register("email")}
              />
              {errors.email && (
                <p
                  id="email-error"
                  className="text-xs text-destructive motion-safe:animate-in motion-safe:fade-in-0 motion-safe:duration-200"
                >
                  {errors.email.message}
                </p>
              )}
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <Label htmlFor="password" className="text-sm">
                  {t("passwordLabel")}
                </Label>
                {/* L-3: rendered only while Caps Lock is actually on — an
                    always-present (opacity-0) node stays in the a11y tree
                    even though it's invisible. role=status keeps it out of
                    the assertive announcement queue. */}
                {capsLock && (
                  <span
                    role="status"
                    aria-live="polite"
                    className="text-xs font-mono text-amber-600 dark:text-amber-400"
                  >
                    {t("capsLock")}
                  </span>
                )}
              </div>
              <div className="relative">
                <Input
                  id="password"
                  type={showPw ? "text" : "password"}
                  autoComplete="current-password"
                  placeholder="••••••••"
                  aria-invalid={!!errors.password || !!topError}
                  aria-describedby={errors.password ? "password-error" : undefined}
                  className={cn(
                    "h-10 pr-11 rounded-none",
                    errors.password && "border-destructive/60 focus-visible:ring-destructive/30",
                  )}
                  onKeyUp={checkCapsLock}
                  onKeyDown={checkCapsLock}
                  {...register("password")}
                />
                <button
                  type="button"
                  onClick={() => setShowPw(!showPw)}
                  className={cn(
                    "absolute right-1.5 top-1/2 -translate-y-1/2",
                    "h-8 w-8 grid place-items-center rounded-none",
                    "text-muted-foreground hover:text-foreground hover:bg-muted/60",
                    "motion-safe:transition-colors motion-safe:duration-150",
                  )}
                  aria-label={showPw ? t("hidePassword") : t("showPassword")}
                  aria-pressed={showPw}
                >
                  {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
              {errors.password && (
                <p
                  id="password-error"
                  className="text-xs text-destructive motion-safe:animate-in motion-safe:fade-in-0 motion-safe:duration-200"
                >
                  {errors.password.message}
                </p>
              )}
            </div>

            {/* Sign in button — outline / secondary surface.  SSO is the
                primary CTA; this is the fallback for password users.
                Enabled even when fields are empty (NN/g: disabled-until-
                valid is an anti-pattern; show error on submit instead). */}
            <Button
              type="submit"
              variant="outline"
              size="lg"
              className="w-full rounded-none font-medium motion-safe:transition-all motion-safe:duration-150 active:scale-[0.99]"
              disabled={isLoading || !signInReady}
            >
              {!signInReady ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  {t("loading")}
                </>
              ) : isLoading ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  {t("signingIn")}
                </>
              ) : (
                t("submit")
              )}
            </Button>
          </form>

          {/* Footer.  Quiet build-marker only — operator-grade, no marketing,
              no "Internal use only", no liveness widget.  The thin top border
              keeps the section delimited even at single-element width. */}
          <footer className="pt-3 border-t border-border flex items-center text-meta font-mono text-fg-tertiary">
            <span>{BUILD_VERSION} · {BUILD_DATE}</span>
          </footer>
        </div>
      </section>
    </main>
  )
}
