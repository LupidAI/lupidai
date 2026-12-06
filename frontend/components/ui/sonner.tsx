"use client"

import { useTheme } from "next-themes"
import { Toaster as Sonner, type ToasterProps } from "sonner"
import { CircleCheckIcon, InfoIcon, TriangleAlertIcon, OctagonXIcon, Loader2Icon } from "lucide-react"

// Phase E — operator-grade toaster chrome.
//
// Was Sonner with `richColors` (stock loud red/green tinting), default
// rounded corners, and per-toast close button.  Replaced with:
//
//   * boxy (--border-radius: 0) matching the rest of the dashboard
//   * per-tone class overrides using the project's Copper-Forge
//     semantic palette (rose / emerald / amber / sky / muted) — same
//     palette the Chip primitive uses, so a "success" toast looks
//     like an "ok" Chip
//   * static icons (no animate-ping anywhere) — except the loader,
//     which spins because that's the documented operator-grade
//     affordance for "in-flight" (steady-state distinction)
//
// Research:
// - LogRocket UX (2025): toasts are gentle reassurance, fade in 3-8s
// - Carbon Design notification pattern: subtle tinting > loud
// - WCAG 1.4.1: tone color + icon (shape) — not color alone
// - NN/g: avoid stacked / expanded toasts under a hover trap

const Toaster = ({ ...props }: ToasterProps) => {
  const { theme = "system" } = useTheme()

  return (
    <Sonner
      theme={theme as ToasterProps["theme"]}
      className="toaster group"
      // expand and richColors deliberately omitted — see header.
      expand={false}
      gap={6}
      icons={{
        success: <CircleCheckIcon className="size-3.5" />,
        info:    <InfoIcon className="size-3.5" />,
        warning: <TriangleAlertIcon className="size-3.5" />,
        error:   <OctagonXIcon className="size-3.5" />,
        // The loader IS in-flight — steady-state distinction permits
        // motion (research-backed: motion for "actively changing",
        // static for "steady state").  All other tones are static.
        loading: <Loader2Icon className="size-3.5 animate-spin" />,
      }}
      style={
        {
          "--normal-bg": "var(--popover)",
          "--normal-text": "var(--popover-foreground)",
          "--normal-border": "var(--border)",
          // Boxy register matches --radius: 0 globally.
          "--border-radius": "0",
          // Tighter font-size to match operator dialect (was 14px stock).
          "--font-size": "13px",
        } as React.CSSProperties
      }
      toastOptions={{
        classNames: {
          // Base shell — boxy, hairline, mono content area for any
          // identifier-bearing messages ("Created team 'Platform Eng'").
          //
          // W5-T10: toasts land over dense content (the Cedar side panel on
          // /policies/builder), so the surface must be OPAQUE and elevated.
          // The old 6%-tinted background let the code lines show through
          // and made both layers unreadable.  Surface = popover token +
          // the same elevation shadow the dropdown/popover primitives use;
          // tone is carried by the icon, a 2px left accent and the title
          // colour (WCAG 1.4.1: never colour alone) — not by a tint.
          toast: "!rounded-none !border !border-border !border-l-2 !bg-popover !text-popover-foreground !text-body !shadow-lg dark:!shadow-xl dark:!shadow-black/30",
          title: "!font-medium !text-body",
          description: "!text-meta !text-muted-foreground",
          // Per-tone accent — same semantic palette the Chip primitive
          // uses (M3 Copper-Forge consolidation).  Tone-700 on the light
          // popover and tone-400 on the dark popover are both AA for the
          // 13px medium title.
          success: "!border-l-emerald-600 dark:!border-l-emerald-400 [&_[data-icon]]:!text-emerald-700 dark:[&_[data-icon]]:!text-emerald-400 [&_[data-title]]:!text-emerald-700 dark:[&_[data-title]]:!text-emerald-400",
          info:    "!border-l-sky-600 dark:!border-l-sky-400 [&_[data-icon]]:!text-sky-700 dark:[&_[data-icon]]:!text-sky-400 [&_[data-title]]:!text-sky-700 dark:[&_[data-title]]:!text-sky-400",
          warning: "!border-l-amber-600 dark:!border-l-amber-400 [&_[data-icon]]:!text-amber-700 dark:[&_[data-icon]]:!text-amber-400 [&_[data-title]]:!text-amber-700 dark:[&_[data-title]]:!text-amber-400",
          error:   "!border-l-rose-600 dark:!border-l-rose-400 [&_[data-icon]]:!text-rose-700 dark:[&_[data-icon]]:!text-rose-400 [&_[data-title]]:!text-rose-700 dark:[&_[data-title]]:!text-rose-400",
          loading: "!border-l-border",
        },
      }}
      {...props}
    />
  )
}

export { Toaster }
