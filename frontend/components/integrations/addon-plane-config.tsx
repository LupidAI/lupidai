"use client"

/**
 * Real copy-paste config block for the enforcement-plane add-ons that have
 * a concrete wiring recipe (forward-proxy → PDP reverse-proxy R22,
 * mcp-gateway → agentum-mcp, pii-advanced → R40).
 *
 * INTEG-C1: this block no longer renders an enforcement *posture* pill — the
 * honest posture (Enforced / Configured at the deployment plane / Planned)
 * lives on the marketplace card, driven by the backend `enforcement_status`.
 * Add-ons without a recipe (`getAddonPlaneMeta` → null) render nothing here.
 *
 * `data-testid`:
 *   - real config block:  `addon-plane-config-${addonId}`
 *   - per-line copy button: `addon-plane-copy-${addonId}-${idx}`
 */

import { useState } from "react"
import Link from "next/link"
import { Copy, Check, ShieldCheck } from "lucide-react"

import { toast } from "sonner"
import { getAddonPlaneMeta } from "@/components/integrations/addon-plane-meta"

export function AddonPlaneConfig({ addonId }: { addonId: string }) {
  const meta = getAddonPlaneMeta(addonId)
  const [copied, setCopied] = useState<number | null>(null)

  if (!meta) return null

  const copyLine = (idx: number, text: string) => {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      void navigator.clipboard.writeText(text).then(
        () => {
          setCopied(idx)
          toast.success("Copied to clipboard")
          setTimeout(() => setCopied((c) => (c === idx ? null : c)), 1500)
        },
        () => toast.error("Copy failed"),
      )
    }
  }

  return (
    <section
      data-testid={`addon-plane-config-${addonId}`}
      className="space-y-3 rounded-md border border-border bg-card p-3"
    >
      <div className="flex items-center gap-2">
        <ShieldCheck
          className="h-4 w-4 text-emerald-600 dark:text-emerald-400"
          aria-hidden
        />
        <h4 className="text-sm font-medium">{meta.configTitle}</h4>
      </div>

      {meta.configBlurb && (
        <p className="text-xs text-muted-foreground">{meta.configBlurb}</p>
      )}

      {meta.configLines && meta.configLines.length > 0 && (
        <div className="space-y-2">
          {meta.configLines.map((line, idx) => {
            const full = `${line.key}=${line.value}`
            return (
              <div key={line.key} className="space-y-0.5">
                <div className="flex items-center gap-2 rounded bg-muted/60 px-2 py-1 font-mono text-xs">
                  <code className="flex-1 break-all">
                    <span className="text-fg-secondary">{line.key}</span>
                    <span className="text-muted-foreground">=</span>
                    <span className="text-foreground">{line.value}</span>
                  </code>
                  <button
                    type="button"
                    aria-label={`copy ${line.key}`}
                    data-testid={`addon-plane-copy-${addonId}-${idx}`}
                    onClick={() => copyLine(idx, full)}
                    className="text-muted-foreground hover:text-foreground"
                  >
                    {copied === idx ? (
                      <Check className="h-3.5 w-3.5 text-emerald-600" aria-hidden />
                    ) : (
                      <Copy className="h-3.5 w-3.5" aria-hidden />
                    )}
                  </button>
                </div>
                {line.note && (
                  <p className="pl-0.5 text-meta text-fg-secondary">
                    {line.note}
                  </p>
                )}
              </div>
            )
          })}
        </div>
      )}

      {meta.link && (
        <Link
          href={meta.link.href}
          className="inline-block text-xs font-medium text-primary hover:underline"
          data-testid={`addon-plane-link-${addonId}`}
        >
          {meta.link.label} →
        </Link>
      )}
    </section>
  )
}
