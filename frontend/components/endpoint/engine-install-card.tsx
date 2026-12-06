"use client"

/**
 * R10 (issue #10) — the ONE copy-paste command for an endpoint project.
 *
 * Shown by the new-project wizard right after an Endpoint project is created,
 * from the fleet-scope enrolment token central mints at create time
 * (`CreateProjectResponse.enrol_token`). The command carries ONLY that token:
 * the central URL is inside it, tenant / workspace / project resolve
 * server-side, and each device gets its own key at enrolment — no IDs, no
 * shared secrets.
 */

import { useState } from "react"
import { Check, Copy, KeyRound } from "lucide-react"
import { toast } from "sonner"

import { engineInstallCommand, resolveEnrolToken } from "@/lib/engine-install"
import { publicApiUrl } from "@/lib/public-api-url"
import type { ProjectEnrolToken } from "@/lib/types"

export function EngineInstallCard({ enrolToken }: { enrolToken: ProjectEnrolToken }) {
  const [copied, setCopied] = useState(false)
  const token = resolveEnrolToken(enrolToken.token, enrolToken.plaintext_key, publicApiUrl())
  const command = engineInstallCommand(token)
  const expires = new Date(enrolToken.expires_at)

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(command)
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    } catch {
      toast.error("Clipboard not available — select and copy manually")
    }
  }

  return (
    <section
      data-testid="engine-install-card"
      className="space-y-3 rounded-lg border border-border bg-card p-4"
    >
      <div className="flex items-center gap-2">
        <KeyRound className="h-4 w-4 text-fg-secondary" />
        <h3 className="text-body font-semibold text-fg-secondary">
          Install the engine on your Linux hosts
        </h3>
      </div>
      <p className="text-meta text-fg-secondary leading-relaxed">
        Run this one command as root on each host (x86_64 or aarch64). It
        downloads and verifies the engine, installs the service and enrols the
        host into this project. Nothing else to configure.
      </p>
      <div className="relative rounded-md border border-border bg-zinc-950/85 dark:bg-black/55">
        <pre
          data-testid="engine-install-command"
          className="px-3 py-3 pr-12 text-meta font-mono leading-relaxed whitespace-pre-wrap break-all text-emerald-400/95"
        >
          {command}
        </pre>
        <button
          type="button"
          onClick={copy}
          aria-label={copied ? "Copied" : "Copy command"}
          data-testid="engine-install-copy"
          className="absolute top-2 right-2 size-7 flex items-center justify-center rounded-md border border-border/30 bg-background/80 hover:border-border hover:bg-muted/40 transition-all"
        >
          {copied ? (
            <Check className="h-3.5 w-3.5 text-emerald-500" />
          ) : (
            <Copy className="h-3.5 w-3.5 text-fg-secondary" />
          )}
        </button>
      </div>
      <p
        data-testid="engine-install-token-note"
        className="text-meta text-fg-secondary leading-snug"
      >
        The token is shown once and enrols any number of hosts until{" "}
        <time dateTime={enrolToken.expires_at}>{expires.toLocaleString()}</time>.
        Treat it like a deploy key; mint a new one from the Devices page any
        time. Upgrade a host later with{" "}
        <code className="font-mono">sudo agentum-shield upgrade</code>.
      </p>
    </section>
  )
}
