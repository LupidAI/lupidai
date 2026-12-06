"use client"

/**
 * VG-15-S6 — "Add engine" sheet for Agent-kind (Shape-B sidecar) projects.
 *
 * Mirrors the endpoint `EnrollDeviceSheet` mint flow, but targets the
 * agentum-pdp engine install path instead of the shield daemon:
 *
 *   1. Mint an enrol token via `/launcher/enrol-token` — for an Agent-kind
 *      project we ALWAYS send `scope: 'single'` and NEVER a `fleet_id`
 *      (VG-15-S1 rejects fleet scope for Agent-kind projects, so the UI
 *      does not offer it).
 *   2. Render a copy-paste `agentum-pdp engine install --token … --gateway …
 *      --project-id … --workspace-id …` block plus `engine run`.
 *
 * The token (`engk_…`) is a credential — it is shown ONCE, never logged,
 * and there is no recovery path (see `LauncherEnrolTokenResponse`).
 *
 * Gated to Agent-kind projects only: `page.tsx` forks on `project.kind`,
 * so this sheet is mounted exclusively from `AgentProjectHome`.
 */

import { useMemo, useState } from "react"
import { useMutation } from "@tanstack/react-query"
import { toast } from "sonner"
import { Check, Clock, Copy, Cpu, KeyRound, Loader2, ShieldAlert, X } from "lucide-react"

import { Sheet, SheetContent } from "@/components/ui/sheet"
import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import { publicApiUrl } from "@/lib/public-api-url"
import { GatewayHint } from "@/components/gateway-hint"

// Agent-kind engine tokens are single-scope, 1h TTL. No fleet path.
const SINGLE_TTL_MS = 60 * 60 * 1000

// ─── Stage machine ──────────────────────────────────────────────────────────

type Stage =
  | { kind: "idle" }
  | { kind: "minting" }
  | { kind: "ready"; key: string; expiresAt: string }
  | { kind: "error"; message: string }

// ─── Helpers ────────────────────────────────────────────────────────────────

/**
 * M3 — the engine talks to the central Rust API, never the dashboard origin.
 * Delegates to the shared `publicApiUrl()` (NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL,
 * else an obvious placeholder the operator must edit).
 */
export function engineGatewayUrl(): string {
  return publicApiUrl()
}

/**
 * Compose the two-line `agentum-pdp engine install … && engine run` block.
 *
 * Exported for unit testing — the command wiring (all four flags plus the
 * token) is the load-bearing behaviour VG-15-S6 must guarantee. `gateway`
 * is injectable so the test does not depend on the ambient environment.
 */
export function composeEngineCommand(args: {
  token: string
  projectId: string
  workspaceId: string
  gateway?: string
}): string {
  const gateway = args.gateway ?? engineGatewayUrl()
  return [
    `agentum-pdp engine install --token ${args.token} \\`,
    `  --gateway ${gateway} \\`,
    `  --project-id ${args.projectId} \\`,
    `  --workspace-id ${args.workspaceId}`,
    `agentum-pdp engine run`,
  ].join("\n")
}

function relativeFromNow(iso: string): string {
  const ms = new Date(iso).getTime() - Date.now()
  if (ms <= 0) return "expired"
  const h = Math.floor(ms / 3_600_000)
  if (h >= 1) return `${h}h`
  return `${Math.max(1, Math.floor(ms / 60_000))}m`
}

/**
 * Translate backend enrol-token error shapes into operator-friendly copy.
 * The launcher path returns structured codes we map deterministically;
 * anything else falls through to the raw message.
 */
export function mapEngineMintError(e: Error): string {
  const msg = e.message
  if (msg.includes("project_kind_mismatch")) {
    return "This project is configured for endpoint devices, not an SDK/sidecar engine."
  }
  if (msg.toLowerCase().includes("not found") || msg.includes("404")) {
    return "Project not found in this workspace."
  }
  if (
    msg.toLowerCase().includes("permission") ||
    msg.toLowerCase().includes("forbidden") ||
    msg.includes("403")
  ) {
    return "You don’t have permission to add an engine to this project."
  }
  return msg
}

// ─── Sheet ───────────────────────────────────────────────────────────────────

type AddEngineSheetProps = {
  open: boolean
  onOpenChange: (o: boolean) => void
  projectId: string
  workspaceId: string
}

export function AddEngineSheet({
  open,
  onOpenChange,
  projectId,
  workspaceId,
}: AddEngineSheetProps) {
  const [stage, setStage] = useState<Stage>({ kind: "idle" })
  const [copiedKey, setCopiedKey] = useState(false)
  const [copiedCmd, setCopiedCmd] = useState(false)

  const mintMut = useMutation({
    mutationFn: async () => {
      const expiresAt = new Date(Date.now() + SINGLE_TTL_MS).toISOString()
      // Agent-kind: ALWAYS single scope, NEVER a fleet_id (S1 rejects fleet).
      const rec = await api.launcher.enrolToken({
        workspace_id: workspaceId,
        project_id: projectId,
        scope: "single",
        label: "engine",
        expires_at: expiresAt,
      })
      return { rec, expiresAt }
    },
    onSuccess: ({ rec, expiresAt }) => {
      setStage({ kind: "ready", key: rec.plaintext_key, expiresAt })
    },
    onError: (e: Error) => {
      const message = mapEngineMintError(e)
      setStage({ kind: "error", message })
      // Surface mint failures as a toast (do NOT log the token; only the
      // error text reaches the toast).
      toast.error(message)
    },
  })

  const handleGenerate = () => {
    setStage({ kind: "minting" })
    mintMut.mutate()
  }

  const command = useMemo(() => {
    const token = stage.kind === "ready" ? stage.key : "<token-not-generated>"
    return composeEngineCommand({ token, projectId, workspaceId })
  }, [stage, projectId, workspaceId])

  const copyTo = async (text: string, setFlag: (b: boolean) => void) => {
    try {
      await navigator.clipboard.writeText(text)
      setFlag(true)
      setTimeout(() => setFlag(false), 1500)
    } catch {
      toast.error("Clipboard not available — select and copy manually")
    }
  }

  // Reset to idle whenever the sheet closes so re-opening starts fresh
  // (and the shown-once token is not lingering in state).
  const handleOpenChange = (o: boolean) => {
    if (!o) {
      setStage({ kind: "idle" })
      setCopiedKey(false)
      setCopiedCmd(false)
    }
    onOpenChange(o)
  }

  return (
    <Sheet open={open} onOpenChange={handleOpenChange}>
      <SheetContent
        side="right"
        showCloseButton={false}
        className="!w-[600px] !max-w-[600px] p-0 gap-0 flex flex-col border-l border-border/30"
      >
        <div data-testid="add-engine-body" className="flex flex-col h-full">
          {/* Header */}
          <div className="flex items-center justify-between px-5 py-4 border-b border-border shrink-0">
            <div className="flex items-center gap-2.5">
              <div className="size-7 rounded-md bg-foreground/[0.12] border border-border flex items-center justify-center shrink-0">
                <Cpu className="h-3.5 w-3.5 text-fg-secondary" />
              </div>
              <div>
                <p className="text-body font-semibold text-foreground leading-none">Add engine</p>
                <p className="text-body text-fg-secondary mt-0.5">
                  Mint an install token, then run the agentum-pdp engine on your host
                </p>
              </div>
            </div>
            <button
              onClick={() => handleOpenChange(false)}
              className="size-7 flex items-center justify-center rounded-md text-fg-secondary hover:text-foreground hover:bg-muted/30 transition-all"
              aria-label="Close"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          {/* Body */}
          <div className="px-5 py-5 space-y-7 flex-1 overflow-y-auto">
            {/* STEP 1 — Mint */}
            <section className="space-y-3">
              <StepHeader index={1} label="Generate install token" />

              {stage.kind === "idle" && (
                <div className="rounded-md border border-border/55 bg-muted/15 px-4 py-4 space-y-3">
                  <p className="text-meta text-fg-secondary leading-relaxed">
                    Mints a single-use engine install token scoped to this
                    project. Valid for 1 hour and revoked automatically once
                    the engine checks in.
                  </p>
                  <button
                    data-testid="generate-engine-token-btn"
                    type="button"
                    onClick={handleGenerate}
                    className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md text-body font-semibold bg-foreground text-background hover:bg-foreground/88 transition-all"
                  >
                    <KeyRound className="h-3.5 w-3.5" />
                    Generate token
                  </button>
                </div>
              )}

              {stage.kind === "minting" && (
                <div className="rounded-md border border-border/55 bg-muted/15 px-4 py-4 flex items-center gap-2.5">
                  <Loader2 className="h-4 w-4 animate-spin text-fg-secondary" />
                  <p className="text-meta text-fg-secondary">Minting install token…</p>
                </div>
              )}

              {stage.kind === "error" && (
                <ErrorBanner
                  message={stage.message}
                  onRetry={() => setStage({ kind: "idle" })}
                />
              )}

              {stage.kind === "ready" && (
                <TokenCard
                  token={stage.key}
                  expiresAt={stage.expiresAt}
                  copied={copiedKey}
                  onCopy={() => copyTo(stage.key, setCopiedKey)}
                />
              )}
            </section>

            {/* STEP 2 — Install */}
            <section className="space-y-3">
              <StepHeader index={2} label="Install on host" />

              {stage.kind === "ready" ? (
                <>
                  <CommandBlock
                    command={command}
                    copied={copiedCmd}
                    onCopy={() => copyTo(command, setCopiedCmd)}
                  />
                  <GatewayHint subject="engine" />
                </>
              ) : (
                <div className="rounded-md border border-dashed border-border/55 bg-muted/10 px-4 py-6 text-center">
                  <p className="text-meta text-fg-secondary">
                    Generate a token in Step 1 to see the install command.
                  </p>
                </div>
              )}
            </section>
          </div>

          {/* Footer */}
          <div className="shrink-0 flex items-center justify-end px-5 py-4 border-t border-border bg-muted/15">
            <button
              onClick={() => handleOpenChange(false)}
              className="text-body font-medium text-fg-secondary hover:text-foreground transition-colors"
            >
              Close
            </button>
          </div>
        </div>
      </SheetContent>
    </Sheet>
  )
}

// ─── Pieces ──────────────────────────────────────────────────────────────────

function StepHeader({ index, label }: { index: number; label: string }) {
  return (
    <div className="flex items-center gap-2">
      <div className="size-5 rounded-sm border border-border bg-muted/30 flex items-center justify-center text-meta font-mono font-semibold text-fg-tertiary">
        {index}
      </div>
      <span className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
        {label}
      </span>
      <div className="flex-1 h-px bg-border/40" />
    </div>
  )
}

function TokenCard({
  token, expiresAt, copied, onCopy,
}: {
  token: string
  expiresAt: string
  copied: boolean
  onCopy: () => void
}) {
  return (
    <div
      data-testid="engine-token-card"
      className="rounded-md border border-emerald-500/35 bg-emerald-500/[0.06] px-4 py-3 space-y-2"
    >
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <KeyRound className="h-3.5 w-3.5 text-emerald-500" />
          <span className="text-meta font-semibold text-emerald-500/95 uppercase tracking-mono">
            Install token
          </span>
        </div>
        <span className="text-meta font-mono text-fg-secondary flex items-center gap-1">
          <Clock className="h-3 w-3" />
          expires in {relativeFromNow(expiresAt)}
        </span>
      </div>
      <div className="relative">
        <code
          data-testid="engine-token-value"
          className="block font-mono text-meta break-all bg-zinc-950/85 dark:bg-black/55 text-emerald-300/95 px-3 py-2 pr-10 rounded-md border border-border"
        >
          {token}
        </code>
        <button
          type="button"
          onClick={onCopy}
          aria-label={copied ? "Copied" : "Copy token"}
          className="absolute top-1.5 right-1.5 size-7 flex items-center justify-center rounded-md border border-border/30 bg-background/80 hover:border-border hover:bg-muted/40 transition-all"
        >
          {copied
            ? <Check className="h-3.5 w-3.5 text-emerald-500" />
            : <Copy className="h-3.5 w-3.5 text-fg-secondary" />}
        </button>
      </div>
      <p className="text-meta text-fg-secondary leading-snug">
        Single-use. Auto-revoked the moment the engine checks in. Shown once — copy it now.
      </p>
    </div>
  )
}

function CommandBlock({
  command, copied, onCopy,
}: {
  command: string
  copied: boolean
  onCopy: () => void
}) {
  return (
    <div className="relative rounded-md border border-border bg-zinc-950/85 dark:bg-black/55">
      <pre
        data-testid="engine-install-command"
        className="px-3 py-3 pr-12 text-meta font-mono leading-relaxed whitespace-pre-wrap break-all overflow-x-auto text-emerald-400/95"
      >
        {command}
      </pre>
      <button
        type="button"
        onClick={onCopy}
        aria-label={copied ? "Copied" : "Copy command"}
        title={copied ? "Copied" : "Copy"}
        className="absolute top-2 right-2 size-7 flex items-center justify-center rounded-md border border-border/30 bg-background/80 hover:border-border hover:bg-muted/40 transition-all"
      >
        {copied
          ? <Check className="h-3.5 w-3.5 text-emerald-500" />
          : <Copy className="h-3.5 w-3.5 text-fg-secondary" />}
      </button>
    </div>
  )
}

function ErrorBanner({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div className="rounded-md border border-rose-500/40 bg-rose-500/[0.07] p-3 flex items-start gap-3">
      <ShieldAlert className="h-4 w-4 text-rose-500 shrink-0 mt-0.5" />
      <div className="min-w-0 flex-1">
        <p className="text-meta font-semibold text-rose-500/95">
          Couldn&apos;t mint install token
        </p>
        <p className="text-meta text-rose-500/80 mt-0.5 break-words">{message}</p>
      </div>
      <button
        type="button"
        onClick={onRetry}
        className="shrink-0 inline-flex items-center gap-1.5 px-2.5 py-1 text-meta font-medium rounded-md border border-rose-500/40 text-rose-500 hover:bg-rose-500/10 transition-colors"
      >
        Retry
      </button>
    </div>
  )
}
