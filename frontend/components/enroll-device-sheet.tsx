"use client"

import { useEffect, useMemo, useRef, useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import {
  Apple, Check, ChevronDown, ChevronRight, Clock, Copy, KeyRound, Loader2,
  Monitor, RotateCw, ShieldAlert, Terminal, Users, X,
} from "lucide-react"

import { Sheet, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet"
import { Chip } from "@/components/chip"
import { api } from "@/lib/api"
import { useAuth } from "@/hooks/use-auth"
import type { Device } from "@/lib/types"
import { cn } from "@/lib/utils"
import { publicApiUrl } from "@/lib/public-api-url"
import { engineInstallCommand, resolveEnrolToken } from "@/lib/engine-install"
import { GatewayHint } from "@/components/gateway-hint"

// ─── Modes & platforms ──────────────────────────────────────────────────────

export type Mode = "daemon" | "wrapper"
export type Platform = "linux" | "macos" | "windows"
type Scope = "single" | "fleet"

// UX-50: plain-language copy. No "TLS interception", "PDP sync" or other
// internals here — say what the operator gets on the machine.
const MODE_OPTIONS: Array<{ id: Mode; title: string; hint: string }> = [
  {
    id: "daemon",
    title: "Whole machine",
    hint: "Watches AI traffic from every app on this machine, including Claude Code and Cursor. Recommended.",
  },
  {
    id: "wrapper",
    title: "One app only",
    hint: "Wraps a single command. No changes to the rest of the machine and no root needed.",
  },
]

const PLATFORM_OPTIONS: Array<{
  id: Platform
  label: string
  Icon: React.ComponentType<{ size?: number; className?: string }>
  available: boolean
}> = [
  { id: "linux",   label: "Linux",   Icon: Terminal, available: true  },
  { id: "macos",   label: "macOS",   Icon: Apple,    available: false },
  { id: "windows", label: "Windows", Icon: Monitor,  available: false },
]

const SINGLE_TTL_MS = 60 * 60 * 1000          // 1h
const FLEET_TTL_MS  = 24 * 60 * 60 * 1000     // 24h

// ─── Stage machine ──────────────────────────────────────────────────────────

type Stage =
  | { kind: "idle" }
  | { kind: "minting" }
  | { kind: "ready"; key: string; token?: string | null; keyId: string; expiresAt: string; scope: Scope; deviceName: string }
  | { kind: "waiting"; key: string; token?: string | null; keyId: string; expiresAt: string; scope: Scope; deviceName: string }
  | { kind: "enrolled"; device: Device; key: string; token?: string | null; keyId: string; expiresAt: string; scope: Scope; deviceName: string; enrolledIds: string[] }
  | { kind: "error"; message: string }

const POLL_INTERVAL_MS = 2_000

// ─── Helpers ────────────────────────────────────────────────────────────────

/**
 * Compose the copy-paste install command.
 *
 * R10 (issue #10): the Linux daemon command is the ONE install command —
 * `curl <central>/engine/install.sh | sudo sh -s -- --token <lpe1…>` — with
 * only the project enrolment token: no project / workspace ids, no API-key
 * flag, no shared secret. The token carries the central URL (the server's
 * `token`, else built from the console's public API URL + the raw key).
 *
 * M3: the URL is the central Rust API base (see `lib/public-api-url.ts`),
 * never the dashboard origin. `gateway` is injectable for unit tests.
 *
 * Exported for unit testing.
 */
export function composeCommand(
  mode: Mode,
  platform: Platform,
  key: string,
  projectId?: string,
  gateway?: string,
  serverToken?: string | null,
): string {
  const url = gateway ?? publicApiUrl()
  if (mode === "daemon" && platform === "linux") {
    return engineInstallCommand(resolveEnrolToken(serverToken, key, url))
  }
  const sudoPrefix = platform === "windows" ? "" : "sudo "
  // PowerShell continuation = backtick at line end; POSIX = backslash.
  const psProjectLine = projectId ? ` \`\n  --project-id ${projectId}` : ""
  const shProjectLine = projectId ? ` \\\n  --project-id ${projectId}` : ""

  if (mode === "daemon") {
    if (platform === "windows") {
      return [
        "# Run in an elevated PowerShell",
        `agentum-shield.exe shield \`\n  --gateway ${url}${psProjectLine} \`\n  --api-key ${key}`,
      ].join("\n")
    }
    return `${sudoPrefix}agentum-shield shield \\\n  --gateway ${url}${shProjectLine} \\\n  --api-key ${key}`
  }

  if (platform === "windows") {
    return [
      "# Run in PowerShell",
      `agentum-shield.exe run \`\n  --gateway ${url}${psProjectLine} \`\n  --api-key ${key} \`\n  --name my-agent \`\n  --purpose "Wrap Claude Code" \`\n  -- claude`,
    ].join("\n")
  }
  return `agentum-shield run \\\n  --gateway ${url}${shProjectLine} \\\n  --api-key ${key} \\\n  --name my-agent \\\n  --purpose "Wrap Claude Code" \\\n  -- claude`
}

function slugify(s: string): string {
  return s.trim().toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 48)
}

function relativeFromNow(iso: string): string {
  const ms = new Date(iso).getTime() - Date.now()
  if (ms <= 0) return "expired"
  const h = Math.floor(ms / 3_600_000)
  if (h >= 1) return `${h}h`
  return `${Math.max(1, Math.floor(ms / 60_000))}m`
}

// ─── Sheet ───────────────────────────────────────────────────────────────────

/**
 * Discriminated union for the sheet's mint path:
 *   - both `projectId` AND `workspaceId` set → mint via
 *     `/launcher/enrol-token` (project-scoped enrol key).
 *   - both omitted → mint via legacy `adminKeys.create` (tenant-scoped
 *     admin key). Used by older call sites that haven't been wired into
 *     the project-scope flow.
 *
 * TypeScript rejects setting only one of the two — the type union
 * disallows it.
 */
type ProjectScope =
  | { projectId: string; workspaceId: string }
  | { projectId?: undefined; workspaceId?: undefined }

type EnrollDeviceSheetProps = {
  open: boolean
  onOpenChange: (o: boolean) => void
  onDeviceEnrolled?: (device: Device) => void
  /**
   * "sheet" (default) wraps the body in a Radix `<Sheet>` slide-over.
   * "inline" returns just the body — used by the wizard's terminal step
   * which embeds the form inside its own max-w-3xl shell.
   */
  mode?: "inline" | "sheet"
} & ProjectScope

export function EnrollDeviceSheet({
  open,
  onOpenChange,
  onDeviceEnrolled,
  mode = "sheet",
  projectId,
  workspaceId,
}: EnrollDeviceSheetProps) {
  const auth = useAuth()
  const qc = useQueryClient()

  const [stage, setStage] = useState<Stage>({ kind: "idle" })
  // `installMode` is the daemon-vs-wrapper choice for the install command.
  // Renamed from `mode` (legacy) to avoid colliding with the `mode` prop
  // (sheet vs inline render layout).
  const [installMode, setInstallMode] = useState<Mode>("daemon")
  const [platform, setPlatform] = useState<Platform>("linux")
  const [scope, setScope] = useState<Scope>("single")
  const [deviceName, setDeviceName] = useState("")
  const [copiedKey, setCopiedKey] = useState(false)
  const [copiedCmd, setCopiedCmd] = useState(false)
  // UX-50: the install command is the one artifact shown by default; the
  // raw token (needed only for manual installs) sits behind a toggle so the
  // sheet never shows two different secrets side by side.
  const [showRawToken, setShowRawToken] = useState(false)

  // Maps device_id → last_heartbeat_at at the moment the token was minted.
  // We need the heartbeat (not just the id) so the confirmation can fire on
  // re-enrollment of an already-registered device, whose device_id is already
  // present but whose heartbeat advances once the daemon checks in again.
  const baselineRef = useRef<Map<string, string | null> | null>(null)
  // Mirror of `baselineRef != null` for use during render. Reading a ref
  // during render is impure (React Compiler rule); the poller's `enabled`
  // gate reads this state instead.
  const [baselineReady, setBaselineReady] = useState(false)
  const operatorEmail = auth.user?.email ?? ""

  // Reset state on open/close.
  useEffect(() => {
    if (!open) {
      baselineRef.current = null
      setBaselineReady(false)
      setStage({ kind: "idle" })
      setDeviceName("")
      setScope("single")
      setInstallMode("daemon")
      setPlatform("linux")
      setCopiedKey(false)
      setCopiedCmd(false)
      setShowRawToken(false)
    }
  }, [open])

  // When both projectId + workspaceId are supplied, the sheet is in
  // "project-scoped" mode and mints via `/launcher/enrol-token`.
  // Otherwise it falls back to the legacy tenant-admin key path
  // (`/tenant/api-keys`).
  const projectScoped = projectId != null && workspaceId != null

  const mintMut = useMutation({
    mutationFn: async () => {
      const ttl = scope === "fleet" ? FLEET_TTL_MS : SINGLE_TTL_MS
      const expiresAt = new Date(Date.now() + ttl).toISOString()
      const labelBase = deviceName.trim() || "device"
      const label = scope === "fleet"
        ? `fleet-token · ${slugify(labelBase)}`
        : `device · ${slugify(labelBase)}`
      if (projectScoped) {
        // workspaceId/projectId are both non-null here per the
        // discriminated union in EnrollDeviceSheetProps.
        const rec = await api.launcher.enrolToken({
          workspace_id: workspaceId,
          project_id: projectId,
          scope,
          label,
          expires_at: expiresAt,
        })
        return { rec, expiresAt }
      }
      const rec = await api.adminKeys.create({
        email: operatorEmail,
        role: "operator",
        label,
        expires_at: expiresAt,
      })
      return { rec, expiresAt }
    },
    onSuccess: ({ rec, expiresAt }) => {
      setStage({
        kind: "ready",
        key: rec.plaintext_key,
        token: "token" in rec ? rec.token : null,
        keyId: rec.id,
        expiresAt,
        scope,
        deviceName: deviceName.trim(),
      })
    },
    onError: (e: Error) =>
      setStage({ kind: "error", message: mapMintError(e, projectScoped) }),
  })

  const handleGenerate = async () => {
    // Legacy admin-keys path needs the operator email for the key creator.
    // The launcher path doesn't (the backend derives the operator from the
    // HMAC header), so we only gate on email when in fallback mode.
    if (!projectScoped && !operatorEmail) return
    setStage({ kind: "minting" })
    try {
      const resp = await api.devices.list(
        projectScoped ? { workspace_id: workspaceId, project_id: projectId } : undefined,
      )
      baselineRef.current = new Map(
        resp.devices.map((d) => [d.device_id, d.last_heartbeat_at]),
      )
      setBaselineReady(true)
    } catch (e) {
      setStage({ kind: "error", message: (e as Error).message })
      return
    }
    mintMut.mutate()
  }

  // Once minted, arm the poller.
  useEffect(() => {
    if (stage.kind === "ready") {
      setStage({ ...stage, kind: "waiting" })
    }
  }, [stage])

  const isWaiting = stage.kind === "waiting" || stage.kind === "enrolled"

  // Project-scoped poll narrows to project devices so an enrol in another
  // project doesn't trigger a false-positive "device joined".
  const polling = useQuery({
    queryKey: projectScoped
      ? ["devices", "enroll-poll", "project", projectId]
      : ["devices", "enroll-poll"],
    queryFn: () =>
      api.devices.list(
        projectScoped ? { workspace_id: workspaceId, project_id: projectId } : undefined,
      ),
    refetchInterval: isWaiting ? POLL_INTERVAL_MS : false,
    enabled: isWaiting && baselineReady,
    staleTime: 0,
  })

  // Fold poller results into the stage.
  useEffect(() => {
    if (stage.kind !== "waiting" && stage.kind !== "enrolled") return
    const baseline = baselineRef.current
    if (!baseline || !polling.data) return
    // A device counts as "enrolled by this action" when it is either brand-new
    // (its device_id was absent from the pre-mint baseline) OR an existing
    // device that has re-checked-in since the token was minted (its
    // last_heartbeat_at advanced). Without the re-enroll branch the dialog hung
    // on "Waiting for the first device to check in" forever whenever an
    // already-registered device was re-enrolled (same device_id) — even though
    // the daemon enrolled and started intercepting. `enrolled_at` is not a
    // usable signal: the backend leaves it untouched on re-enrol (device.rs
    // refreshes status/updated_at only), so the heartbeat is the reliable
    // post-mint liveness marker the device list exposes.
    const fresh = polling.data.devices.filter((d) => {
      if (!baseline.has(d.device_id)) return true
      const prevHeartbeat = baseline.get(d.device_id) ?? null
      return d.last_heartbeat_at != null && d.last_heartbeat_at !== prevHeartbeat
    })
    if (fresh.length === 0) return

    if (stage.kind === "waiting") {
      setStage({
        kind: "enrolled",
        device: fresh[0],
        key: stage.key,
        keyId: stage.keyId,
        expiresAt: stage.expiresAt,
        scope: stage.scope,
        deviceName: stage.deviceName,
        enrolledIds: fresh.map((d) => d.device_id),
      })
      qc.invalidateQueries({ queryKey: ["devices"] })
    } else if (stage.kind === "enrolled" && stage.scope === "fleet") {
      const next = fresh.map((d) => d.device_id)
      if (next.length !== stage.enrolledIds.length) {
        setStage({ ...stage, enrolledIds: next })
      }
    }
  }, [polling.data, stage, qc])

  // Single-device legacy path: auto-revoke the admin key after first
  // checkin. In project-scoped mode the backend handles the single-shot
  // revocation server-side, so we don't issue a client-side DELETE.
  useEffect(() => {
    if (stage.kind !== "enrolled" || stage.scope !== "single") return
    if (projectScoped) return
    api.adminKeys.revoke(stage.keyId).catch(() => { /* noop */ })
    qc.invalidateQueries({ queryKey: ["admin-api-keys"] })
  }, [stage, qc, projectScoped])

  const command = useMemo(() => {
    const hasToken = stage.kind === "ready" || stage.kind === "waiting" || stage.kind === "enrolled"
    const key = hasToken ? stage.key : "<token-not-generated>"
    const serverToken = hasToken ? stage.token : null
    return composeCommand(installMode, platform, key, projectId, undefined, serverToken)
  }, [installMode, platform, stage, projectId])

  const tokenStage = stage.kind === "ready" || stage.kind === "waiting" || stage.kind === "enrolled"
    ? stage
    : null

  const platformAvailable = PLATFORM_OPTIONS.find((p) => p.id === platform)?.available ?? false
  // In project-scoped mode the backend identifies the operator from the
  // HMAC header — no need for `operatorEmail`. In legacy mode the email
  // is the admin-key creator and must be present.
  const canMint =
    (projectScoped || !!operatorEmail) &&
    deviceName.trim().length > 0 &&
    stage.kind === "idle" &&
    platformAvailable

  const copyTo = async (text: string, setFlag: (b: boolean) => void) => {
    try {
      await navigator.clipboard.writeText(text)
      setFlag(true)
      setTimeout(() => setFlag(false), 1500)
    } catch {
      toast.error("Clipboard not available — select and copy manually")
    }
  }

  const handleViewDevice = () => {
    if (stage.kind !== "enrolled") return
    onOpenChange(false)
    onDeviceEnrolled?.(stage.device)
  }

  const handleRevokeFleet = async () => {
    if (stage.kind !== "enrolled" || stage.scope !== "fleet") return
    if (projectScoped) {
      try {
        await api.launcher.revokeToken(stage.keyId)
        qc.invalidateQueries({
          queryKey: [
            "devices",
            { workspace_id: workspaceId, project_id: projectId },
          ],
        })
        toast.success("Fleet token revoked")
        onOpenChange(false)
      } catch (e) {
        toast.error(`Revoke failed: ${(e as Error).message}`)
      }
      return
    }
    try {
      await api.adminKeys.revoke(stage.keyId)
      qc.invalidateQueries({ queryKey: ["admin-api-keys"] })
      toast.success("Fleet token revoked")
      onOpenChange(false)
    } catch (e) {
      toast.error(`Revoke failed: ${(e as Error).message}`)
    }
  }

  const body = (
    <div
      data-testid="enroll-device-body"
      className={cn(
        "flex flex-col",
        // Sheet wrapper provides the chrome; inline mode renders inside
        // the caller's layout (e.g. the wizard's max-w-3xl shell) so we
        // skip the absolute sizing.
        mode === "sheet" ? "h-full" : "gap-0",
      )}
    >
        {/* Header — only rendered inside the slide-over. The inline caller
            (wizard) supplies its own step header above the form, so we
            keep the inline body clean. */}
        {mode === "sheet" && (
        <div className="flex items-center justify-between px-5 py-4 border-b border-border shrink-0">
          <div className="flex items-center gap-2.5">
            <div className="size-7 rounded-md bg-surface-2 border border-border flex items-center justify-center shrink-0">
              <Monitor className="h-3.5 w-3.5 text-fg-secondary" />
            </div>
            <div>
              <SheetTitle
                data-testid="enroll-device-title"
                className="text-subhead font-semibold text-foreground leading-none"
              >
                Enroll device
              </SheetTitle>
              <SheetDescription className="text-body text-fg-secondary mt-1">
                Watches AI traffic on this machine and applies this project&apos;s policies.
              </SheetDescription>
            </div>
          </div>
          <button
            onClick={() => onOpenChange(false)}
            className="size-7 flex items-center justify-center rounded-md text-fg-secondary hover:text-foreground hover:bg-muted/30 transition-all"
            aria-label="Close"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        )}

        {/* Body */}
        <div
          className={cn(
            "px-5 py-5 space-y-7",
            mode === "sheet" ? "flex-1 overflow-y-auto" : "",
          )}
        >

          {/* STEP 1 — Name the device + how many machines. */}
          <section className="space-y-3">
            <StepHeader index={1} label="Name the device" />

            <div className="space-y-1.5">
              <label
                htmlFor="enroll-device-name"
                className="text-meta font-medium text-fg-secondary"
              >
                Device name
              </label>
              <input
                id="enroll-device-name"
                data-testid="device-name-input"
                type="text"
                value={deviceName}
                onChange={(e) => setDeviceName(e.target.value)}
                disabled={stage.kind !== "idle"}
                placeholder="e.g. jane-laptop"
                className="w-full px-3 py-2 text-body bg-muted/20 border border-border rounded-md focus:outline-none focus:border-foreground/70 disabled:opacity-60 placeholder:text-fg-tertiary"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <ScopeCard
                id="single"
                active={scope === "single"}
                disabled={stage.kind !== "idle"}
                onClick={() => setScope("single")}
                title="One machine"
                hint="Works once and expires in 1 hour. Recommended."
                Icon={KeyRound}
              />
              <ScopeCard
                id="fleet"
                active={scope === "fleet"}
                disabled={stage.kind !== "idle"}
                onClick={() => setScope("fleet")}
                title="Many machines"
                hint="One command for many machines for 24 hours. Revoke it when you're done."
                Icon={Users}
              />
            </div>

            {stage.kind === "idle" && (
              <div className="flex flex-wrap items-center gap-3">
                <button
                  data-testid="generate-token-btn"
                  type="button"
                  disabled={!canMint}
                  onClick={handleGenerate}
                  className={cn(
                    "inline-flex items-center gap-2 px-3.5 py-2 rounded-md text-body font-semibold transition-all",
                    canMint
                      ? "bg-primary text-primary-foreground hover:bg-primary/90"
                      : "bg-muted/40 text-fg-tertiary cursor-not-allowed",
                  )}
                >
                  <Terminal className="h-3.5 w-3.5" />
                  Create install command
                </button>
                {!projectScoped && !operatorEmail && (
                  <p className="text-meta text-destructive">Sign in to continue.</p>
                )}
                {(projectScoped || operatorEmail) && deviceName.trim().length === 0 && (
                  <p className="text-meta text-fg-tertiary">Name the device first.</p>
                )}
                {!projectScoped && operatorEmail && deviceName.trim().length > 0 && (
                  <p className="text-meta text-fg-tertiary">
                    Also listed under Settings → API keys until it expires.
                  </p>
                )}
              </div>
            )}

            {stage.kind === "minting" && (
              <div className="flex items-center gap-2.5 py-1">
                <Loader2 className="h-4 w-4 animate-spin text-fg-secondary" />
                <p className="text-meta text-fg-secondary">Creating the install command…</p>
              </div>
            )}

            {stage.kind === "error" && (
              <ErrorBanner
                message={stage.message}
                onRetry={() => setStage({ kind: "idle" })}
              />
            )}
          </section>

          {/* STEP 2 — Run the command. The install command is the primary
              artifact; the raw token is behind "Show raw token". */}
          <section className="space-y-3">
            <StepHeader index={2} label="Run this on the machine" />

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2" role="radiogroup" aria-label="What to protect">
              {MODE_OPTIONS.map((opt) => {
                const active = installMode === opt.id
                return (
                  <button
                    key={opt.id}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    data-testid={`install-mode-${opt.id}`}
                    onClick={() => setInstallMode(opt.id)}
                    className={cn(
                      "text-left px-3 py-3 border rounded-md transition-all",
                      active
                        ? "border-foreground/70 bg-foreground/[0.06]"
                        : "border-border/55 hover:border-border/80 hover:bg-muted/20",
                    )}
                  >
                    <div className="flex items-center gap-2 mb-1">
                      <div className={cn(
                        "size-3.5 rounded-full border flex items-center justify-center transition-colors",
                        active ? "border-foreground bg-foreground" : "border-border/70 bg-transparent",
                      )}>
                        {active && <div className="size-1.5 rounded-full bg-background" />}
                      </div>
                      <span className="text-body font-semibold text-foreground">
                        {opt.title}
                      </span>
                    </div>
                    <p className="text-meta text-fg-secondary leading-snug">
                      {opt.hint}
                    </p>
                  </button>
                )
              })}
            </div>

            <div className="flex gap-1 border-b border-border">
              {PLATFORM_OPTIONS.map(({ id, label, Icon, available }) => {
                const active = platform === id
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setPlatform(id)}
                    data-testid={`platform-tab-${id}`}
                    className={cn(
                      "inline-flex items-center gap-1.5 px-3 h-8 text-meta font-medium transition-colors -mb-px border-b-2",
                      active
                        ? "border-foreground text-foreground"
                        : "border-transparent text-fg-secondary hover:text-foreground",
                    )}
                  >
                    <Icon size={13} className="shrink-0" />
                    {label}
                    {!available && (
                      <Chip tone="muted" className="ml-1 py-px text-meta">
                        Soon
                      </Chip>
                    )}
                  </button>
                )
              })}
            </div>

            {!platformAvailable ? (
              <ComingSoonPanel platform={platform} />
            ) : tokenStage ? (
              <>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-meta font-medium text-fg-secondary">
                    Install command
                  </span>
                  <span
                    data-testid="enroll-command-expiry"
                    className="text-meta text-fg-secondary inline-flex items-center gap-1"
                  >
                    <Clock className="h-3 w-3" />
                    {tokenStage.scope === "fleet" ? "Reusable · " : "Single use · "}
                    expires in {relativeFromNow(tokenStage.expiresAt)}
                  </span>
                </div>
                <CommandBlock
                  command={command}
                  copied={copiedCmd}
                  onCopy={() => copyTo(command, setCopiedCmd)}
                />
                {installMode === "daemon" && (
                  <p
                    data-testid="enroll-command-hint"
                    className="text-meta text-fg-secondary leading-snug"
                  >
                    Run it as root on a Linux machine (x86_64 or arm64). It
                    installs Lupid, connects the machine to this project, and
                    the machine then gets its own key. Upgrade later with{" "}
                    <code className="font-mono">sudo agentum-shield upgrade</code>.
                  </p>
                )}
                <GatewayHint subject="daemon" />

                <button
                  type="button"
                  data-testid="show-raw-token-toggle"
                  aria-expanded={showRawToken}
                  onClick={() => setShowRawToken((v) => !v)}
                  className="inline-flex items-center gap-1 text-meta font-medium text-fg-secondary hover:text-foreground transition-colors"
                >
                  {showRawToken
                    ? <ChevronDown className="h-3.5 w-3.5" />
                    : <ChevronRight className="h-3.5 w-3.5" />}
                  {showRawToken ? "Hide raw token" : "Show raw token"}
                </button>
                {showRawToken && (
                  <TokenCard
                    token={tokenStage.key}
                    scope={tokenStage.scope}
                    copied={copiedKey}
                    onCopy={() => copyTo(tokenStage.key, setCopiedKey)}
                  />
                )}
              </>
            ) : (
              <div className="rounded-md border border-dashed border-border/55 bg-muted/10 px-4 py-6 text-center">
                <p className="text-meta text-fg-secondary">
                  Create the install command above to see it here.
                </p>
              </div>
            )}
          </section>

          {/* STEP 3 — Confirm */}
          <section className="space-y-2.5">
            <StepHeader index={3} label="Device connects" />
            {stage.kind === "enrolled" ? (
              stage.scope === "fleet" ? (
                <FleetEnrolledCard count={stage.enrolledIds.length} />
              ) : (
                <EnrolledCard device={stage.device} />
              )
            ) : (
              <WaitingCard active={stage.kind === "waiting"} scope={scope} />
            )}
          </section>
        </div>

        {/* Footer — only rendered inside the slide-over. The wizard
            inline caller has its own Next/Back footer below the body. */}
        {mode === "sheet" && (
        <div className="shrink-0 flex items-center justify-between gap-3 px-5 py-4 border-t border-border bg-muted/15">
          <div className="min-w-0 text-meta text-fg-secondary">
            {stage.kind === "enrolled" && stage.scope === "single" ? (
              "Device is connected and protected."
            ) : stage.kind === "enrolled" && stage.scope === "fleet" ? (
              `${stage.enrolledIds.length} device${stage.enrolledIds.length === 1 ? "" : "s"} enrolled · command still active`
            ) : stage.kind === "waiting" ? (
              <span
                data-testid="enroll-waiting-footer"
                role="status"
                className="inline-flex items-center gap-2"
              >
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden />
                Waiting for the device to connect…
              </span>
            ) : null}
          </div>
          {stage.kind === "enrolled" && stage.scope === "single" ? (
            <button
              onClick={handleViewDevice}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-md text-body font-semibold bg-primary text-primary-foreground hover:bg-primary/90 transition-all"
            >
              View device
            </button>
          ) : stage.kind === "enrolled" && stage.scope === "fleet" ? (
            <button
              onClick={handleRevokeFleet}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-md text-body font-semibold border border-destructive/40 text-destructive hover:bg-destructive/10 transition-all"
            >
              Revoke command & close
            </button>
          ) : (
            <button
              onClick={() => onOpenChange(false)}
              className="text-body font-medium text-fg-secondary hover:text-foreground transition-colors"
            >
              Close
            </button>
          )}
        </div>
        )}
    </div>
  )

  if (mode === "inline") {
    return body
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        side="right"
        showCloseButton={false}
        className="!w-[600px] !max-w-[100vw] p-0 gap-0 flex flex-col border-l border-border/30"
      >
        {body}
      </SheetContent>
    </Sheet>
  )
}

// ─── Error mapping ──────────────────────────────────────────────────────────

/**
 * Translate backend error shapes into operator-friendly copy.
 * The legacy admin-keys path uses ad-hoc messages; the launcher path
 * returns structured codes we can map deterministically.
 */
function mapMintError(e: Error, projectScoped: boolean): string {
  if (!projectScoped) return e.message
  const msg = e.message
  if (msg.includes("project_kind_mismatch")) {
    return "This project governs apps through the Lupid SDK, not devices. Enroll devices in an Endpoint project."
  }
  if (msg.includes("workspace_id_required_with_project_id")) {
    // Defensive — the TypeScript prop union should make this impossible.
    return "Missing workspace for this project. Reload the page and try again."
  }
  if (msg.toLowerCase().includes("not found") || msg.includes("404")) {
    return "Project not found in this workspace."
  }
  if (
    msg.toLowerCase().includes("permission") ||
    msg.toLowerCase().includes("forbidden") ||
    msg.includes("403")
  ) {
    return "You don’t have permission to enroll devices in this project."
  }
  return msg
}

// ─── Pieces ──────────────────────────────────────────────────────────────────

function StepHeader({ index, label }: { index: number; label: string }) {
  return (
    <div className="flex items-center gap-2">
      <div className="size-5 rounded-sm border border-border bg-muted/30 flex items-center justify-center text-meta font-semibold text-fg-tertiary">
        {index}
      </div>
      <span className="text-body font-medium text-foreground">
        {label}
      </span>
      <div className="flex-1 h-px bg-border/40" />
    </div>
  )
}

function ScopeCard({
  id, active, disabled, onClick, title, hint, Icon,
}: {
  id: Scope
  active: boolean
  disabled: boolean
  onClick: () => void
  title: string
  hint: string
  Icon: React.ComponentType<{ className?: string }>
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      aria-pressed={active}
      data-testid={`scope-card-${id}`}
      className={cn(
        "text-left px-3 py-3 border rounded-md transition-all",
        active
          ? "border-foreground/70 bg-foreground/[0.06]"
          : "border-border/55 hover:border-border/80 hover:bg-muted/20",
        disabled && "opacity-60 cursor-not-allowed hover:border-border/55 hover:bg-transparent",
      )}
    >
      <div className="flex items-center gap-2 mb-1">
        <Icon className="h-3.5 w-3.5 text-fg-secondary" />
        <span className="text-body font-semibold text-foreground">{title}</span>
      </div>
      <p className="text-meta text-fg-secondary leading-snug">{hint}</p>
    </button>
  )
}

/**
 * The raw token, shown only behind "Show raw token" (UX-50). The install
 * command above already embeds it; this is for manual installs.
 */
function TokenCard({
  token, scope, copied, onCopy,
}: {
  token: string
  scope: Scope
  copied: boolean
  onCopy: () => void
}) {
  return (
    <div
      data-testid="token-card"
      className="rounded-md border border-border bg-surface-2 px-4 py-3 space-y-2"
    >
      <div className="flex items-center gap-2">
        <KeyRound className="h-3.5 w-3.5 text-fg-secondary" />
        <span className="text-meta font-semibold text-foreground">
          {scope === "fleet" ? "Reusable token" : "Single-use token"}
        </span>
      </div>
      <div className="relative">
        <code className="block font-mono text-meta break-all bg-background text-foreground px-3 py-2 pr-10 rounded-md border border-border">
          {token}
        </code>
        <button
          type="button"
          onClick={onCopy}
          aria-label={copied ? "Copied" : "Copy token"}
          className="absolute top-1.5 right-1.5 size-7 flex items-center justify-center rounded-md border border-border/30 bg-background/80 hover:border-border hover:bg-muted/40 transition-all"
        >
          {copied
            ? <Check className="h-3.5 w-3.5 text-status-ok-fg" />
            : <Copy className="h-3.5 w-3.5 text-fg-secondary" />}
        </button>
      </div>
      <p className="text-meta text-fg-secondary leading-snug">
        Only needed for manual installs — the command above already includes it.{" "}
        {scope === "fleet"
          ? "Anyone with it can enroll machines into this project until it expires."
          : "Shown once. It stops working as soon as the device connects."}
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
    <div className="relative rounded-md border border-border bg-zinc-950 dark:bg-black/55">
      <pre
        data-testid="enroll-command"
        className="px-3 py-3 pr-12 text-meta font-mono leading-relaxed whitespace-pre-wrap break-all overflow-x-auto text-zinc-100"
      >
        {command}
      </pre>
      <button
        type="button"
        onClick={onCopy}
        data-testid="enroll-command-copy"
        aria-label={copied ? "Copied" : "Copy command"}
        title={copied ? "Copied" : "Copy"}
        className="absolute top-2 right-2 size-7 flex items-center justify-center rounded-md border border-border/30 bg-background/80 hover:border-border hover:bg-muted/40 transition-all"
      >
        {copied
          ? <Check className="h-3.5 w-3.5 text-status-ok-fg" />
          : <Copy className="h-3.5 w-3.5 text-fg-secondary" />}
      </button>
    </div>
  )
}

function ComingSoonPanel({ platform }: { platform: Platform }) {
  const name = platform === "macos" ? "macOS" : "Windows"
  return (
    <div
      data-testid="coming-soon-panel"
      className="rounded-md border border-border/55 bg-muted/15 px-4 py-5 flex items-start gap-3"
    >
      <div className="size-8 rounded-md bg-muted/40 border border-border flex items-center justify-center shrink-0">
        <Clock className="h-4 w-4 text-fg-secondary" />
      </div>
      <div className="min-w-0 space-y-1">
        <p className="text-body font-semibold text-foreground">
          {name} support is coming soon
        </p>
        <p className="text-meta text-fg-secondary leading-relaxed">
          Lupid runs on Linux machines today and {name} support is in
          progress. Switch to the Linux tab to enroll a Linux machine.
        </p>
      </div>
    </div>
  )
}

function WaitingCard({ active, scope }: { active: boolean; scope: Scope }) {
  return (
    <div
      data-testid="enroll-waiting-card"
      className="rounded-md border border-border/55 bg-muted/15 px-4 py-4 flex items-center gap-3"
    >
      <div className="relative shrink-0">
        <div className={cn(
          "size-2.5 rounded-full",
          active ? "bg-status-warn-fg" : "bg-zinc-500/60",
        )} />
        {active && (
          <div className="absolute inset-0 size-2.5 rounded-full bg-status-warn-fg opacity-60 animate-ping" />
        )}
      </div>
      <div className="min-w-0">
        <p className="text-body font-semibold text-foreground">
          {active
            ? scope === "fleet" ? "Waiting for the first device to connect" : "Waiting for the device to connect"
            : "Not started"}
        </p>
        <p className="text-meta text-fg-secondary leading-snug mt-0.5">
          {!active
            ? "Create the install command and run it on the machine."
            : scope === "fleet"
              ? "Each machine that runs the command shows up in the device list. The command keeps working until you revoke it or it expires."
              : "This turns green on its own when the device connects. No need to refresh."}
        </p>
      </div>
    </div>
  )
}

function EnrolledCard({ device }: { device: Device }) {
  return (
    <div
      data-testid="enroll-enrolled-card"
      className="rounded-md border border-status-ok-border bg-status-ok-bg px-4 py-4 space-y-3"
    >
      <div className="flex items-center gap-3">
        <div className="size-9 rounded-md border border-status-ok-border flex items-center justify-center shrink-0">
          <Check className="h-4 w-4 text-status-ok-fg" />
        </div>
        <div className="min-w-0">
          <p className="text-body font-semibold text-foreground">Device enrolled</p>
          <p className="text-meta text-fg-secondary truncate">
            {device.machine_hostname} · {device.platform}
            {device.launcher_version && (
              <> · v{device.launcher_version}</>
            )}
          </p>
        </div>
      </div>
      <div className="grid grid-cols-2 gap-3 pt-2 border-t border-status-ok-border">
        <Field label="Device ID" value={device.device_id} mono />
        <Field
          label="Status"
          value={device.status}
          valueClass="text-status-ok-fg font-semibold capitalize"
        />
      </div>
    </div>
  )
}

function FleetEnrolledCard({ count }: { count: number }) {
  return (
    <div
      data-testid="fleet-enrolled-card"
      className="rounded-md border border-status-ok-border bg-status-ok-bg px-4 py-4 flex items-center gap-3"
    >
      <div className="size-9 rounded-md border border-status-ok-border flex items-center justify-center shrink-0">
        <Users className="h-4 w-4 text-status-ok-fg" />
      </div>
      <div className="min-w-0">
        <p className="text-body font-semibold text-foreground">
          {count} device{count === 1 ? "" : "s"} enrolled
        </p>
        <p className="text-meta text-fg-secondary leading-snug mt-0.5">
          The command still works — run it on more machines, or revoke it
          from the footer when you&apos;re done.
        </p>
      </div>
    </div>
  )
}

function Field({
  label, value, mono, valueClass,
}: {
  label: string
  value: string
  mono?: boolean
  valueClass?: string
}) {
  return (
    <div className="min-w-0">
      <p className="text-meta text-fg-tertiary mb-0.5">
        {label}
      </p>
      <p className={cn(
        "text-meta truncate",
        mono && "font-mono",
        valueClass ?? "text-fg-secondary",
      )}>
        {value}
      </p>
    </div>
  )
}

function ErrorBanner({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div
      role="alert"
      className="rounded-md border border-destructive/40 bg-destructive/[0.07] p-3 flex items-start gap-3"
    >
      <ShieldAlert className="h-4 w-4 text-destructive shrink-0 mt-0.5" />
      <div className="min-w-0 flex-1">
        <p className="text-meta font-semibold text-destructive">
          Couldn&apos;t create the install command
        </p>
        <p className="text-meta text-fg-secondary mt-0.5 break-words">{message}</p>
      </div>
      <button
        type="button"
        onClick={onRetry}
        className="shrink-0 inline-flex items-center gap-1.5 px-2.5 py-1 text-meta font-medium rounded-md border border-destructive/40 text-destructive hover:bg-destructive/10 transition-colors"
      >
        <RotateCw className="h-3 w-3" /> Retry
      </button>
    </div>
  )
}
