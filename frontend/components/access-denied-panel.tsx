/**
 * In-place panel rendered by `<AccessDeniedBoundary>` when a mid-session 403
 * fires from a TanStack Query / mutation. Sibling to `<ForbiddenPage>` which
 * handles static RBAC gates at page-load; both surfaces coexist.
 *
 * Contract:
 *   - Sidebar + topnav remain visible (boundary sits inside the dashboard
 *     shell, not above it).
 *   - URL does not change.
 *   - "Go to dashboard" routes through `/api/v1/me/home` (role-aware landing).
 *   - "Switch workspace" returns to `/workspaces` (hidden at tenant scope,
 *     where switching workspace cannot restore access).
 *   - Names the permission or role the backend said was required (humanised
 *     with the local `REQUIRED_LABELS` map, or a known `Action`) and who can
 *     grant it. Unrecognised or vague tokens ("requires a platform role")
 *     get the generic "ask a tenant owner or admin" line instead. The raw
 *     backend `reason` stays visible as the secondary line.
 *
 * Known limitation: sidebar items the operator just lost access to do NOT
 * auto-drop; clicking one re-triggers this panel (graceful failure mode),
 * gated on `useEffectiveActions` becoming a real TanStack query.
 */
"use client"

import { usePathname, useRouter } from "next/navigation"
import { LockKeyhole } from "lucide-react"
import { Button } from "@/components/ui/button"
import { ALL_ACTIONS } from "@/lib/actions"
import { api } from "@/lib/api"
import { WORKSPACE_PICKER_HREF } from "@/lib/nav/config"

interface Props {
  reason?: string
  /** Optional scope label, e.g. "Project: prj_chatbot". Surfaced under the
   *  message when the backend returned a `scope` payload. */
  scopeLabel?: string
  /** `scope.kind` from the backend 403 payload, when present. */
  scopeKind?: string
  /** Explicit required action/role, when the caller already knows it. */
  required?: string
}

/** What a 403 said was required: a role the operator lacks, or an action
 *  they may not perform. Each kind has its own sentence so every entry
 *  reads grammatically (W1P-T2). */
type RequiredLabel =
  | { kind: "role"; label: string }
  | { kind: "action"; phrase: string }

const role = (label: string): RequiredLabel => ({ kind: "role", label })
const action = (phrase: string): RequiredLabel => ({ kind: "action", phrase })

/**
 * Plain-language names for the roles and actions backends name in 403
 * reasons, keyed by `normalizeRequiredKey` (lower-case, separators
 * stripped, so `platform_read`, `PlatformRead` and `platform.read` all
 * match). Local on purpose (W1-T8): the shared humaniser lands separately.
 *
 * `role` labels fill "This needs the <label> role."; `action` phrases fill
 * "This needs permission to <phrase>." and start lower-case.
 */
export const REQUIRED_LABELS: Readonly<Record<string, RequiredLabel>> = {
  platformread: role("Platform super-admin"),
  platformwrite: role("Platform super-admin"),
  platformadmin: role("Platform super-admin"),
  superadmin: role("Platform super-admin"),
  tenantsuperadmin: role("Tenant super-admin"),
  tenantadmin: role("Tenant admin"),
  tenantowner: role("Tenant owner"),
  workspaceowner: role("Owner"),
  owner: role("Owner"),
  workspaceadmin: role("Admin"),
  admin: role("Admin"),
  workspaceviewer: role("Viewer"),
  viewer: role("Viewer"),
  projectadmin: role("Project admin"),
  tenantworkspacelist: action("see every workspace in the tenant"),
  tenantworkspacebreakglass: action("use the tenant's emergency controls"),
}

/** Known backend actions (PascalCase), keyed the same way as the labels. */
const KNOWN_ACTIONS: ReadonlySet<string> = new Set(
  ALL_ACTIONS.map((a) => normalizeRequiredKey(a)),
)

/** `platform_read` / `PlatformRead` / `platform.read` → `platformread`. */
export function normalizeRequiredKey(token: string): string {
  return token.toLowerCase().replace(/[\s_.:-]+/g, "")
}

/** Pull the required role/action token out of a backend reason string, e.g.
 *  "requires platform_read role" → "platform_read", "requires role
 *  tenantadmin" → "tenantadmin". Returns whatever word follows; callers
 *  decide whether it is a name they recognise (`describeRequired`). */
export function requiredFromReason(reason: string | undefined): string | null {
  if (!reason) return null
  const m = reason.match(
    /\brequires?\s+(?:the\s+|an?\s+)?(?:(?:role|permission|action)\s+)?[`'"]?([A-Za-z][\w.:-]*)[`'"]?/i,
  )
  return m ? m[1].replace(/[.:-]+$/, "") : null
}

/** Humanise a role/action token: known names map to their UI label; other
 *  snake_case / dotted / PascalCase tokens become sentence-case words. */
export function humanizeRequired(token: string): string {
  const known = REQUIRED_LABELS[normalizeRequiredKey(token)]
  if (known) {
    if (known.kind === "role") return known.label
    return known.phrase.charAt(0).toUpperCase() + known.phrase.slice(1)
  }
  const words = token
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[._:-]+/g, " ")
    .trim()
    .toLowerCase()
  return words.charAt(0).toUpperCase() + words.slice(1)
}

/**
 * The "This needs …" sentence for a required token, or `null` when the
 * token is not a role or action we recognise. Vague reasons such as
 * "requires a platform role" therefore fall back to the generic line
 * instead of naming a made-up "Platform permission".
 */
export function describeRequired(token: string | null | undefined): string | null {
  if (!token) return null
  const key = normalizeRequiredKey(token)
  const known = REQUIRED_LABELS[key]
  if (known?.kind === "role") return `This needs the ${known.label} role.`
  if (known?.kind === "action") return `This needs permission to ${known.phrase}.`
  if (KNOWN_ACTIONS.has(key)) {
    return `This needs the \u201c${humanizeRequired(token)}\u201d permission.`
  }
  return null
}

export function AccessDeniedPanel({ reason, scopeLabel, scopeKind, required }: Props) {
  const router = useRouter()
  const pathname = usePathname() ?? ""
  const isTenantScope = scopeKind === "tenant" || pathname.startsWith("/tenant")
  const requiredSentence = describeRequired(required ?? requiredFromReason(reason))
  const fallback =
    "You no longer have access to this resource. Your role may have been changed."
  return (
    <div
      className="flex flex-col items-center justify-center gap-4 p-12 text-center"
      data-testid="access-denied-panel"
    >
      <LockKeyhole className="h-12 w-12 text-muted-foreground" aria-hidden />
      <h2 className="text-xl font-semibold">Access denied</h2>
      <div className="max-w-md space-y-1">
        {requiredSentence ? (
          <p className="text-body text-foreground" data-testid="access-denied-required">
            {requiredSentence}
          </p>
        ) : null}
        <p className="text-body text-foreground" data-testid="access-denied-ask">
          {requiredSentence
            ? "Ask a tenant owner or admin to grant it."
            : "Ask a tenant owner or admin if you need access."}
        </p>
        <p className="text-meta text-muted-foreground" data-testid="access-denied-reason">
          {reason ?? fallback}
          {scopeLabel ? (
            <span className="block mt-1">({scopeLabel})</span>
          ) : null}
        </p>
      </div>
      <div className="flex gap-2">
        <Button
          onClick={async () => {
            // Wrap in try/catch — `/me/home` itself could return 403,
            // which would re-enter the boundary via the
            // QueryCache/MutationCache subscriber (or via this fetch's
            // throw bubbling up). Falling through to `/workspaces`
            // unconditionally breaks the potential loop.
            try {
              const home = await api.me.home()
              router.push(home.landing?.path ?? "/workspaces")
            } catch {
              router.push("/workspaces")
            }
          }}
          data-testid="access-denied-go-home"
        >
          Go to dashboard
        </Button>
        {isTenantScope ? null : (
          <Button
            variant="outline"
            onClick={() => router.push(WORKSPACE_PICKER_HREF)}
            data-testid="access-denied-switch-workspace"
          >
            Switch workspace
          </Button>
        )}
      </div>
    </div>
  )
}
