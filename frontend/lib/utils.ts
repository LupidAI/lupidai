import { clsx, type ClassValue } from "clsx"
import { extendTailwindMerge } from "tailwind-merge"
import {
  backendUnauthorizedMessage,
  isSessionLossResponse,
  loginRedirectUrl,
  sessionLossReason,
} from "@/lib/session-expiry"

// Teach tailwind-merge that our custom
// `text-eyebrow|meta|body|subhead|title|display|display-1|kpi` utilities are
// font-SIZE classes, not colors (keep in sync with the @theme --text-* names
// in app/globals.css).  Without this, cn() drops
// `text-meta` when paired with `text-muted-foreground` / `text-background`
// because twMerge treats both as `text-*` collisions and keeps only the later
// one — silently killing the @theme inline font-size on every cn() site
// (the visible regression on time-window pills, status chips, etc.).
const twMerge = extendTailwindMerge({
  extend: {
    classGroups: {
      "font-size": [
        {
          text: ["eyebrow", "meta", "body", "subhead", "title", "display", "display-1", "kpi"],
        },
      ],
      // `shadow-card` (globals.css @theme --shadow-card) is an elevation, not
      // a shadow colour — so `cn("shadow-card", "shadow-none")` resolves.
      shadow: [{ shadow: ["card"] }],
    },
  },
})

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

const APIFETCH_TIMEOUT_MS = 30_000

/**
 * Lightweight fetch wrapper for Next.js API routes (same-origin, authenticated
 * via httpOnly cookie). Throws with the server error message on non-2xx responses.
 * Matches lib/api.ts#req() behaviour: 30s timeout, 401→login redirect, safe JSON parsing.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export async function apiFetch<T = any>(path: string, opts?: RequestInit): Promise<T> {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), APIFETCH_TIMEOUT_MS)
  let res: Response
  try {
    res = await fetch(path, { credentials: "same-origin", signal: controller.signal, ...opts })
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new Error(`Request timed out after ${APIFETCH_TIMEOUT_MS}ms`)
    }
    throw err
  } finally {
    clearTimeout(timer)
  }
  if (res.status === 401) {
    // N18: session loss → /login (with reason); a Rust operator-credential 401
    // (`hint` present) is surfaced instead of bouncing the operator.
    let body401: unknown = undefined
    try {
      body401 = await res.clone().json()
    } catch { /* non-JSON — treated as session loss below */ }
    if (isSessionLossResponse(401, body401)) {
      if (typeof window !== "undefined") {
        window.location.href = loginRedirectUrl(window.location.pathname, sessionLossReason(body401))
        return new Promise(() => {}) as Promise<T>
      }
    } else {
      throw new Error(backendUnauthorizedMessage(body401))
    }
  }
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let json: any
  try {
    json = await res.json()
  } catch {
    throw new Error(`Request failed (${res.status})`)
  }
  if (!res.ok) {
    throw new Error(json?.error ?? `Request failed (${res.status})`)
  }
  return json as T
}

/** Animation stagger class names — used by DataTable rows and dashboard feed items. */
export const STAGGER = [
  "stagger-1","stagger-2","stagger-3","stagger-4","stagger-5",
  "stagger-6","stagger-7","stagger-8","stagger-9","stagger-10",
] as const

export function formatDistanceToNow(dateStr: string): string {
  const diff = Date.now() - new Date(dateStr).getTime();
  // Future timestamps (e.g. TTL expiry, clock skew) → treat as "just now".
  if (diff <= 0) return "just now";
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}
