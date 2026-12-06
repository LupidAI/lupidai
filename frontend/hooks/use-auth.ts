"use client"

/**
 * useAuth() — Agentum operator auth state hook.
 *
 * Unified waterfall implementation (no feature flag):
 *   1. NextAuth v5 (Zitadel OIDC) — useSession() is always called (Rules of Hooks).
 *      If authenticated and no RefreshTokenError, returns NextAuth state immediately.
 *   2. Legacy path — useQuery polling GET /api/auth/me, enabled only when NextAuth
 *      has no active session (status !== "authenticated" or RefreshTokenError).
 *
 * Both hooks are called unconditionally on every render — Rules of Hooks satisfied.
 * The legacy query is disabled (not skipped) via the `enabled` option.
 *
 * The returned AuthState shape is identical in both paths — all consumers
 * (permission-gate.tsx, dashboard pages) need zero changes.
 */

import { useQuery } from "@tanstack/react-query"
import { useSession } from "next-auth/react"
import type { DashboardUser, DashboardRole } from "@/lib/types"

const SYSTEM_TENANT_ID = "00000000-0000-0000-0000-000000000001"

export interface AuthState {
  user: DashboardUser | null
  role: DashboardRole | null
  isSuperAdmin: boolean
  /** true only for the tenant-level Owner role. */
  isOwner: boolean
  /** true for "admin", "owner", and "superadmin" roles */
  isAdmin: boolean
  isOperator: boolean
  isViewer: boolean
  /** RBAC-03c — true only for the platform Support role (read-only platform plane). */
  isPlatformSupport: boolean
  /** RBAC-03c — true only for the platform Auditor role (read-only platform plane). */
  isPlatformAuditor: boolean
  /** RBAC-03c — true for any platform-plane role: superadmin, support, or auditor. */
  isPlatformRole: boolean
  isLoading: boolean
  isAuthenticated: boolean
}

async function fetchCurrentUser(): Promise<DashboardUser | null> {
  const res = await fetch("/api/auth/me", { credentials: "same-origin" })
  if (!res.ok) return null
  const json = await res.json()
  return (json.user as DashboardUser) ?? null
}

export function useAuth(): AuthState {
  // Always call useSession() — satisfies Rules of Hooks regardless of config.
  const { data: session, status } = useSession()

  const hasRefreshError = session && "error" in session && session.error === "RefreshTokenError"
  const hasNextAuthSession = status === "authenticated" && !!session && !hasRefreshError

  // Always call useQuery() — disabled via `enabled` when NextAuth session is active.
  // This satisfies Rules of Hooks (no conditional hook calls).
  const legacyQuery = useQuery({
    queryKey: ["dashboard-auth"],
    queryFn: fetchCurrentUser,
    staleTime: 60_000,
    retry: false,
    enabled: !hasNextAuthSession && status !== "loading",
  })

  // Path 1: NextAuth session (Zitadel SSO)
  if (hasNextAuthSession) {
    const role = (session.user?.role as DashboardRole | undefined) ?? null
    const user: DashboardUser = {
      user_id: session.user?.id ?? "",
      email: session.user?.email ?? "",
      full_name: session.user?.name ?? "",
      role: role ?? "viewer",
      tenant_id: session.user?.tenant_id ?? SYSTEM_TENANT_ID,
    }
    return {
      user,
      role,
      isSuperAdmin: role === "superadmin",
      isOwner: role === "owner",
      isAdmin: role === "superadmin" || role === "owner" || role === "admin",
      isOperator: role === "superadmin" || role === "owner" || role === "admin" || role === "operator",
      isViewer: role !== null,
      isPlatformSupport: role === "support",
      isPlatformAuditor: role === "auditor",
      isPlatformRole: role === "superadmin" || role === "support" || role === "auditor",
      isLoading: false,
      isAuthenticated: true,
    }
  }

  // Path 2: Loading (either NextAuth loading or legacy query loading)
  if (status === "loading" || legacyQuery.isLoading) {
    return {
      user: null,
      role: null,
      isSuperAdmin: false,
      isOwner: false,
      isAdmin: false,
      isOperator: false,
      isViewer: false,
      isPlatformSupport: false,
      isPlatformAuditor: false,
      isPlatformRole: false,
      isLoading: true,
      isAuthenticated: false,
    }
  }

  // Path 3: Legacy HS256 session
  const user = legacyQuery.data ?? null
  const role = user?.role ?? null
  return {
    user,
    role,
    isSuperAdmin: role === "superadmin",
    isOwner: role === "owner",
    isAdmin: role === "superadmin" || role === "owner" || role === "admin",
    isOperator: role === "superadmin" || role === "owner" || role === "admin" || role === "operator",
    isViewer: role !== null,
    isPlatformSupport: role === "support",
    isPlatformAuditor: role === "auditor",
    isPlatformRole: role === "superadmin" || role === "support" || role === "auditor",
    isLoading: false,
    isAuthenticated: !!user,
  }
}
