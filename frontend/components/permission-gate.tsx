"use client"
/**
 * PermissionGate — render children only when the logged-in user has the
 * required minimum role.
 *
 * Role hierarchy:  admin (3) > operator (2) > viewer (1)
 *
 * Usage:
 *   <PermissionGate minRole="operator">
 *     <Button>Approve</Button>
 *   </PermissionGate>
 *
 *   <PermissionGate minRole="admin" fallback={<span className="text-muted-foreground text-xs">Admin only</span>}>
 *     <Button>Delete</Button>
 *   </PermissionGate>
 */

import { useAuth } from "@/hooks/use-auth"
import type { DashboardRole } from "@/lib/types"

// `tenantauditor` is ranked between viewer and operator (read-only
// cross-workspace audit role; no operator-tier write privileges). The
// numeric scale is unchanged for the existing rungs to preserve ordering.
//
// RBAC-03c — `support`/`auditor` are orthogonal platform-plane roles, NOT
// rungs on the tenant privilege ladder. They map to viewer-level here so this
// tenant-scoped gate never grants them operator-tier writes; their actual
// (read-only) cross-tenant access is enforced by the backend platform plane.
const ROLE_LEVEL: Record<DashboardRole, number> = {
  superadmin: 5,
  owner: 4,
  admin: 3,
  operator: 2,
  tenantauditor: 1.5,
  viewer: 1,
  support: 1,
  auditor: 1,
}

interface PermissionGateProps {
  /** Minimum role required to render children */
  minRole: DashboardRole
  /** What to render when the user doesn't have the required role (default: nothing) */
  fallback?: React.ReactNode
  /**
   * What to render while the role is still loading (default: nothing, so
   * buttons don't flash then disappear). Pass a skeleton to reserve space.
   */
  loadingFallback?: React.ReactNode
  children: React.ReactNode
}

export function PermissionGate({ minRole, fallback = null, loadingFallback = null, children }: PermissionGateProps) {
  const { role, isLoading } = useAuth()

  if (isLoading) return <>{loadingFallback}</>

  const hasPermission = role !== null && ROLE_LEVEL[role] >= ROLE_LEVEL[minRole]
  return hasPermission ? <>{children}</> : <>{fallback}</>
}
