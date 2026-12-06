import { NextRequest, NextResponse } from "next/server"
import { auth } from "@/auth"
import { SYSTEM_TENANT_ID, isSuperAdmin } from "@/lib/types"
import type { DashboardRole } from "@/lib/types"
import { updateZitadelUserRole, deactivateZitadelUser, getZitadelUser } from "@/lib/zitadel"

const ADMIN_VALID_ROLES: DashboardRole[] = ["admin", "operator", "viewer"]
const SUPER_ADMIN_VALID_ROLES: DashboardRole[] = ["superadmin", "admin", "operator", "viewer"]

/**
 * Verify that the target user belongs to the caller's tenant.
 * Superadmins bypass this check (they manage all tenants).
 * Returns null if check passes, or a NextResponse error to return immediately.
 */
async function checkTenantBoundary(
  targetUserId: string,
  callerRole: DashboardRole,
  callerTenantId: string,
): Promise<NextResponse | null> {
  if (isSuperAdmin(callerRole)) return null

  const targetUser = await getZitadelUser(targetUserId)
  if (!targetUser) {
    return NextResponse.json({ error: "User not found" }, { status: 404 })
  }
  const targetTenant = targetUser.tenant_id ?? SYSTEM_TENANT_ID
  if (targetTenant !== callerTenantId) {
    // Return 404 (not 403) to avoid leaking which user IDs exist in other tenants.
    return NextResponse.json({ error: "User not found" }, { status: 404 })
  }
  return null
}

/** PUT /api/auth/users/:id — update role or active status (admin or superadmin). */
export async function PUT(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const callerRole = session.user.role
  if (callerRole !== "admin" && callerRole !== "superadmin") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 })
  }

  const { id } = await params

  const tenantError = await checkTenantBoundary(id, callerRole, session.user.tenant_id ?? SYSTEM_TENANT_ID)
  if (tenantError) return tenantError

  let body: { role?: string; is_active?: boolean; full_name?: string }
  try {
    body = await req.json()
  } catch {
    return NextResponse.json({ error: "Invalid request body" }, { status: 400 })
  }

  const validRoles = isSuperAdmin(callerRole) ? SUPER_ADMIN_VALID_ROLES : ADMIN_VALID_ROLES

  if (body.role !== undefined && !validRoles.includes(body.role as DashboardRole)) {
    return NextResponse.json({ error: "Invalid role" }, { status: 400 })
  }
  if (body.is_active === false && session.user.id === id) {
    return NextResponse.json({ error: "You cannot deactivate your own account" }, { status: 400 })
  }
  if (body.full_name !== undefined && !body.full_name.trim()) {
    return NextResponse.json({ error: "full_name cannot be empty" }, { status: 400 })
  }

  try {
    // Fetch old role before update (for audit detail)
    const oldUser = body.role !== undefined ? await getZitadelUser(id) : null

    await updateZitadelUserRole(id, {
      role: body.role as DashboardRole | undefined,
      is_active: body.is_active,
      full_name: body.full_name,
    })

    // Fire-and-forget: log the action
    const actorEmail = session.user.email ?? "unknown"
    if (body.role !== undefined) {
      const fromRole = oldUser?.role ?? "unknown"
      import("@/lib/zitadel").then(({ appendUserAction }) =>
        appendUserAction(id, { actor: actorEmail, action: "role_changed", detail: `${fromRole} → ${body.role}` })
      ).catch((err) => console.warn("[audit] appendUserAction failed:", err.message))
    }
    if (body.is_active === false) {
      import("@/lib/zitadel").then(({ appendUserAction }) =>
        appendUserAction(id, { actor: actorEmail, action: "deactivated" })
      ).catch((err) => console.warn("[audit] appendUserAction failed:", err.message))
    }
    if (body.is_active === true) {
      import("@/lib/zitadel").then(({ appendUserAction }) =>
        appendUserAction(id, { actor: actorEmail, action: "reactivated" })
      ).catch((err) => console.warn("[audit] appendUserAction failed:", err.message))
    }

    return NextResponse.json({ user: { user_id: id, ...body } })
  } catch (e) {
    console.error("[PUT /api/auth/users/:id] Zitadel error:", (e as Error).message)
    return NextResponse.json({ error: "Failed to update user in Zitadel" }, { status: 502 })
  }
}

/** DELETE /api/auth/users/:id — deactivate a user (admin or superadmin; cannot self-delete). */
export async function DELETE(
  _req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const callerRole = session.user.role
  if (callerRole !== "admin" && callerRole !== "superadmin") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 })
  }

  const { id } = await params

  if (session.user.id === id) {
    return NextResponse.json({ error: "You cannot delete your own account" }, { status: 400 })
  }

  const tenantError = await checkTenantBoundary(id, callerRole, session.user.tenant_id ?? SYSTEM_TENANT_ID)
  if (tenantError) return tenantError

  try {
    await deactivateZitadelUser(id)

    // Fire-and-forget: log deactivation action
    import("@/lib/zitadel").then(({ appendUserAction }) =>
      appendUserAction(id, { actor: session.user.email ?? "unknown", action: "deactivated" })
    ).catch((err) => console.warn("[audit] appendUserAction failed:", err.message))

    return NextResponse.json({ user: { user_id: id, is_active: false } })
  } catch (e) {
    console.error("[DELETE /api/auth/users/:id] Zitadel error:", (e as Error).message)
    return NextResponse.json({ error: "Failed to deactivate user in Zitadel" }, { status: 502 })
  }
}
