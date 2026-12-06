import { NextResponse } from "next/server"
import { auth } from "@/auth"
import { listZitadelUsers, fetchAllUserActions } from "@/lib/zitadel"
import { SYSTEM_TENANT_ID, isSuperAdmin } from "@/lib/types"

/**
 * GET /api/auth/users/activity — fetch aggregated user action logs.
 * Admin/superadmin only. Returns all user management actions across all users,
 * sorted by timestamp descending (most recent first).
 */
export async function GET() {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const callerRole = session.user.role
  if (callerRole !== "admin" && callerRole !== "superadmin") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 })
  }

  try {
    const filterTenant = isSuperAdmin(callerRole) ? undefined : (session.user.tenant_id ?? SYSTEM_TENANT_ID)
    const users = await listZitadelUsers(filterTenant)

    const userIds = users.map(u => u.user_id)
    const emailMap = new Map(users.map(u => [u.user_id, u.email]))

    const actions = await fetchAllUserActions(userIds, emailMap)

    return NextResponse.json({ actions, total: actions.length })
  } catch (e) {
    console.error("[GET /api/auth/users/activity] error:", (e as Error).message)
    return NextResponse.json({ error: "Failed to fetch user activity" }, { status: 502 })
  }
}
