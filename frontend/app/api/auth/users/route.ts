import { NextRequest, NextResponse } from "next/server"
import { auth } from "@/auth"
import { SYSTEM_TENANT_ID, isSuperAdmin } from "@/lib/types"
import type { DashboardRole } from "@/lib/types"
import { listZitadelUsers, createZitadelUser } from "@/lib/zitadel"

// Roles that any admin-level caller can create.
const ADMIN_CREATABLE_ROLES: DashboardRole[] = ["admin", "operator", "viewer"]
// SuperAdmins can additionally create other superadmins.
const SUPER_ADMIN_CREATABLE_ROLES: DashboardRole[] = ["superadmin", "admin", "operator", "viewer"]

/** GET /api/auth/users — list dashboard users. */
export async function GET() {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const callerRole = session.user.role
  if (callerRole !== "admin" && callerRole !== "superadmin") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 })
  }

  try {
    // Superadmins see all tenants; admins are scoped to their own tenant only.
    const filterTenant = isSuperAdmin(callerRole) ? undefined : (session.user.tenant_id ?? SYSTEM_TENANT_ID)
    const users = await listZitadelUsers(filterTenant)
    // Admins still cannot see superadmin accounts even within their tenant.
    const visible = isSuperAdmin(callerRole) ? users : users.filter((u) => u.role !== "superadmin")
    return NextResponse.json({ users: visible })
  } catch (e) {
    console.error("[GET /api/auth/users] Zitadel error:", (e as Error).message)
    // Distinguish "the identity provider is not reachable at all" (down, or
    // not deployed in this environment) from "it answered with an error", so
    // the UI can say which one happened instead of a generic failure. The
    // upstream host stays in the server log only. Status stays 502 for both.
    if (isIdpUnreachable(e)) {
      return NextResponse.json(
        { error: IDP_UNREACHABLE_MESSAGE, code: "idp_unreachable" },
        { status: 502 },
      )
    }
    return NextResponse.json(
      { error: "Failed to list users from Zitadel", code: "idp_error" },
      { status: 502 },
    )
  }
}

const IDP_UNREACHABLE_MESSAGE = "Can't reach the identity provider"

/** Node socket error codes that mean "no answer from the IdP at all". */
const UNREACHABLE_CODES = new Set([
  "ECONNREFUSED",
  "ECONNRESET",
  "ENOTFOUND",
  "EAI_AGAIN",
  "ETIMEDOUT",
  "EHOSTUNREACH",
  "ENETUNREACH",
])

function isIdpUnreachable(e: unknown): boolean {
  if (typeof e !== "object" || e === null) return false
  const code = (e as { code?: unknown }).code
  if (typeof code === "string" && UNREACHABLE_CODES.has(code)) return true
  // AggregateError (dual-stack connect) carries the codes on its members.
  const errors = (e as { errors?: unknown }).errors
  return Array.isArray(errors) && errors.some((inner) => isIdpUnreachable(inner))
}

/** POST /api/auth/users — create a new dashboard user. */
export async function POST(req: NextRequest) {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const callerRole = session.user.role
  if (callerRole !== "admin" && callerRole !== "superadmin") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 })
  }

  let body: { full_name?: string; email?: string; password?: string; role?: string; tenant_id?: string }
  try {
    body = await req.json()
  } catch {
    return NextResponse.json({ error: "Invalid request body" }, { status: 400 })
  }

  const { full_name, email, password, role } = body
  if (!full_name?.trim() || !email?.trim() || !password || !role) {
    return NextResponse.json({ error: "full_name, email, password and role are required" }, { status: 400 })
  }

  const allowedRoles = isSuperAdmin(callerRole) ? SUPER_ADMIN_CREATABLE_ROLES : ADMIN_CREATABLE_ROLES
  if (!allowedRoles.includes(role as DashboardRole)) {
    return NextResponse.json({ error: `role must be one of: ${allowedRoles.join(", ")}` }, { status: 400 })
  }
  if (!email.includes("@") || !email.split("@")[1]?.includes(".")) {
    return NextResponse.json({ error: "Invalid email address" }, { status: 400 })
  }
  if (password.length < 8) {
    return NextResponse.json({ error: "Password must be at least 8 characters" }, { status: 400 })
  }

  const targetTenantId = isSuperAdmin(callerRole)
    ? (body.tenant_id ?? session.user.tenant_id ?? SYSTEM_TENANT_ID)
    : (session.user.tenant_id ?? SYSTEM_TENANT_ID)

  try {
    const user = await createZitadelUser(full_name, email, password, role as DashboardRole, targetTenantId)

    // Fire-and-forget: log the user creation action
    import("@/lib/zitadel").then(({ appendUserAction }) =>
      appendUserAction(user.user_id, {
        actor: session.user.email ?? "unknown",
        action: "user_created",
        detail: `role: ${role}`,
      })
    ).catch((err) => console.warn("[audit] appendUserAction failed:", err.message))

    return NextResponse.json({ user }, { status: 201 })
  } catch (e) {
    const msg = (e as Error).message
    if (msg === "A user with this email already exists") {
      return NextResponse.json({ error: msg }, { status: 409 })
    }
    if (msg.startsWith("PasswordPolicy: ")) {
      return NextResponse.json({ error: msg.slice("PasswordPolicy: ".length) }, { status: 400 })
    }
    console.error("[POST /api/auth/users] Zitadel error:", msg)
    return NextResponse.json({ error: "Failed to create user in Zitadel" }, { status: 502 })
  }
}
