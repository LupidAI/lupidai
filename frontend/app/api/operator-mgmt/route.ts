import { NextRequest, NextResponse } from "next/server"
import { auth } from "@/auth"
import { SYSTEM_TENANT_ID } from "@/lib/types"
import type { DashboardRole } from "@/lib/types"
import { buildOperatorHeader } from "@/lib/operator-header"
import { createZitadelUser, deleteZitadelUser } from "@/lib/zitadel"

/**
 * POST /api/operator-mgmt
 *
 * Creates a user in BOTH Zitadel (for credential login) AND the Rust backend
 * operators table (for tenant membership / role tracking).
 *
 * Placed outside /api/auth/ to avoid NextAuth v5's [...]nextauth catch-all
 * intercepting authenticated POST requests and consuming the request body.
 */

const VALID_ROLES: DashboardRole[] = ["admin", "operator", "viewer"]

/** Forward operator creation to the Rust backend server-to-server.
 *  Uses Node's http module instead of global fetch to avoid Next.js fetch instrumentation.
 */
async function createRustOperator(
  body: Record<string, unknown>,
  callerEmail: string,
  callerRole: string,
  callerTenantId: string,
): Promise<{ ok: boolean; status: number; data: unknown }> {
  const http = await import("http")
  const apiBase = (process.env.AGENTUM_API_INTERNAL_URL ?? "http://agentum:7071").replace(/\/$/, "")
  const apiUrl = new URL(`${apiBase}/api/v1/tenant/operators`)
  const operatorHeader = buildOperatorHeader(callerEmail, callerRole, callerTenantId)
  const tenantId = (body.tenant_id as string | undefined) ?? callerTenantId
  const bodyStr = JSON.stringify(body)

  return new Promise((resolve) => {
    const req = http.default.request(
      {
        hostname: apiUrl.hostname,
        port: parseInt(apiUrl.port || "7071", 10),
        path: apiUrl.pathname,
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(Buffer.byteLength(bodyStr)),
          "X-Agentum-Operator": operatorHeader,
          "X-Tenant-ID": tenantId,
        },
      },
      (res) => {
        let data = ""
        res.on("data", (chunk: Buffer) => { data += chunk.toString() })
        res.on("end", () => {
          const status = res.statusCode ?? 0
          const ok = status >= 200 && status < 300
          let parsed: unknown = {}
          try { parsed = JSON.parse(data) } catch { /* non-JSON body */ }
          resolve({ ok, status, data: parsed })
        })
      },
    )
    req.on("error", (err) => resolve({ ok: false, status: 0, data: { error: err.message } }))
    req.write(bodyStr)
    req.end()
  })
}

export async function POST(req: NextRequest) {
  try {
    return await handlePost(req)
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e)
    console.error("[POST /api/operator-mgmt] Unhandled error:", msg)
    return NextResponse.json({ error: "Internal server error" }, { status: 500 })
  }
}

async function handlePost(req: NextRequest) {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const callerRole = session.user.role
  if (callerRole !== "admin" && callerRole !== "superadmin") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 })
  }

  let body: {
    email?: string
    full_name?: string
    password?: string
    role?: string
    tenant_id?: string
  }
  try {
    body = await req.json()
  } catch {
    return NextResponse.json({ error: "Invalid request body" }, { status: 400 })
  }

  const { email, full_name, password, role, tenant_id } = body
  if (!email?.trim() || !full_name?.trim() || !password || !role) {
    return NextResponse.json(
      { error: "email, full_name, password and role are required" },
      { status: 400 },
    )
  }
  if (!VALID_ROLES.includes(role as DashboardRole)) {
    return NextResponse.json(
      { error: `role must be one of: ${VALID_ROLES.join(", ")}` },
      { status: 400 },
    )
  }

  // Superadmins may create operators in any tenant (passed via body.tenant_id).
  // Regular admins are always locked to their own tenant — body.tenant_id is ignored.
  const targetTenantId = callerRole === "superadmin"
    ? (tenant_id ?? session.user.tenant_id ?? SYSTEM_TENANT_ID)
    : (session.user.tenant_id ?? SYSTEM_TENANT_ID)

  // ── Step 1: Create in Zitadel ────────────────────────────────────────────────
  // Fail fast before touching Rust DB if password doesn't meet policy.
  let zitadelUser: { user_id: string }
  try {
    zitadelUser = await createZitadelUser(full_name, email, password, role as DashboardRole, targetTenantId)
  } catch (e) {
    const msg = (e as Error).message
    if (msg === "A user with this email already exists") {
      return NextResponse.json({ error: msg }, { status: 409 })
    }
    if (msg.startsWith("PasswordPolicy: ")) {
      return NextResponse.json({ error: msg.slice("PasswordPolicy: ".length) }, { status: 400 })
    }
    console.error("[POST /api/operator-mgmt] Zitadel error:", msg)
    return NextResponse.json({ error: "Failed to create user identity" }, { status: 502 })
  }

  // ── Step 2: Create in Rust backend ──────────────────────────────────────────
  const rust = await createRustOperator(
    { email, full_name, password, role, tenant_id: targetTenantId },
    session.user.email ?? "",
    callerRole,
    session.user.tenant_id ?? targetTenantId,
  )

  if (!rust.ok) {
    console.error("[POST /api/operator-mgmt] Rust backend error:", rust.status, rust.data)
    // Rollback: delete the orphaned Zitadel user to avoid inconsistent state.
    try {
      await deleteZitadelUser(zitadelUser.user_id)
      // Frontend convention (frontend/CLAUDE.md): no console.log in
      // src/.  Rollback success is operationally interesting — keep
      // it as info-level so it surfaces in production logs without
      // tripping the lint rule reserved for stray debug prints.
      console.info("[POST /api/operator-mgmt] Rolled back Zitadel user:", zitadelUser.user_id)
    } catch (rollbackErr) {
      console.error("[POST /api/operator-mgmt] Rollback failed:", (rollbackErr as Error).message)
    }
    return NextResponse.json(
      { error: "Failed to create operator — please try again" },
      { status: 502 },
    )
  }

  return NextResponse.json(rust.data, { status: 201 })
}
