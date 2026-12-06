import { NextRequest, NextResponse } from "next/server"
import { auth } from "@/auth"
import { buildOperatorHeader } from "@/lib/operator-header"
import { SYSTEM_TENANT_ID } from "@/lib/types"
import { findZitadelUserByEmail, resetZitadelPassword } from "@/lib/zitadel"

/**
 * PUT /api/operator-mgmt/:id/password
 *
 * Resets a tenant operator's password in BOTH Zitadel (for login) AND
 * the Rust backend operators table (password_hash column).
 *
 * Placed outside /api/auth/ to avoid NextAuth v5's [...nextauth] catch-all
 * intercepting authenticated PUT requests and consuming the request body.
 */

async function getOperatorFromRust(
  operatorId: string,
  callerEmail: string,
  callerRole: string,
  callerTenantId: string,
): Promise<{ email: string; zitadel_user_id?: string } | null> {
  const http = await import("http")
  const apiBase = (process.env.AGENTUM_API_INTERNAL_URL ?? "http://agentum:7071").replace(/\/$/, "")
  const apiUrl = new URL(`${apiBase}/api/v1/tenant/operators/${operatorId}`)

  return new Promise((resolve) => {
    const req = http.default.request(
      {
        hostname: apiUrl.hostname,
        port: parseInt(apiUrl.port || "7071", 10),
        path: apiUrl.pathname,
        method: "GET",
        headers: {
          "X-Agentum-Operator": buildOperatorHeader(callerEmail, callerRole, callerTenantId),
          "X-Tenant-ID": callerTenantId,
        },
      },
      (res) => {
        let data = ""
        res.on("data", (chunk: Buffer) => { data += chunk.toString() })
        res.on("end", () => {
          const status = res.statusCode ?? 0
          if (status < 200 || status >= 300) return resolve(null)
          try { resolve(JSON.parse(data) as { email: string; zitadel_user_id?: string }) }
          catch { resolve(null) }
        })
      },
    )
    req.on("error", () => resolve(null))
    req.end()
  })
}

async function resetRustPassword(
  operatorId: string,
  newPassword: string,
  callerEmail: string,
  callerRole: string,
  callerTenantId: string,
): Promise<boolean> {
  const http = await import("http")
  const apiBase = (process.env.AGENTUM_API_INTERNAL_URL ?? "http://agentum:7071").replace(/\/$/, "")
  const apiUrl = new URL(`${apiBase}/api/v1/tenant/operators/${operatorId}/reset-password`)
  const bodyStr = JSON.stringify({ new_password: newPassword })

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
          "X-Agentum-Operator": buildOperatorHeader(callerEmail, callerRole, callerTenantId),
          "X-Tenant-ID": callerTenantId,
        },
      },
      (res) => {
        res.resume() // drain the response body
        const status = res.statusCode ?? 0
        resolve(status >= 200 && status < 300)
      },
    )
    req.on("error", () => resolve(false))
    req.write(bodyStr)
    req.end()
  })
}

export async function PUT(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const callerRole = session.user.role
  if (callerRole !== "admin" && callerRole !== "superadmin") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 })
  }

  const { id } = await params

  let body: { new_password?: string }
  try {
    body = await req.json()
  } catch {
    return NextResponse.json({ error: "Invalid request body" }, { status: 400 })
  }

  const { new_password } = body
  if (!new_password) {
    return NextResponse.json({ error: "new_password is required" }, { status: 400 })
  }
  if (new_password.length < 8) {
    return NextResponse.json({ error: "Password must be at least 8 characters" }, { status: 400 })
  }

  const callerEmail = session.user.email ?? ""
  const callerTenantId = session.user.tenant_id ?? SYSTEM_TENANT_ID

  // ── Get operator email (needed to look up Zitadel user) ──────────────────────
  const operator = await getOperatorFromRust(id, callerEmail, callerRole, callerTenantId)
  if (!operator) {
    return NextResponse.json({ error: "Operator not found" }, { status: 404 })
  }

  // ── Find Zitadel user ID by email ────────────────────────────────────────────
  const zitadelUserId = await findZitadelUserByEmail(operator.email)
  if (!zitadelUserId) {
    return NextResponse.json(
      { error: "No Zitadel identity found for this operator — they must log in via SSO or be recreated" },
      { status: 404 },
    )
  }

  // ── Reset in Zitadel (authoritative) ────────────────────────────────────────
  try {
    await resetZitadelPassword(zitadelUserId, new_password)
  } catch (e) {
    const msg = (e as Error).message
    if (msg.startsWith("PasswordPolicy: ")) {
      return NextResponse.json({ error: msg.slice("PasswordPolicy: ".length) }, { status: 400 })
    }
    console.error("[PUT /api/operator-mgmt/:id/password] Zitadel error:", msg)
    return NextResponse.json({ error: "Failed to reset password" }, { status: 502 })
  }

  // ── Also reset in Rust DB (best-effort, for consistency) ────────────────────
  const rustOk = await resetRustPassword(id, new_password, callerEmail, callerRole, callerTenantId)
  if (!rustOk) {
    console.warn("[PUT /api/operator-mgmt/:id/password] Rust password sync failed for", id)
    // Don't fail — Zitadel is authoritative for auth
  }

  return NextResponse.json({ ok: true })
}
