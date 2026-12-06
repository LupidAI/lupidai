import { NextRequest, NextResponse } from "next/server"
import { auth } from "@/auth"
import { SYSTEM_TENANT_ID } from "@/lib/types"
import type { DashboardRole } from "@/lib/types"
import { buildOperatorHeader } from "@/lib/operator-header"
import { createZitadelUser } from "@/lib/zitadel"

/**
 * POST /api/operator-mgmt/:id/provision-login
 *
 * Makes an SDK-onboarded tenant console-loginable (the web-agent onboarding
 * tenancy gap). `POST /sdk/register` creates a Rust `operators` row
 * (pending_approval=true) but NO Zitadel user — so the tenant has no console
 * login. This endpoint:
 *   1. (best-effort) APPROVES the existing pending Rust operator row via
 *      `POST /api/v1/tenant/operators/:id/approve`. It never CREATES a second
 *      Rust operator (operators has a global UNIQUE(email)). A 404 here means
 *      there's no pending row — that's fine, we proceed to Zitadel anyway.
 *   2. Creates the Zitadel human user via `createZitadelUser` (lib/zitadel.ts),
 *      which atomically sets the `agentum_tenant_id` metadata auth.ts reads to
 *      resolve the tenant, grants the project role, AND writes the
 *      `agentum_role` metadata cache role-resolution reads.
 *
 * MVP bootstrap = the platform-superadmin path: the endpoint accepts an
 * explicit `tenant_id`, so a superadmin can provision the first admin for any
 * tenant. (Alternative: SDK-register returns a one-time setup link — deferred.)
 *
 * Placed outside /api/auth/ to avoid NextAuth v5's [...nextauth] catch-all
 * intercepting authenticated POST requests and consuming the request body.
 */

const VALID_ROLES: DashboardRole[] = ["admin", "operator", "viewer"]

/** Sentinel path id used by the MVP dialog when the caller doesn't know the
 *  pending Rust operator id — the approve step is skipped in that case. */
const NO_OPERATOR_SENTINEL = "by-email"

/** Best-effort approve of an existing pending Rust operator row.
 *  Uses Node's http module (not global fetch) to avoid Next.js fetch instrumentation.
 *  Returns the HTTP status so callers can treat 404 (no pending row) as non-fatal. */
async function approveRustOperator(
  operatorId: string,
  callerEmail: string,
  callerRole: string,
  callerTenantId: string,
): Promise<{ ok: boolean; status: number }> {
  const http = await import("http")
  const apiBase = (process.env.AGENTUM_API_INTERNAL_URL ?? "http://agentum:7071").replace(/\/$/, "")
  const apiUrl = new URL(`${apiBase}/api/v1/tenant/operators/${operatorId}/approve`)

  return new Promise((resolve) => {
    const req = http.default.request(
      {
        hostname: apiUrl.hostname,
        port: parseInt(apiUrl.port || "7071", 10),
        path: apiUrl.pathname,
        method: "POST",
        headers: {
          "X-Agentum-Operator": buildOperatorHeader(callerEmail, callerRole, callerTenantId),
          "X-Tenant-ID": callerTenantId,
        },
      },
      (res) => {
        res.resume() // drain the response body
        const status = res.statusCode ?? 0
        resolve({ ok: status >= 200 && status < 300, status })
      },
    )
    req.on("error", () => resolve({ ok: false, status: 0 }))
    req.end()
  })
}

export async function POST(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  try {
    return await handlePost(req, params)
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e)
    console.error("[POST /api/operator-mgmt/:id/provision-login] Unhandled error:", msg)
    return NextResponse.json({ error: "Internal server error" }, { status: 500 })
  }
}

async function handlePost(req: NextRequest, params: Promise<{ id: string }>) {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const callerRole = session.user.role
  if (callerRole !== "admin" && callerRole !== "superadmin") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 })
  }

  const { id } = await params

  let body: {
    email?: string
    full_name?: string
    tenant_id?: string
    role?: string
    password?: string
  }
  try {
    body = await req.json()
  } catch {
    return NextResponse.json({ error: "Invalid request body" }, { status: 400 })
  }

  const { email, full_name, tenant_id, password } = body
  const role = body.role ?? "admin"

  if (!email?.trim() || !full_name?.trim() || !password) {
    return NextResponse.json(
      { error: "email, full_name and password are required" },
      { status: 400 },
    )
  }
  if (!VALID_ROLES.includes(role as DashboardRole)) {
    return NextResponse.json(
      { error: `role must be one of: ${VALID_ROLES.join(", ")}` },
      { status: 400 },
    )
  }

  // Superadmins may provision a login for any tenant (passed via body.tenant_id).
  // Regular admins are always locked to their own tenant — body.tenant_id is ignored.
  const targetTenantId = callerRole === "superadmin"
    ? (tenant_id ?? session.user.tenant_id ?? SYSTEM_TENANT_ID)
    : (session.user.tenant_id ?? SYSTEM_TENANT_ID)

  const callerEmail = session.user.email ?? ""
  const callerTenantId = session.user.tenant_id ?? targetTenantId

  // ── Step 1: Approve the pending Rust operator row (best-effort) ───────────────
  // A 404 means there's no pending row for this id (e.g. the MVP by-email path) —
  // that's non-fatal; the login provisioning is the Zitadel step below.
  if (id && id !== NO_OPERATOR_SENTINEL) {
    const approve = await approveRustOperator(id, callerEmail, callerRole, callerTenantId)
    if (!approve.ok && approve.status !== 404) {
      console.warn(
        "[POST /api/operator-mgmt/:id/provision-login] Rust approve returned",
        approve.status,
        "for",
        id,
      )
      // Non-404 failure is logged but not fatal — the Zitadel login is what
      // actually unblocks console access; approval can be retried separately.
    }
  }

  // ── Step 2: Provision the Zitadel console login ──────────────────────────────
  // createZitadelUser sets agentum_tenant_id metadata + grants the project role +
  // writes the agentum_role metadata cache. Never log `password`.
  try {
    await createZitadelUser(full_name, email, password, role as DashboardRole, targetTenantId)
  } catch (e) {
    const msg = (e as Error).message
    // Idempotent: a login already exists for this email — treat as success.
    if (msg === "A user with this email already exists") {
      return NextResponse.json(
        { ok: true, email, tenant_id: targetTenantId, already_provisioned: true },
        { status: 200 },
      )
    }
    if (msg.startsWith("PasswordPolicy: ")) {
      return NextResponse.json({ error: msg.slice("PasswordPolicy: ".length) }, { status: 400 })
    }
    console.error("[POST /api/operator-mgmt/:id/provision-login] Zitadel error:", msg)
    // Rust approve (if it ran) is still useful — this is retryable.
    return NextResponse.json(
      { error: "Failed to provision console login — the tenant may already be approved; retry the login step" },
      { status: 502 },
    )
  }

  return NextResponse.json({ ok: true, email, tenant_id: targetTenantId }, { status: 201 })
}
