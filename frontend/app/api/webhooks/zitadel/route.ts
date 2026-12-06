/**
 * POST /api/webhooks/zitadel
 *
 * Receives Zitadel lifecycle event webhooks (sent via Zitadel "Actions").
 *
 * Routing: /api/webhooks/* is excluded from the Rust backend rewrite in next.config.ts
 * and whitelisted in proxy.ts (no session required). The path avoids NextAuth's
 * [..nextauth] catch-all entirely.
 *
 * Configure in Zitadel → Actions → Flow → "External Webhook" targeting:
 *   POST https://<your-domain>/api/webhooks/zitadel
 *   Authorization: Bearer <ZITADEL_WEBHOOK_SECRET>
 *
 * Required env vars:
 *   ZITADEL_WEBHOOK_SECRET  — shared secret for validating incoming webhook requests
 *
 * Supported event types (from Zitadel action context):
 *   user.deactivated, user.reactivated, user.deleted, user.human.deactivated,
 *   user.human.reactivated, user.human.deleted
 *
 * This route runs in the Node.js runtime (not Edge) so timingSafeEqual is available.
 */

import { timingSafeEqual } from "crypto"
import { NextRequest, NextResponse } from "next/server"
import { buildOperatorHeader } from "@/lib/operator-header"

interface ZitadelWebhookPayload {
  eventType?: string
  userId?: string
  userEmail?: string
  userName?: string
  [key: string]: unknown
}

/** Normalize Zitadel event type strings to a canonical action name. */
function normalizeEventType(eventType: string): "deactivated" | "reactivated" | "deleted" | "unknown" {
  if (eventType === "user.deactivated" || eventType === "user.human.deactivated") {
    return "deactivated"
  }
  if (eventType === "user.reactivated" || eventType === "user.human.reactivated") {
    return "reactivated"
  }
  if (eventType === "user.deleted" || eventType === "user.human.deleted") {
    return "deleted"
  }
  return "unknown"
}

export async function POST(req: NextRequest): Promise<NextResponse> {
  const webhookSecret = process.env.ZITADEL_WEBHOOK_SECRET
  if (!webhookSecret) {
    console.error("[webhook/zitadel] ZITADEL_WEBHOOK_SECRET is not configured")
    return NextResponse.json({ error: "Webhook not configured" }, { status: 503 })
  }

  // Validate Authorization: Bearer <secret> with timing-safe comparison
  const authHeader = req.headers.get("authorization") ?? ""
  const prefix = "Bearer "
  if (!authHeader.startsWith(prefix)) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  const providedSecret = authHeader.slice(prefix.length)

  // timingSafeEqual requires equal-length buffers
  const providedBuf = Buffer.from(providedSecret, "utf8")
  const expectedBuf = Buffer.from(webhookSecret, "utf8")

  const secretsMatch =
    providedBuf.length === expectedBuf.length &&
    timingSafeEqual(providedBuf, expectedBuf)

  if (!secretsMatch) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  // Parse JSON body
  let payload: ZitadelWebhookPayload
  try {
    payload = (await req.json()) as ZitadelWebhookPayload
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 })
  }

  const { eventType, userId, userEmail } = payload

  if (!eventType || !userId) {
    return NextResponse.json({ error: "Missing eventType or userId" }, { status: 400 })
  }

  console.log("[webhook/zitadel]", eventType, userId, userEmail ? `(${userEmail})` : "")

  const action = normalizeEventType(eventType)

  // Propagate state change to Rust backend operators table
  if (action === "deactivated" || action === "deleted" || action === "reactivated") {
    const isActive = action === "reactivated"
    const result = await propagateOperatorState(userId, userEmail, isActive)
    if (!result.ok) {
      console.error(`[webhook/zitadel] Failed to propagate ${action} for ${userId}: ${result.error}`)
    } else {
      console.log(`[webhook/zitadel] Propagated ${action} for ${userId} to backend`)
    }
  }

  return NextResponse.json({ received: true, eventType }, { status: 200 })
}

// ── Backend propagation ──────────────────────────────────────────────────────

/**
 * Find the operator by Zitadel userId or email, then update is_active in the
 * Rust backend via PUT /api/v1/operators/:id.
 *
 * Uses server-to-server HMAC auth as the system superadmin.
 */
async function propagateOperatorState(
  zitadelUserId: string,
  userEmail: string | undefined,
  isActive: boolean,
): Promise<{ ok: boolean; error?: string }> {
  const http = await import("http")
  const apiBase = (process.env.AGENTUM_API_INTERNAL_URL ?? "http://agentum:7071").replace(/\/$/, "")
  const apiUrl = new URL(apiBase)

  const systemEmail = "system@agentum.local"
  const systemRole = "superadmin"
  const systemTenant = "00000000-0000-0000-0000-000000000001"
  const operatorHeader = buildOperatorHeader(systemEmail, systemRole, systemTenant)

  // Step 1: Find the operator by email (if we have it)
  // The webhook payload may include userEmail; use it to look up the operator_id.
  if (!userEmail) {
    return { ok: false, error: "No userEmail in webhook payload — cannot look up operator" }
  }

  const listPath = `/api/v1/operators?email=${encodeURIComponent(userEmail)}&active_only=false`
  const listResult = await httpRequest(http.default, apiUrl, listPath, "GET", operatorHeader, systemTenant)

  if (!listResult.ok) {
    return { ok: false, error: `Operator lookup failed (${listResult.status})` }
  }

  const operators = (listResult.data as { operators?: Array<{ operator_id: string }> })?.operators
  if (!operators || operators.length === 0) {
    // Not every Zitadel user is an Agentum operator — this is normal for SSO-only users.
    return { ok: true }
  }

  const operatorId = operators[0].operator_id

  // Step 2: Update is_active via PUT /api/v1/operators/:id
  const updatePath = `/api/v1/operators/${operatorId}`
  const updateResult = await httpRequest(
    http.default, apiUrl, updatePath, "PUT", operatorHeader, systemTenant,
    JSON.stringify({ is_active: isActive }),
  )

  if (!updateResult.ok) {
    return { ok: false, error: `Operator update failed (${updateResult.status})` }
  }

  return { ok: true }
}

/** Minimal HTTP helper for server-to-server calls (same pattern as operator-mgmt). */
function httpRequest(
  httpMod: typeof import("http"),
  apiUrl: URL,
  path: string,
  method: string,
  operatorHeader: string,
  tenantId: string,
  body?: string,
): Promise<{ ok: boolean; status: number; data: unknown }> {
  return new Promise((resolve) => {
    const headers: Record<string, string> = {
      "X-Agentum-Operator": operatorHeader,
      "X-Tenant-ID": tenantId,
      "Content-Type": "application/json",
    }
    if (body) headers["Content-Length"] = String(Buffer.byteLength(body))

    const req = httpMod.request(
      {
        hostname: apiUrl.hostname,
        port: parseInt(apiUrl.port || "7071", 10),
        path,
        method,
        headers,
      },
      (res) => {
        let data = ""
        res.on("data", (chunk: Buffer) => { data += chunk.toString() })
        res.on("end", () => {
          const status = res.statusCode ?? 0
          const ok = status >= 200 && status < 300
          let parsed: unknown = {}
          try { parsed = JSON.parse(data) } catch { /* non-JSON */ }
          resolve({ ok, status, data: parsed })
        })
      },
    )
    req.on("error", (err) => resolve({ ok: false, status: 0, data: { error: err.message } }))
    if (body) req.write(body)
    req.end()
  })
}
