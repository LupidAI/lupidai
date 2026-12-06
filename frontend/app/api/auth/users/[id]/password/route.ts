import { NextRequest, NextResponse } from "next/server"
import { auth } from "@/auth"
import { resetZitadelPassword } from "@/lib/zitadel"

/**
 * PUT /api/auth/users/:id/password
 *
 * Admin-only password reset via Zitadel Management API.
 * Self-service password changes are handled through the Zitadel account portal.
 */
export async function PUT(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const isAdmin = session.user.role === "admin" || session.user.role === "superadmin"
  if (!isAdmin) {
    return NextResponse.json(
      { error: "Self-service password change is handled through the Zitadel account portal." },
      { status: 403 }
    )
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

  try {
    await resetZitadelPassword(id, new_password)

    // Fire-and-forget: log password reset action
    import("@/lib/zitadel").then(({ appendUserAction }) =>
      appendUserAction(id, {
        actor: session.user.email ?? "unknown",
        action: "password_reset",
      })
    ).catch((err) => console.warn("[audit] appendUserAction failed:", err.message))

    return NextResponse.json({ ok: true })
  } catch (e) {
    const msg = (e as Error).message
    if (msg.startsWith("PasswordPolicy: ")) {
      return NextResponse.json({ error: msg.slice("PasswordPolicy: ".length) }, { status: 400 })
    }
    console.error("[PUT /api/auth/users/:id/password] Zitadel error:", msg)
    return NextResponse.json({ error: "Failed to reset password in Zitadel" }, { status: 502 })
  }
}
