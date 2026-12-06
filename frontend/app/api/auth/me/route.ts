import { NextResponse } from "next/server"
import { auth } from "@/auth"

export async function GET() {
  const session = await auth()
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 })
  }

  // Fire-and-forget: update last_login timestamp for this user.
  // This runs on each /me call (staleTime: Infinity means once per mount).
  // Ensures the "Last Login" field is populated even if the user hasn't
  // re-logged in since the metadata tracking was deployed.
  const userId = session.user.id
  if (userId) {
    import("@/lib/zitadel").then(({ setUserMetadata }) =>
      setUserMetadata(userId, "agentum_last_login", new Date().toISOString())
    ).catch(() => {})
  }

  return NextResponse.json({ user: session.user })
}
