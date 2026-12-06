import { NextResponse } from "next/server"

export async function POST() {
  const response = NextResponse.json({ ok: true })
  // Clear NextAuth session cookies (both secure and non-secure variants)
  response.cookies.set("authjs.session-token", "", { maxAge: 0, path: "/" })
  response.cookies.set("__Secure-authjs.session-token", "", { maxAge: 0, path: "/", secure: true })
  // Also clear legacy session cookie for any remaining legacy sessions
  const isProd = process.env.NODE_ENV === "production"
  const legacyName = isProd ? "__Host-agentum_dash_session" : "agentum_dash_session"
  response.cookies.set(legacyName, "", { maxAge: 0, path: "/" })
  return response
}
