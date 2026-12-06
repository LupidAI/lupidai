/**
 * NextAuth v5 catch-all route handler.
 *
 * Handles all NextAuth endpoints:
 *   GET  /api/auth/session        → return current session
 *   GET  /api/auth/csrf           → CSRF token
 *   GET  /api/auth/providers      → list configured providers
 *   GET  /api/auth/callback/:provider → OIDC callback (code exchange)
 *   POST /api/auth/signin/:provider   → initiate sign-in
 *   POST /api/auth/signout            → sign out
 *
 * All logic lives in auth.ts — this file is intentionally minimal.
 */
import { handlers } from "@/auth"

export const { GET, POST } = handlers
