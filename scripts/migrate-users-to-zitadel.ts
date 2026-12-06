#!/usr/bin/env npx tsx
/**
 * migrate-users-to-zitadel.ts
 *
 * One-shot migration: read existing dashboard users from
 * frontend/data/dashboard-users.json and create matching accounts
 * in Zitadel via the Management API.
 *
 * Usage:
 *   npx tsx scripts/migrate-users-to-zitadel.ts [--dry-run]
 *
 * Prerequisites:
 *   1. Zitadel is running (ZITADEL_ISSUER, ZITADEL_SERVICE_ACCOUNT_TOKEN).
 *   2. The agentum-dashboard project exists in Zitadel and project roles
 *      (admin, operator, viewer, superadmin) have been created.
 *   3. ZITADEL_PROJECT_ID is set.
 *   4. Run from repo root: cd /path/to/agentum && npx tsx scripts/migrate-users-to-zitadel.ts
 *
 * Environment variables (can be sourced from .env):
 *   ZITADEL_ISSUER                  Zitadel base URL
 *   ZITADEL_SERVICE_ACCOUNT_TOKEN   Personal Access Token with IAM_OWNER rights
 *   ZITADEL_PROJECT_ID              Zitadel project ID for agentum-dashboard
 *   MIGRATE_DEFAULT_PASSWORD        Temporary password assigned to all migrated users
 *                                   (they must change it on first login, or use SSO)
 *
 * Idempotency: If a user with the same userName already exists in Zitadel,
 * the script logs a skip and continues — it does NOT update or overwrite.
 *
 * Rollback: This script does NOT touch frontend/data/dashboard-users.json.
 * Both stores coexist. Rollback is instant: set NEXT_AUTH_ENABLED=false.
 */

import * as fs from "node:fs"
import * as path from "node:path"
import * as readline from "node:readline/promises"

// ── Load .env if present ────────────────────────────────────────────────────

const envPath = path.resolve(process.cwd(), ".env")
if (fs.existsSync(envPath)) {
  const lines = fs.readFileSync(envPath, "utf8").split("\n")
  for (const line of lines) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith("#")) continue
    const eqIdx = trimmed.indexOf("=")
    if (eqIdx < 0) continue
    const key = trimmed.slice(0, eqIdx).trim()
    const val = trimmed.slice(eqIdx + 1).trim().replace(/^['"]|['"]$/g, "")
    if (!process.env[key]) process.env[key] = val
  }
}

// ── Config ──────────────────────────────────────────────────────────────────

const DRY_RUN = process.argv.includes("--dry-run")
const ZITADEL_ISSUER = (process.env.ZITADEL_ISSUER ?? "").replace(/\/$/, "")
const TOKEN = process.env.ZITADEL_SERVICE_ACCOUNT_TOKEN ?? ""
const PROJECT_ID = process.env.ZITADEL_PROJECT_ID ?? ""
const DEFAULT_PASSWORD = process.env.MIGRATE_DEFAULT_PASSWORD ?? "Hello123#"
const SYSTEM_TENANT_ID = "00000000-0000-0000-0000-000000000001"

interface StoredUser {
  user_id: string
  email: string
  full_name: string
  role: string
  tenant_id?: string
  is_active?: boolean
}

// ── Zitadel helpers ─────────────────────────────────────────────────────────

function mgmtHeaders() {
  return {
    Authorization: `Bearer ${TOKEN}`,
    "Content-Type": "application/json",
  }
}

async function zitadelGet(path: string): Promise<Response> {
  return fetch(`${ZITADEL_ISSUER}${path}`, { headers: mgmtHeaders() })
}

async function zitadelPost(path: string, body: unknown): Promise<Response> {
  return fetch(`${ZITADEL_ISSUER}${path}`, {
    method: "POST",
    headers: mgmtHeaders(),
    body: JSON.stringify(body),
  })
}

async function zitadelPut(path: string, body: unknown): Promise<Response> {
  return fetch(`${ZITADEL_ISSUER}${path}`, {
    method: "PUT",
    headers: mgmtHeaders(),
    body: JSON.stringify(body),
  })
}

/** Fetch all existing Zitadel userNames to detect conflicts. */
async function fetchExistingUserNames(): Promise<Set<string>> {
  const res = await zitadelPost("/management/v1/users/_search", {
    pageSize: 1000,
    queries: [{ typeQuery: { type: "TYPE_HUMAN" } }],
  })
  if (!res.ok) {
    console.error(`[zitadel] fetchExistingUsers failed (${res.status}): ${await res.text()}`)
    return new Set()
  }
  const data = await res.json() as { result?: Array<{ userName?: string }> }
  return new Set((data.result ?? []).map((u) => u.userName ?? "").filter(Boolean))
}

/** Create a human user in Zitadel. Returns userId on success, null on conflict. */
async function createUser(user: StoredUser): Promise<string | null> {
  const parts = user.full_name.trim().split(/\s+/)
  const firstName = parts[0]
  const lastName = parts.slice(1).join(" ") || parts[0]

  const res = await zitadelPost("/management/v1/users/human", {
    userName: user.email,
    profile: { firstName, lastName, displayName: user.full_name },
    email: { email: user.email, isEmailVerified: true },
    initialPassword: DEFAULT_PASSWORD,   // initialPassword → USER_STATE_ACTIVE (password → INITIAL)
    passwordChangeRequired: true,
  })

  if (res.status === 409) return null // Already exists
  if (!res.ok) {
    const text = await res.text()
    throw new Error(`createUser(${user.email}) failed (${res.status}): ${text}`)
  }

  const data = await res.json() as { userId: string }
  return data.userId
}

/** Set user metadata value (base64-encoded). */
async function setMetadata(userId: string, key: string, value: string): Promise<void> {
  const encoded = Buffer.from(value, "utf8").toString("base64")
  const res = await zitadelPost(`/management/v1/users/${userId}/metadata/${key}`, {
    value: encoded,
  })
  if (!res.ok) {
    console.warn(`  ⚠ setMetadata(${key}) failed (${res.status}) — continuing`)
  }
}

/**
 * Assign a user grant (project role) to a user and return the grant ID.
 * Also sets agentum_role + agentum_grant_id metadata so the credentials
 * (password) login path can resolve the role via fetchGrantMap().
 *
 * NOTE: /projects/{id}/members is for Zitadel project management rights
 * (PROJECT_OWNER etc), NOT application roles. User grants are correct here.
 */
async function addProjectRole(userId: string, role: string): Promise<string | null> {
  if (!PROJECT_ID) {
    console.warn("  ⚠ ZITADEL_PROJECT_ID not set — skipping role assignment")
    return null
  }

  const res = await zitadelPost(`/management/v1/users/${userId}/grants`, {
    projectId: PROJECT_ID,
    roleKeys: [role],
  })
  if (!res.ok) {
    const text = await res.text()
    console.warn(`  ⚠ grantProjectRole(${role}) failed (${res.status}): ${text}`)
    return null
  }

  const data = await res.json() as { userGrantId?: string }
  const grantId = data.userGrantId ?? null

  // Set agentum_role metadata — read by fetchGrantMap() in lib/zitadel.ts for
  // credentials (password) login role resolution.
  // Also set agentum_grant_id so future role updates via updateZitadelUserRole()
  // can locate and update the correct grant without a broken _search endpoint.
  await setMetadata(userId, "agentum_role", role)
  if (grantId) await setMetadata(userId, "agentum_grant_id", grantId)

  return grantId
}

// ── Validation ───────────────────────────────────────────────────────────────

function validateConfig(): void {
  const missing: string[] = []
  if (!ZITADEL_ISSUER) missing.push("ZITADEL_ISSUER")
  if (!TOKEN) missing.push("ZITADEL_SERVICE_ACCOUNT_TOKEN")
  if (!PROJECT_ID) missing.push("ZITADEL_PROJECT_ID (role assignments will be skipped)")

  if (missing.some((m) => !m.includes("role"))) {
    console.error("\nMissing required env vars:")
    for (const m of missing) console.error(`  - ${m}`)
    process.exit(1)
  }

  if (!PROJECT_ID) {
    console.warn("\n⚠ ZITADEL_PROJECT_ID not set — users will be created but roles won't be assigned.")
  }
}

async function verifyZitadelConnection(): Promise<void> {
  const res = await zitadelGet("/management/v1/iam")
  if (!res.ok) {
    console.error(`\n✗ Cannot connect to Zitadel at ${ZITADEL_ISSUER} (${res.status}).`)
    console.error("  Check ZITADEL_ISSUER and ZITADEL_SERVICE_ACCOUNT_TOKEN.")
    process.exit(1)
  }
}

// ── Main ─────────────────────────────────────────────────────────────────────

async function main() {
  console.log("\n═══════════════════════════════════════════")
  console.log(" Agentum → Zitadel User Migration")
  console.log("═══════════════════════════════════════════")
  if (DRY_RUN) console.log(" ⚠  DRY-RUN MODE — no changes will be made\n")

  validateConfig()

  // Load users from JSON store
  const usersPath = path.resolve(process.cwd(), "frontend/data/dashboard-users.json")
  if (!fs.existsSync(usersPath)) {
    console.error(`✗ Users file not found: ${usersPath}`)
    process.exit(1)
  }

  const users: StoredUser[] = JSON.parse(fs.readFileSync(usersPath, "utf8"))
  const activeUsers = users.filter((u) => u.is_active !== false)

  console.log(`\nFound ${activeUsers.length} active users in dashboard-users.json`)
  for (const u of activeUsers) {
    console.log(`  • ${u.email} [${u.role}]`)
  }

  if (!DRY_RUN) {
    // Confirm before proceeding
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout })
    const answer = await rl.question("\nProceed with migration? [y/N] ")
    rl.close()
    if (answer.toLowerCase() !== "y") {
      console.log("Aborted.")
      process.exit(0)
    }
  }

  if (!DRY_RUN) {
    console.log("\nVerifying Zitadel connection…")
    await verifyZitadelConnection()
    console.log("✓ Connected to Zitadel")
  }

  // Fetch existing users to detect conflicts
  let existingUserNames = new Set<string>()
  if (!DRY_RUN) {
    console.log("Fetching existing Zitadel users…")
    existingUserNames = await fetchExistingUserNames()
    console.log(`✓ Found ${existingUserNames.size} existing Zitadel users`)
  }

  // Migration summary
  const results = { created: 0, skipped: 0, failed: 0 }

  console.log("\n─── Migrating users ───────────────────────\n")

  for (const user of activeUsers) {
    process.stdout.write(`Migrating ${user.email} [${user.role}]… `)

    if (DRY_RUN) {
      if (existingUserNames.has(user.email)) {
        console.log("→ would SKIP (already exists)")
        results.skipped++
      } else {
        console.log("→ would CREATE")
        results.created++
      }
      continue
    }

    // Check if already exists
    if (existingUserNames.has(user.email)) {
      console.log("SKIP (already exists in Zitadel)")
      results.skipped++
      continue
    }

    try {
      const userId = await createUser(user)

      if (userId === null) {
        console.log("SKIP (conflict — may have been created between check and write)")
        results.skipped++
        continue
      }

      console.log(`✓ created (id=${userId})`)

      // Set tenant metadata
      const tenantId = user.tenant_id ?? SYSTEM_TENANT_ID
      await setMetadata(userId, "agentum_tenant_id", tenantId)

      // Assign project role and set agentum_role + agentum_grant_id metadata
      await addProjectRole(userId, user.role)

      results.created++
    } catch (e) {
      console.log(`✗ FAILED: ${(e as Error).message}`)
      results.failed++
    }
  }

  console.log("\n═══════════════════════════════════════════")
  console.log(` Migration complete${DRY_RUN ? " (DRY RUN)" : ""}`)
  console.log(`   Created : ${results.created}`)
  console.log(`   Skipped : ${results.skipped}`)
  console.log(`   Failed  : ${results.failed}`)
  console.log("═══════════════════════════════════════════")

  if (results.created > 0 && !DRY_RUN) {
    console.log(`
Next steps:
  1. Log in to the Zitadel admin console and verify the migrated users.
  2. Verify NEXTAUTH_SECRET, ZITADEL_ISSUER, ZITADEL_CLIENT_ID, ZITADEL_CLIENT_SECRET
     and ZITADEL_SERVICE_ACCOUNT_TOKEN are set in frontend/.env.local.
  3. Test SSO login on the Agentum login page using the "Sign in with Zitadel SSO" button.
  4. The default password is: ${DEFAULT_PASSWORD}
     Users will be prompted to change it on first login.
`)
  }

  process.exit(results.failed > 0 ? 1 : 0)
}

main().catch((err) => {
  console.error("\n✗ Unexpected error:", err)
  process.exit(1)
})
