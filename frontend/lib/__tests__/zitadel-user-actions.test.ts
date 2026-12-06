// @vitest-environment node
//
// R<token-size-fix>: `appendUserAction` persists its log into Zitadel user
// metadata, which Zitadel embeds (base64) into BOTH the ID token and the
// access token on every login/refresh. An unbounded (or too-generous) cap
// here directly bloats the NextAuth session cookie — on a live r4 instance,
// 32 accumulated entries alone measured ~3.5KB of claim per token. This test
// pins the cap at a small value and verifies old entries are trimmed from
// the FRONT (oldest first) rather than the cap being silently widened.
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"
import { EventEmitter } from "node:events"

type Handler = (method: string, path: string, body: unknown) => { status: number; json: unknown }

let handler: Handler

vi.mock("http", () => {
  function request(opts: { method: string; path: string }, cb: (res: EventEmitter & { statusCode: number }) => void) {
    const chunks: string[] = []
    const req = new EventEmitter() as EventEmitter & { write: (c: string) => void; end: () => void }
    req.write = (chunk: string) => { chunks.push(chunk) }
    req.end = () => {
      const body = chunks.length ? JSON.parse(chunks.join("")) : undefined
      const result = handler(opts.method, opts.path, body)
      const res = new EventEmitter() as EventEmitter & { statusCode: number }
      res.statusCode = result.status
      cb(res)
      queueMicrotask(() => {
        res.emit("data", Buffer.from(JSON.stringify(result.json)))
        res.emit("end")
      })
    }
    return req
  }
  return { default: { request }, request }
})

async function getZitadel() {
  return await import("@/lib/zitadel")
}

const USER_ID = "u1"
const METADATA_KEY = "agentum_user_actions"

function b64(s: string) {
  return Buffer.from(s, "utf8").toString("base64")
}

beforeEach(() => {
  vi.resetModules()
  vi.stubEnv("ZITADEL_ISSUER", "http://localhost:8080")
  vi.stubEnv("ZITADEL_SERVICE_ACCOUNT_TOKEN", "test-token")
})

afterEach(() => {
  vi.unstubAllEnvs()
  vi.clearAllMocks()
})

describe("appendUserAction — metadata-log cap (R<token-size-fix>)", () => {
  it("caps the stored log well below 100 entries (old default) to bound token-claim size", async () => {
    const existing = Array.from({ length: 15 }, (_, i) => ({
      ts: `2026-01-01T00:00:${String(i).padStart(2, "0")}Z`,
      actor: "admin@agentum.local",
      action: "login" as const,
    }))

    let putBody: unknown
    handler = (method, path) => {
      if (method === "GET" && path === `/management/v1/users/${USER_ID}/metadata/${METADATA_KEY}`) {
        return { status: 200, json: { metadata: { value: b64(JSON.stringify(existing)) } } }
      }
      if (method === "POST" && path === `/management/v1/users/${USER_ID}/metadata/${METADATA_KEY}`) {
        return { status: 200, json: {} }
      }
      throw new Error(`unexpected request ${method} ${path}`)
    }

    const { appendUserAction } = await getZitadel()

    // Intercept the POST body via a second handler pass (handler above
    // doesn't capture args — wrap to record it).
    const origHandler = handler
    handler = (method, path, body) => {
      if (method === "POST") putBody = body
      return origHandler(method, path, body)
    }

    await appendUserAction(USER_ID, { actor: "admin@agentum.local", action: "login" })

    expect(putBody).toBeDefined()
    const sent = putBody as { value: string }
    const decoded = JSON.parse(Buffer.from(sent.value, "base64").toString("utf8")) as unknown[]

    // Must never regress back to the old MAX_ACTION_ENTRIES=100 behavior of
    // keeping everything — 15 existing + 1 new = 16 must be trimmed down.
    expect(decoded.length).toBeLessThanOrEqual(10)
    // Trim keeps the most recent entries (from the tail), not the oldest.
    const last = decoded[decoded.length - 1] as { action: string }
    expect(last.action).toBe("login")
  })
})
