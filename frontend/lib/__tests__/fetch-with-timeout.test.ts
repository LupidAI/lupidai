/**
 * DATA-6-A — unit coverage for `fetchWithTimeout`, the single egress choke
 * point for every dashboard API call (timeout, 401-redirect, typed-error
 * extraction). See `lib/api.ts`.
 *
 * We stub `globalThis.fetch` directly with vitest (`vi.fn` / `vi.stubGlobal`)
 * rather than intercepting with nock: the target IS the global-fetch boundary,
 * and nock cannot intercept `globalThis.fetch` under jsdom. This deliberately
 * deviates from the repo's nock convention because the boundary under test is
 * fetch itself.
 */
import { afterEach, describe, expect, it, vi } from "vitest"

import { fetchWithTimeout } from "@/lib/api"
import { AccessDeniedError } from "@/lib/errors"

// Matches the private `REQUEST_TIMEOUT_MS` in lib/api.ts. If that constant
// changes, this must track it — but the module does not export it.
const REQUEST_TIMEOUT_MS = 30_000

function jsonResponse(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  })
}

/** A 2xx/4xx response whose body is NOT valid JSON (so `res.json()` throws). */
function nonJsonResponse(body: string, status: number): Response {
  return new Response(body, {
    status,
    headers: { "Content-Type": "text/plain" },
  })
}

/**
 * A fetch stub that never resolves on its own but rejects with a real
 * `AbortError` `DOMException` when its `signal` fires — mirroring the browser
 * fetch contract that `fetchWithTimeout` relies on for the timeout branch.
 */
function abortAwareFetch(): ReturnType<typeof vi.fn> {
  return vi.fn(
    (_url: string, init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        const signal = init?.signal
        if (!signal) return
        if (signal.aborted) {
          reject(new DOMException("aborted", "AbortError"))
          return
        }
        signal.addEventListener("abort", () => {
          reject(new DOMException("aborted", "AbortError"))
        })
      }),
  )
}

describe("fetchWithTimeout (DATA-6-A)", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.useRealTimers()
    vi.restoreAllMocks()
  })

  it("resolves to the parsed JSON body on 200 OK", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse({ ok: true, count: 3 }, 200)),
    )
    const body = await fetchWithTimeout<{ ok: boolean; count: number }>("/x")
    expect(body).toEqual({ ok: true, count: 3 })
  })

  it("resolves to undefined on 204 No Content without calling res.json()", async () => {
    // A 204 body is empty; calling res.json() would throw "Unexpected end of
    // JSON input". Build a Response we can spy on to prove json() is skipped.
    const res = new Response(null, { status: 204 })
    const jsonSpy = vi.spyOn(res, "json")
    vi.stubGlobal("fetch", vi.fn(async () => res))

    const out = await fetchWithTimeout<undefined>("/x", { method: "DELETE" })
    expect(out).toBeUndefined()
    expect(jsonSpy).not.toHaveBeenCalled()
  })

  it("throws AccessDeniedError with reason + scope from a JSON 403 body", async () => {
    const scope = { kind: "workspace", id: "ws-1" }
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({ reason: "not allowed here", scope }, 403),
      ),
    )
    const err = await fetchWithTimeout("/x").catch((e: unknown) => e)
    expect(err).toBeInstanceOf(AccessDeniedError)
    const denied = err as AccessDeniedError
    expect(denied.reason).toBe("not allowed here")
    expect(denied.scope).toEqual(scope)
  })

  it("throws AccessDeniedError with undefined reason on a non-JSON 403 body", async () => {
    // The `res.json()` parse failure inside the 403 branch must be swallowed —
    // the error still throws, just with no reason/scope populated.
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => nonJsonResponse("<html>Forbidden</html>", 403)),
    )
    const err = await fetchWithTimeout("/x").catch((e: unknown) => e)
    expect(err).toBeInstanceOf(AccessDeniedError)
    const denied = err as AccessDeniedError
    expect(denied.reason).toBeUndefined()
    expect(denied.scope).toBeUndefined()
  })

  it("throws Error with only the FIRST body line, capped at 200 chars, on 500", async () => {
    const longFirstLine = "E".repeat(300)
    const message = `${longFirstLine}\nsecond line should be dropped`
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => jsonResponse({ error: message }, 500)),
    )
    const err = await fetchWithTimeout("/x").catch((e: unknown) => e)
    expect(err).toBeInstanceOf(Error)
    const e = err as Error
    // First line only (no newline), capped at 200 chars.
    expect(e.message).toBe("E".repeat(200))
    expect(e.message).not.toContain("second line")
    expect(e.message).not.toContain("\n")
  })

  it("throws a timeout Error when the request outlives REQUEST_TIMEOUT_MS", async () => {
    vi.useFakeTimers()
    vi.stubGlobal("fetch", abortAwareFetch())

    const p = fetchWithTimeout("/slow")
    // Surface the eventual rejection to a variable so advancing timers below
    // triggers the internal AbortController without an unhandled rejection.
    const settled = p.catch((e: unknown) => e)

    // Fire the internal timeout -> controller.abort() -> fetch rejects AbortError.
    await vi.advanceTimersByTimeAsync(REQUEST_TIMEOUT_MS + 1)

    const err = await settled
    expect(err).toBeInstanceOf(Error)
    expect(err).not.toBeInstanceOf(DOMException)
    expect((err as Error).message).toMatch(/timed out after/)
  })

  it("propagates the raw AbortError when the CALLER's signal aborts (not a timeout)", async () => {
    vi.stubGlobal("fetch", abortAwareFetch())

    const ac = new AbortController()
    const p = fetchWithTimeout("/x", { signal: ac.signal })
    const settled = p.catch((e: unknown) => e)

    // Caller-driven cancel (e.g. React Query dropping a stale query).
    ac.abort()

    const err = await settled
    expect(err).toBeInstanceOf(DOMException)
    expect((err as DOMException).name).toBe("AbortError")
    // Must NOT be wrapped as a timeout.
    expect((err as Error).message).not.toMatch(/timed out after/)
  })

  it("N18: a Rust operator-credential 401 (has `hint`) throws instead of bouncing to /login", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({ error: "Unauthorized", hint: "Invalid or expired operator token" }, 401),
      ),
    )
    const hrefSetter = vi.fn()
    const original = window.location
    Object.defineProperty(window, "location", {
      configurable: true,
      value: { ...original, pathname: "/agents", set href(v: string) { hrefSetter(v) } },
    })
    try {
      const err = await fetchWithTimeout("/x").catch((e: unknown) => e)
      expect(err).toBeInstanceOf(Error)
      expect((err as Error).message).toContain("Invalid or expired operator token")
      expect((err as Error).message).toContain("session is still valid")
      expect(hrefSetter).not.toHaveBeenCalled()
    } finally {
      Object.defineProperty(window, "location", { configurable: true, value: original })
    }
  })

  it("N18: an idle session-loss 401 redirects to /login with reason=idle", async () => {
    vi.useFakeTimers()
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse(
          { error: "unauthenticated", message: "signed out", reason: "idle" },
          401,
        ),
      ),
    )
    const hrefSetter = vi.fn()
    const original = window.location
    Object.defineProperty(window, "location", {
      configurable: true,
      value: { ...original, pathname: "/agents", set href(v: string) { hrefSetter(v) } },
    })
    try {
      void fetchWithTimeout("/x")
      await vi.advanceTimersByTimeAsync(0)
      expect(hrefSetter).toHaveBeenCalledWith(
        `/login?from=${encodeURIComponent("/agents")}&reason=idle`,
      )
    } finally {
      Object.defineProperty(window, "location", { configurable: true, value: original })
    }
  })

  it("on 401 with window defined, redirects to /login and never resolves", async () => {
    vi.useFakeTimers()
    vi.stubGlobal("fetch", vi.fn(async () => jsonResponse({}, 401)))

    // jsdom provides `window`; stub only the href setter so we can assert the
    // redirect without an actual navigation.
    const original = window.location
    const hrefSetter = vi.fn()
    Object.defineProperty(window, "location", {
      configurable: true,
      value: {
        ...original,
        pathname: "/agents",
        set href(v: string) {
          hrefSetter(v)
        },
      },
    })

    try {
      let resolved = false
      void fetchWithTimeout("/x").then(() => {
        resolved = true
      })
      // Let the fetch promise settle and the 401 branch run.
      await vi.advanceTimersByTimeAsync(0)

      expect(hrefSetter).toHaveBeenCalledWith(
        `/login?from=${encodeURIComponent("/agents")}`,
      )
      // The 401 branch returns a never-resolving promise so callers don't get
      // a stale error after the redirect fires.
      expect(resolved).toBe(false)
    } finally {
      Object.defineProperty(window, "location", {
        configurable: true,
        value: original,
      })
    }
  })
})
