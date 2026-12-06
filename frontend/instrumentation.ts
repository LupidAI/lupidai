/**
 * Next.js instrumentation hook — runs once when the server process starts,
 * before any route handler is invoked.
 *
 * Two responsibilities:
 *
 * 1. Load Zitadel credentials from /app/data/zitadel-credentials.json.
 *    Written by the zitadel-setup Docker service on startup. This enables
 *    zero-touch deployment: docker compose up fully configures everything
 *    without hardcoding instance-specific IDs in docker-compose.yml.
 *    Env vars already set (e.g. from .env.local) take precedence.
 *
 * 2. Patch globalThis.fetch for Docker deployments.
 *    Inside Docker, ZITADEL_ISSUER=http://localhost:8080 (the external URL
 *    so JWT iss claims match) but localhost:8080 doesn't resolve to the
 *    Zitadel container. ZITADEL_INTERNAL_URL=http://zitadel:8080 tells us
 *    where to actually connect. We also need Host: localhost because Zitadel
 *    validates the Host header against ZITADEL_EXTERNALDOMAIN.
 *
 *    The patched fetch intercepts all requests to ZITADEL_ISSUER and proxies
 *    them via node:http to ZITADEL_INTERNAL_URL with the correct Host header.
 *    This covers NextAuth's OIDC discovery, token exchange, and JWKS fetches.
 *
 * 3. Pre-warm the OIDC discovery document so the first login is fast.
 */

// NOTE (2026-08-02): these are loaded DYNAMICALLY inside `register()`, never at
// module top level. Next.js compiles `instrumentation.ts` for BOTH the Node and
// the Edge runtime; a top-level `node:*` import fails the Edge compile with
// "A Node.js module is loaded ... which is not supported in the Edge Runtime",
// and under Next 16 + Turbopack that surfaces as an Ecmascript module error that
// takes the whole request pipeline down — every authenticated route 500s while
// the dev server still reports "Ready". Bindings stay module-scoped so the
// helpers below are unchanged.
let fs: typeof import("node:fs")
let path: typeof import("node:path")
let http: typeof import("node:http")

interface ZitadelCredentials {
  projectId?: string
  clientId?: string
  clientSecret?: string
  serviceAccountToken?: string
}

/** Load Zitadel credentials from the credentials file if env vars are not set. */
function loadZitadelCredentials(): void {
  const credsPath = path.join(process.cwd(), "data", "zitadel-credentials.json")

  if (!fs.existsSync(credsPath)) {
    return
  }

  let creds: ZitadelCredentials
  try {
    creds = JSON.parse(fs.readFileSync(credsPath, "utf8")) as ZitadelCredentials
  } catch (err) {
    console.warn(`[instrumentation] Failed to parse ${credsPath}: ${(err as Error).message}`)
    return
  }

  const loaded: string[] = []
  if (!process.env.ZITADEL_PROJECT_ID && creds.projectId) {
    process.env.ZITADEL_PROJECT_ID = creds.projectId
    loaded.push("ZITADEL_PROJECT_ID")
  }
  if (!process.env.ZITADEL_CLIENT_ID && creds.clientId) {
    process.env.ZITADEL_CLIENT_ID = creds.clientId
    loaded.push("ZITADEL_CLIENT_ID")
  }
  if (!process.env.ZITADEL_CLIENT_SECRET && creds.clientSecret) {
    process.env.ZITADEL_CLIENT_SECRET = creds.clientSecret
    loaded.push("ZITADEL_CLIENT_SECRET")
  }
  if (!process.env.ZITADEL_SERVICE_ACCOUNT_TOKEN && creds.serviceAccountToken) {
    process.env.ZITADEL_SERVICE_ACCOUNT_TOKEN = creds.serviceAccountToken
    loaded.push("ZITADEL_SERVICE_ACCOUNT_TOKEN")
  }

  if (loaded.length > 0) {
    console.log(`[instrumentation] Loaded from ${credsPath}: ${loaded.join(", ")}`)
  }
}

/**
 * Patch globalThis.fetch so all requests to `externalBase` (e.g. http://localhost:8080)
 * are routed through node:http to `internalBase` (e.g. http://zitadel:8080) with
 * Host: <externalHost> so Zitadel's domain validation passes.
 *
 * This is a targeted proxy — only URLs starting with externalBase are intercepted.
 * All other fetch calls pass through to the original implementation unchanged.
 */
function patchFetchForZitadel(externalBase: string, internalBase: string): void {
  const extUrl = new URL(externalBase)
  const intUrl = new URL(internalBase)
  const hostHeader = extUrl.port ? `${extUrl.hostname}:${extUrl.port}` : extUrl.hostname

  const origFetch = globalThis.fetch

  globalThis.fetch = async function zitadelPatchedFetch(
    input: RequestInfo | URL,
    init?: RequestInit,
  ): Promise<Response> {
    const url =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.href
          : (input as Request).url

    // Only intercept requests to the external Zitadel URL
    if (!url.startsWith(externalBase + "/") && url !== externalBase) {
      return origFetch(input, init)
    }

    const parsedUrl = new URL(url)
    const method = (
      init?.method ??
      (typeof input !== "string" && !(input instanceof URL)
        ? (input as Request).method
        : "GET")
    ).toUpperCase()

    // Build request headers — always override Host, preserve everything else
    const reqHeaders: Record<string, string> = { Host: hostHeader }
    const headersSource =
      init?.headers ??
      (typeof input !== "string" && !(input instanceof URL)
        ? (input as Request).headers
        : undefined)
    if (headersSource) {
      const h = new Headers(headersSource as HeadersInit)
      h.forEach((v, k) => {
        if (k.toLowerCase() !== "host") reqHeaders[k] = v
      })
    }

    // Read body (URLSearchParams for token exchange, empty for GET discovery/JWKS)
    let body: string | Buffer | undefined
    const bodySource =
      init?.body ??
      (typeof input !== "string" && !(input instanceof URL)
        ? (input as Request).body
        : undefined)
    if (bodySource != null) {
      if (typeof bodySource === "string") {
        body = bodySource
      } else if (bodySource instanceof URLSearchParams) {
        body = bodySource.toString()
        if (!reqHeaders["content-type"] && !reqHeaders["Content-Type"]) {
          reqHeaders["Content-Type"] = "application/x-www-form-urlencoded"
        }
      } else if (bodySource instanceof ReadableStream) {
        const reader = (bodySource as ReadableStream<Uint8Array>).getReader()
        const chunks: Uint8Array[] = []
        for (;;) {
          const { done, value } = await reader.read()
          if (done) break
          chunks.push(value)
        }
        body = Buffer.concat(chunks.map((c) => Buffer.from(c)))
      }
      if (body) {
        reqHeaders["Content-Length"] = Buffer.byteLength(body).toString()
      }
    }

    return new Promise<Response>((resolve, reject) => {
      const req = http.request(
        {
          hostname: intUrl.hostname,
          port: parseInt(intUrl.port) || 80,
          path: parsedUrl.pathname + parsedUrl.search,
          method,
          headers: reqHeaders,
        },
        (res) => {
          const chunks: Buffer[] = []
          res.on("data", (c: Buffer) => chunks.push(c))
          res.on("end", () => {
            const responseBody = Buffer.concat(chunks)
            const responseHeaders = new Headers()
            Object.entries(res.headers).forEach(([k, v]) => {
              if (Array.isArray(v)) v.forEach((val) => responseHeaders.append(k, val))
              else if (v != null) responseHeaders.set(k, String(v))
            })
            resolve(
              new Response(responseBody, {
                status: res.statusCode ?? 200,
                statusText: res.statusMessage,
                headers: responseHeaders,
              }),
            )
          })
        },
      )
      req.setTimeout(15_000, () => {
        req.destroy()
        reject(new Error(`Zitadel request timeout: ${url}`))
      })
      req.on("error", reject)
      if (body) req.write(body)
      req.end()
    })
  }

  console.log(
    `[instrumentation] Zitadel fetch patch active: ${externalBase} → ${internalBase} (Host: ${hostHeader})`,
  )
}

export async function register() {
  // Edge runtime has no `node:*` and nothing here applies to it — bail before the
  // dynamic imports so the Edge bundle never references them.
  if (process.env.NEXT_RUNTIME !== "nodejs") return
  if (!process.env.NEXTAUTH_SECRET) return

  ;[fs, path, http] = await Promise.all([
    import("node:fs"),
    import("node:path"),
    import("node:http"),
  ])

  // Step 1: hydrate Zitadel credentials from the file written by zitadel-setup.
  loadZitadelCredentials()

  const issuer = process.env.ZITADEL_ISSUER
  if (!issuer) {
    console.warn("[instrumentation] ZITADEL_ISSUER is not set — skipping OIDC pre-warm")
    return
  }

  // Step 2: if running inside Docker, patch globalThis.fetch so all OIDC HTTP calls
  // (discovery, token exchange, JWKS) are routed to the internal container name
  // with the correct Host header. Without this, NextAuth's fetch to http://localhost:8080
  // inside Docker would hit the frontend container's own loopback, not Zitadel.
  const internalUrl = process.env.ZITADEL_INTERNAL_URL
  if (internalUrl && internalUrl !== issuer) {
    patchFetchForZitadel(issuer.replace(/\/$/, ""), internalUrl.replace(/\/$/, ""))
  }

  // Step 3: pre-warm the OIDC discovery document (now uses patched fetch if active).
  const discoveryUrl = `${issuer.replace(/\/$/, "")}/.well-known/openid-configuration`

  try {
    const res = await fetch(discoveryUrl, {
      signal: AbortSignal.timeout(5000),
    })
    if (res.ok) {
      const doc = (await res.json()) as { issuer?: string; jwks_uri?: string }
      console.log(
        `[instrumentation] Zitadel OIDC pre-warm OK — issuer=${doc.issuer ?? issuer}, jwks_uri=${doc.jwks_uri ?? "n/a"}`,
      )
    } else {
      console.warn(
        `[instrumentation] Zitadel OIDC pre-warm returned ${res.status} — first login may be slightly slower`,
      )
    }
  } catch (err) {
    console.warn(
      `[instrumentation] Zitadel OIDC pre-warm failed: ${(err as Error).message}`,
    )
  }
}
