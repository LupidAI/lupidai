/**
 * Typed error for mid-session 403 responses.
 *
 * Thrown from `fetchWithTimeout` in `lib/api.ts` when the backend returns
 * HTTP 403. The global `<AccessDeniedBoundary>` (mounted in the dashboard
 * layout) discriminates via `instanceof AccessDeniedError` and renders the
 * in-place "Access denied" panel without changing the URL.
 *
 * Pre-existing call sites that catch on `error instanceof Error` and read
 * `error.message` keep working — `AccessDeniedError extends Error`.
 */
export class AccessDeniedError extends Error {
  readonly status = 403 as const
  reason?: string
  scope?: { kind: string; id: string }

  constructor(reason?: string, scope?: { kind: string; id: string }) {
    super(reason ?? "Access denied")
    this.name = "AccessDeniedError"
    this.reason = reason
    this.scope = scope
  }
}

/**
 * DATA-4 / DATA-1 — thrown when a response fails runtime shape validation
 * (a schema/contract drift), as distinct from a network or server error. The
 * scope error boundary discriminates this to render an explicit "data format
 * changed" state instead of a generic failure, so a contract drift never reads
 * as a transient blip. The `name` is stable for cross-bundle `instanceof`-free
 * discrimination (`err?.name === "ResponseShapeError"`).
 */
export class ResponseShapeError extends Error {
  readonly kind = "response_shape" as const
  /** The endpoint/path whose response failed validation, when known. */
  path?: string

  constructor(message: string, path?: string) {
    super(message)
    this.name = "ResponseShapeError"
    this.path = path
  }
}

/** True when `err` is a response-shape (contract-drift) error, cross-bundle safe. */
export function isResponseShapeError(err: unknown): boolean {
  return (
    err instanceof ResponseShapeError ||
    (typeof err === "object" && err !== null && (err as { name?: string }).name === "ResponseShapeError")
  )
}

/**
 * Non-2xx response (other than the 401/403 paths) carrying the HTTP status and
 * the parsed JSON body. Thrown by `fetchWithTimeout` so callers that need a
 * structured refusal (e.g. 422 per-item reasons, 409 stale-revision) can read
 * it, while existing `error.message` consumers keep working unchanged.
 */
export class ApiStatusError extends Error {
  readonly status: number
  readonly body: unknown

  constructor(message: string, status: number, body: unknown) {
    super(message)
    this.name = "ApiStatusError"
    this.status = status
    this.body = body
  }
}

/** True when `err` is an `ApiStatusError` with the given status (cross-bundle safe). */
export function isApiStatus(err: unknown, status: number): err is ApiStatusError {
  return (
    typeof err === "object" &&
    err !== null &&
    (err as { name?: string }).name === "ApiStatusError" &&
    (err as { status?: number }).status === status
  )
}
