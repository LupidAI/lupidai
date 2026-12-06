/**
 * Turn machine identifiers into UI copy (UX plan §2 principle 7, §4 glossary).
 *
 * Event types, roles, add-on keys, Cedar-ish action strings and prefixed
 * identifiers must never reach the screen raw. Every helper is pure and
 * falls back to a readable sentence-case rendering for values it doesn't
 * know, so a new backend enum degrades to "Some new thing" rather than
 * `some_new_thing`.
 */

import { fmtRelative } from "@/lib/format"

/** Words that stay upper-case when a machine string is sentence-cased. */
const ACRONYMS = new Set([
  "api",
  "ca",
  "cli",
  "cpu",
  "dlp",
  "dns",
  "http",
  "https",
  "id",
  "idp",
  "ip",
  "json",
  "jwt",
  "llm",
  "mcp",
  "mfa",
  "oidc",
  "pii",
  "saml",
  "sdk",
  "siem",
  "sso",
  "tls",
  "ui",
  "url",
  "uuid",
  "vm",
])

/**
 * Machine words replaced with their glossary term (UX plan §4) whenever a
 * string is sentence- or title-cased, so a new `hitl_*` type can never put
 * "HITL" on screen.
 */
const WORD_SUBSTITUTIONS: Readonly<Record<string, string>> = {
  hitl: "approval",
}

function splitWords(value: string): string[] {
  return value
    .trim()
    // camelCase / PascalCase boundaries: "toolCall" → "tool Call",
    // "HTTPServer" → "HTTP Server".
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .split(/[\s_.:/-]+/)
    .filter(Boolean)
    .map((w) => WORD_SUBSTITUTIONS[w.toLowerCase()] ?? w)
}

/**
 * `"tool_use_denied"` → `"Tool use denied"`; `"mcp.tool.call"` →
 * `"MCP tool call"`; `"WorkspaceOwner"` → `"Workspace owner"`.
 * Known acronyms stay upper-case; `hitl` becomes "approval". Empty input
 * returns `""`.
 */
export function sentenceCase(value: string | null | undefined): string {
  if (!value) return ""
  const words = splitWords(value).map((w) => {
    const lower = w.toLowerCase()
    return ACRONYMS.has(lower) ? lower.toUpperCase() : lower
  })
  if (words.length === 0) return ""
  const [first, ...rest] = words
  return [first.charAt(0).toUpperCase() + first.slice(1), ...rest].join(" ")
}

/** Each word capitalised (for proper-noun-ish names like add-ons). */
function titleCase(value: string): string {
  return splitWords(value)
    .map((w) => {
      const lower = w.toLowerCase()
      if (ACRONYMS.has(lower)) return lower.toUpperCase()
      return lower.charAt(0).toUpperCase() + lower.slice(1)
    })
    .join(" ")
}

// ── Event types ──────────────────────────────────────────────────────────

const EVENT_TYPE_LABELS: Record<string, string> = {
  endpoint_identity_unresolved: "Unidentified agent process",
  launcher_enrol_token_minted: "Enrollment token created",
  launcher_enroll_token_minted: "Enrollment token created",
  chain_break: "Audit chain break",
  hitl_required: "Approval required",
  hitl_approved: "Approval granted",
  hitl_denied: "Approval denied",
  hitl_expired: "Approval expired",
  llm_hitl_hold: "Request held for approval",
  approval_requested: "Approval requested",
  approval_granted: "Approval granted",
  approval_denied: "Approval denied",
  policy_allow: "Allowed by policy",
  policy_deny: "Blocked by policy",
  tool_use_denied: "Tool call blocked",
  tool_invoked: "Tool call",
  tool_call: "Tool call",
  llm_call: "LLM call",
  audit_accessed: "Activity log viewed",
  anomaly_auth_spike: "Unusual sign-in spike",
  mcp_token_refresh_failed: "MCP token refresh failed",
  mcp_credential_fetch_failed: "MCP credential fetch failed",
  operational_alert: "Operational alert",
  state_transition: "State change",
}

/**
 * Human label for an audit/event type. Known types use an explicit
 * label; anything else (snake_case or dotted) is sentence-cased, with
 * the word `hitl` rendered as "approval" (glossary §4: never "HITL").
 */
export function humanizeEventType(type: string | null | undefined): string {
  if (!type) return "Unknown event"
  const key = type.trim().toLowerCase().replace(/[.\s-]+/g, "_")
  return EVENT_TYPE_LABELS[key] ?? sentenceCase(type)
}

// ── Roles ────────────────────────────────────────────────────────────────

const ROLE_LABELS: Record<string, string> = {
  workspaceowner: "Owner",
  owner: "Owner",
  workspaceadmin: "Admin",
  admin: "Admin",
  workspaceviewer: "Viewer",
  workspacemember: "Member",
  member: "Member",
  viewer: "Viewer",
  readonly: "Viewer",
  projectadmin: "Project admin",
  projectviewer: "Project viewer",
  projectmember: "Project member",
  operator: "Operator",
  superadmin: "Platform super-admin",
  platformread: "Platform super-admin",
  platformadmin: "Platform super-admin",
}

/** `WorkspaceOwner` → "Owner", `platform_read` → "Platform super-admin". */
export function humanizeRole(role: string | null | undefined): string {
  if (!role) return "No role"
  const key = role.trim().toLowerCase().replace(/[\s_.:-]+/g, "")
  return ROLE_LABELS[key] ?? sentenceCase(role)
}

// ── Add-ons ──────────────────────────────────────────────────────────────

/** Anything that can map an add-on key to its display name. */
export type AddonCatalog =
  | ReadonlyArray<{ id: string; name?: string | null }>
  | Readonly<Record<string, string>>

/**
 * Display name for an add-on key. Uses the catalog name when one is
 * given, otherwise title-cases the last dotted segment:
 * `addon.enforcement.endpoint-shield` → "Endpoint Shield".
 */
export function humanizeAddonKey(
  key: string | null | undefined,
  catalog?: AddonCatalog,
): string {
  if (!key) return "Unknown add-on"
  if (catalog) {
    if (Array.isArray(catalog)) {
      const list = catalog as ReadonlyArray<{ id: string; name?: string | null }>
      const hit = list.find((e) => e.id === key)
      if (hit?.name) return hit.name
    } else {
      const map = catalog as Readonly<Record<string, string>>
      const name = map[key]
      if (name) return name
    }
  }
  const segments = key.split(".").filter(Boolean)
  const last = segments[segments.length - 1] ?? key
  return titleCase(last)
}

// ── Actions ──────────────────────────────────────────────────────────────

const ACTION_LABELS: Record<string, string> = {
  "http.get": "Read a web page",
  "http.head": "Check a web page",
  "http.post": "Send data to a website",
  "http.put": "Upload data to a website",
  "http.patch": "Update data on a website",
  "http.delete": "Delete data on a website",
  "http.request": "Make a web request",
  "mcp.tool.call": "Call an MCP tool",
  "mcp.resource.read": "Read an MCP resource",
  "mcp.prompt.get": "Use an MCP prompt",
  "llm.call": "Call an LLM",
  "llm.chat": "Chat with an LLM",
  "llm.completion": "Call an LLM",
  "process.exec": "Run a program",
  "file.read": "Read a file",
  "file.write": "Write a file",
}

/** Tools whose argument is a shell command rather than a target. */
const SHELL_TOOLS = new Set(["bash", "shell", "sh", "zsh", "powershell", "cmd"])

/**
 * Plain-language description of a policy action / tool pattern:
 * `tool:Bash:*` → "Any command (via Bash)", `tool:Bash:git` →
 * "git (via Bash)", `tool:Read` → "Any use of Read", `http.get` → "Read a web page".
 */
export function humanizeAction(action: string | null | undefined): string {
  if (!action) return "Unknown action"
  const trimmed = action.trim()
  const known = ACTION_LABELS[trimmed.toLowerCase()]
  if (known) return known

  const toolMatch = /^tool:([^:]+)(?::(.*))?$/i.exec(trimmed)
  if (toolMatch) {
    const tool = toolMatch[1]
    const arg = toolMatch[2]?.trim()
    const isShell = SHELL_TOOLS.has(tool.toLowerCase())
    if (!arg || arg === "*") {
      return isShell ? `Any command (via ${tool})` : `Any use of ${tool}`
    }
    return `${arg.replace(/[\s:]*\*$/, "")} (via ${tool})`
  }
  return sentenceCase(trimmed)
}

// ── Identifiers ──────────────────────────────────────────────────────────

/**
 * Strip machine prefixes from an identifier for display:
 * `device:laptop-7` → "laptop-7", `sdk:billing-bot` → "billing-bot".
 */
export function humanizeIdentifier(id: string | null | undefined): string {
  if (!id) return ""
  return id.trim().replace(/^(device|sdk):/i, "")
}

// ── Time ─────────────────────────────────────────────────────────────────

/**
 * "Last seen" label: relative time ("4 min ago", "yesterday", then a
 * date) or "Never" when there is no timestamp (null, empty, unparseable,
 * or the Unix epoch, which some backends send for "never").
 */
export function formatLastSeen(
  ts: string | number | Date | null | undefined,
): string {
  if (ts == null || ts === "") return "Never"
  const d = ts instanceof Date ? ts : new Date(ts)
  const t = d.getTime()
  if (Number.isNaN(t) || t <= 0) return "Never"
  return fmtRelative(d)
}
