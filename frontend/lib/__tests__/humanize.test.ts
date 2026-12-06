import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { Bot, Box, Code2, FolderKanban, Laptop, Server, TerminalSquare } from "lucide-react"

import {
  formatLastSeen,
  humanizeAction,
  humanizeAddonKey,
  humanizeEventType,
  humanizeIdentifier,
  humanizeRole,
  sentenceCase,
} from "@/lib/humanize"
import { ENTITY_ICONS, PLANE_ICONS, iconFor } from "@/lib/entity-icons"

describe("sentenceCase", () => {
  it("turns snake, dot, kebab and camel case into a sentence", () => {
    expect(sentenceCase("tool_use_denied")).toBe("Tool use denied")
    expect(sentenceCase("policy.reload-requested")).toBe("Policy reload requested")
    expect(sentenceCase("WorkspaceOwner")).toBe("Workspace owner")
    expect(sentenceCase("toolCallBlocked")).toBe("Tool call blocked")
  })
  it("keeps known acronyms upper-case", () => {
    expect(sentenceCase("mcp.tool.call")).toBe("MCP tool call")
    expect(sentenceCase("sdk_llm_call")).toBe("SDK LLM call")
    expect(sentenceCase("api_key_rotated")).toBe("API key rotated")
  })
  it("handles empty input", () => {
    expect(sentenceCase("")).toBe("")
    expect(sentenceCase(null)).toBe("")
    expect(sentenceCase(undefined)).toBe("")
    expect(sentenceCase("__")).toBe("")
  })
})

describe("humanizeEventType", () => {
  it("uses the explicit map for known types", () => {
    expect(humanizeEventType("endpoint_identity_unresolved")).toBe("Unidentified agent process")
    expect(humanizeEventType("launcher_enrol_token_minted")).toBe("Enrollment token created")
    expect(humanizeEventType("chain_break")).toBe("Audit chain break")
    expect(humanizeEventType("CHAIN_BREAK")).toBe("Audit chain break")
    expect(humanizeEventType("chain.break")).toBe("Audit chain break")
  })
  it("never shows the HITL acronym for approval events", () => {
    expect(humanizeEventType("hitl_required")).toBe("Approval required")
    expect(humanizeEventType("llm_hitl_hold")).toBe("Request held for approval")
    expect(humanizeEventType("approval_requested")).toBe("Approval requested")
    expect(humanizeEventType("approval_granted")).toBe("Approval granted")
    expect(humanizeEventType("approval_denied")).toBe("Approval denied")
  })
  it("maps the word hitl to approval for unknown types", () => {
    for (const t of [
      "llm_hitl_hold",
      "hitl_something_new",
      "mcp.hitl.timeout",
      "sdk_hitl_bypass",
      "HitlEscalated",
      "HITL_QUEUE_FULL",
    ]) {
      expect(humanizeEventType(t)).not.toMatch(/hitl/i)
    }
    expect(humanizeEventType("hitl_something_new")).toBe("Approval something new")
    expect(humanizeEventType("sdk_hitl_bypass")).toBe("SDK approval bypass")
    expect(sentenceCase("hitl_escalated")).toBe("Approval escalated")
  })
  it("sentence-cases unknown snake and dotted types", () => {
    expect(humanizeEventType("device_heartbeat_missed")).toBe("Device heartbeat missed")
    expect(humanizeEventType("policy.bundle.pushed")).toBe("Policy bundle pushed")
  })
  it("has a fallback for missing types", () => {
    expect(humanizeEventType(null)).toBe("Unknown event")
    expect(humanizeEventType("")).toBe("Unknown event")
  })
})

describe("humanizeRole", () => {
  it.each([
    ["WorkspaceOwner", "Owner"],
    ["WorkspaceAdmin", "Admin"],
    ["ProjectAdmin", "Project admin"],
    ["Viewer", "Viewer"],
    ["viewer", "Viewer"],
    ["Operator", "Operator"],
    ["superadmin", "Platform super-admin"],
    ["platform_read", "Platform super-admin"],
    ["owner", "Owner"],
  ])("%s → %s", (raw, label) => {
    expect(humanizeRole(raw)).toBe(label)
  })
  it("sentence-cases unknown roles and handles missing ones", () => {
    expect(humanizeRole("BillingManager")).toBe("Billing manager")
    expect(humanizeRole(null)).toBe("No role")
  })
})

describe("humanizeAddonKey", () => {
  it("title-cases the last segment without a catalog", () => {
    expect(humanizeAddonKey("addon.enforcement.endpoint-shield")).toBe("Endpoint Shield")
    expect(humanizeAddonKey("addon.observability.pii_masking")).toBe("PII Masking")
    expect(humanizeAddonKey("mcp-gateway")).toBe("MCP Gateway")
  })
  it("prefers the catalog display name (array form)", () => {
    const catalog = [
      { id: "addon.enforcement.endpoint-shield", name: "Endpoint protection" },
      { id: "addon.other", name: null },
    ]
    expect(humanizeAddonKey("addon.enforcement.endpoint-shield", catalog)).toBe("Endpoint protection")
    // Entry without a name falls back to title-casing.
    expect(humanizeAddonKey("addon.other", catalog)).toBe("Other")
    // Key not in the catalog falls back to title-casing.
    expect(humanizeAddonKey("addon.x.cloud-dlp", catalog)).toBe("Cloud DLP")
  })
  it("prefers the catalog display name (record form)", () => {
    expect(humanizeAddonKey("addon.a.b", { "addon.a.b": "Bee" })).toBe("Bee")
  })
  it("has a fallback for missing keys", () => {
    expect(humanizeAddonKey(undefined)).toBe("Unknown add-on")
  })
})

describe("humanizeAction", () => {
  it("describes shell tool patterns", () => {
    expect(humanizeAction("tool:Bash:*")).toBe("Any command (via Bash)")
    expect(humanizeAction("tool:Bash")).toBe("Any command (via Bash)")
    expect(humanizeAction("tool:Bash:git")).toBe("git (via Bash)")
    expect(humanizeAction("tool:Bash:git *")).toBe("git (via Bash)")
    expect(humanizeAction("tool:Bash:git:*")).toBe("git (via Bash)")
  })
  it("describes non-shell tool patterns", () => {
    expect(humanizeAction("tool:Read:*")).toBe("Any use of Read")
    expect(humanizeAction("tool:WebFetch:example.com")).toBe("example.com (via WebFetch)")
  })
  it("maps known dotted actions", () => {
    expect(humanizeAction("http.get")).toBe("Read a web page")
    expect(humanizeAction("HTTP.GET")).toBe("Read a web page")
    expect(humanizeAction("mcp.tool.call")).toBe("Call an MCP tool")
  })
  it("sentence-cases anything else", () => {
    expect(humanizeAction("vault.secret.read")).toBe("Vault secret read")
    expect(humanizeAction("")).toBe("Unknown action")
  })
})

describe("humanizeIdentifier", () => {
  it("strips device: and sdk: prefixes", () => {
    expect(humanizeIdentifier("device:laptop-7")).toBe("laptop-7")
    expect(humanizeIdentifier("sdk:billing-bot")).toBe("billing-bot")
    expect(humanizeIdentifier("SDK:billing-bot")).toBe("billing-bot")
  })
  it("leaves other identifiers alone", () => {
    expect(humanizeIdentifier("agent:x")).toBe("agent:x")
    expect(humanizeIdentifier("1a3032ba-85c1")).toBe("1a3032ba-85c1")
    expect(humanizeIdentifier(null)).toBe("")
  })
})

describe("formatLastSeen", () => {
  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date("2026-11-12T12:00:00Z"))
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it("returns Never when there is no usable timestamp", () => {
    expect(formatLastSeen(null)).toBe("Never")
    expect(formatLastSeen(undefined)).toBe("Never")
    expect(formatLastSeen("")).toBe("Never")
    expect(formatLastSeen("not a date")).toBe("Never")
    expect(formatLastSeen("1970-01-01T00:00:00Z")).toBe("Never")
    expect(formatLastSeen(0)).toBe("Never")
  })
  it("returns relative time otherwise", () => {
    expect(formatLastSeen("2026-11-12T11:59:50Z")).toBe("just now")
    expect(formatLastSeen("2026-11-12T11:56:00Z")).toBe("4 min ago")
    expect(formatLastSeen(new Date("2026-11-12T09:00:00Z"))).toBe("3 hr ago")
    expect(formatLastSeen("2026-11-11T10:00:00Z")).toBe("yesterday")
  })
})

describe("entity icons", () => {
  it("maps §3f concepts to one icon each", () => {
    expect(ENTITY_ICONS.agent).toBe(Bot)
    expect(ENTITY_ICONS.device).toBe(Laptop)
    expect(ENTITY_ICONS.mcp_server).toBe(Server)
    expect(PLANE_ICONS.sdk).toBe(Code2)
    expect(PLANE_ICONS.shell).toBe(TerminalSquare)
  })
  it("iconFor normalises plurals and casing, and falls back", () => {
    expect(iconFor("agents")).toBe(Bot)
    expect(iconFor("Agent")).toBe(Bot)
    expect(iconFor("mcpServer")).toBe(Server)
    expect(iconFor("mcp-servers")).toBe(Server)
    expect(iconFor("projects")).toBe(FolderKanban)
    expect(iconFor("sdk")).toBe(Code2)
    expect(iconFor("nonsense")).toBe(Box)
    expect(iconFor(null)).toBe(Box)
  })
})
