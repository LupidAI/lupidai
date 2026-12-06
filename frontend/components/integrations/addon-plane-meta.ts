/**
 * Honest copy-paste config metadata for the enforcement-plane add-ons.
 *
 * INTEG-C1: this module no longer decides enforcement *posture* — that is
 * now a first-class backend field (`enforcement_status` on every catalog
 * entry: Enforced | PlaneLevel | Planned). The marketplace card derives its
 * honest enforcement badge from the backend value, NOT from a hardcoded
 * allowlist here. The old `enforcing: boolean` overclaim (which falsely
 * implied the per-project toggle of forward-proxy / mcp-gateway flipped the
 * plane) and the `isPreviewAddon` hidden allowlist have been removed.
 *
 * What remains here is purely presentational: the real, copy-pasteable
 * config block the IntegrationAddDrawer shows for the add-ons that have a
 * concrete wiring recipe (base URLs, env vars, manifest blocks). Add-ons
 * without `configLines` simply have no recipe to show.
 *
 *   - `addon.enforcement.forward-proxy` → PDP reverse-proxy (R22),
 *     base-URL routing only (NOT an HTTPS_PROXY CONNECT mode — that is
 *     unbuilt; do not claim it). Configured at the deployment plane.
 *   - `addon.enforcement.mcp-gateway`   → the agentum-mcp gateway (port
 *     7072). Configured at the deployment plane.
 *   - `addon.policy.pii-advanced`       → forces masked prompt capture (R40)
 *     + requires a `pii:` manifest block.
 *
 * Endpoint-plane add-ons (`endpoint-shield`, `endpoint-ebpf`) are out of
 * this surface's scope — they have their own device-onboarding flow.
 */

export interface PlaneConfigLine {
  /** Environment variable / setting name shown in the copy block. */
  key: string
  /** Example value. */
  value: string
  /** One-line explanation rendered under the row. */
  note?: string
}

export interface AddonPlaneMeta {
  /** Heading for the real-config block in the drawer. */
  configTitle?: string
  /** Prose shown above the copy block. */
  configBlurb?: string
  /** The env/setting lines rendered as a monospace copy block. */
  configLines?: PlaneConfigLine[]
  /**
   * Optional in-app link (and label) the operator should follow to finish
   * wiring — e.g. the PII manifest editor.
   */
  link?: { label: string; href: string }
}

/**
 * Lookup table keyed by catalog addon id. Absent ids fall back to `null`
 * (no special plane treatment — render the generic config form).
 */
const PLANE_META: Record<string, AddonPlaneMeta> = {
  "addon.enforcement.forward-proxy": {
    configTitle: "Local enforcement via the PDP proxy (R22)",
    configBlurb:
      "Route the agent's LLM traffic through the local PDP reverse-proxy. " +
      "Per-provider base-URL routing — set the provider's base URL to the " +
      "PDP proxy endpoint. (This add-on does NOT enable an HTTPS_PROXY " +
      "CONNECT mode; only base-URL routing is built today.)",
    configLines: [
      {
        key: "PDP_PROXY_LISTEN",
        value: "127.0.0.1:7081",
        note: "The PDP reverse-proxy listens here (loopback only).",
      },
      {
        key: "DEEPSEEK_PROXY_URL",
        value: "http://127.0.0.1:7081/proxy/deepseek/v1",
        note: "Per-provider base-URL pattern: /proxy/<provider>/v1.",
      },
      {
        key: "AGENTUM_AUDIT_API_KEY",
        value: "<agent-scoped api key>",
        note: "Required — the proxy authenticates audit writes with it.",
      },
    ],
  },
  "addon.enforcement.mcp-gateway": {
    configTitle: "Standalone MCP gateway (agentum-mcp, port 7072)",
    configBlurb:
      "Point the agent's MCP client at the Lupid MCP gateway so tool calls " +
      "are governed before reaching the upstream MCP server.",
    configLines: [
      {
        key: "MCP_GATEWAY_URL",
        value: "http://127.0.0.1:7072",
        note: "The agentum-mcp identity gateway endpoint.",
      },
      {
        key: "AGENTUM_AUDIT_API_KEY",
        value: "<agent-scoped api key>",
        note: "Required — authenticates the agent to the gateway.",
      },
    ],
  },
  "addon.policy.pii-advanced": {
    configTitle: "Advanced PII Masking",
    configBlurb:
      "Enabling this forces masked prompt capture (the audit pipeline stores " +
      "masked prompts, R40) and requires a `pii:` block in the agent manifest " +
      "to declare which field patterns to mask.",
    configLines: [
      {
        key: "pii:",
        value: "(agent manifest block)",
        note: "Declare field patterns in the project's manifest / Policies tab.",
      },
    ],
  },
}

/**
 * Look up the copy-paste config recipe for an add-on. Returns `null` when
 * the add-on has no concrete wiring recipe on this surface (the drawer
 * simply renders no plane-config block). Enforcement posture is NOT derived
 * here — see `enforcement_status` on the catalog entry.
 */
export function getAddonPlaneMeta(addonId: string): AddonPlaneMeta | null {
  return PLANE_META[addonId] ?? null
}
