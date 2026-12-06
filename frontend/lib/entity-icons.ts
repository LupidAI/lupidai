/**
 * One icon per concept (UX plan §3f).
 *
 * Every surface that shows an entity glyph — sidebar, page headers,
 * EntityLink, command palette, crumbs — reads from this map so the same
 * concept never gets two different icons and two concepts never share
 * one. Add a concept here rather than importing a lucide glyph ad hoc.
 *
 * Additions beyond the §3f list (closest glyph, recorded here):
 *   - `project` → FolderKanban (not listed in §3f)
 *   - `unknown` → Box (fallback for unmapped kinds)
 *   - `group` → Group, not Users (Users read as a twin of Team's UsersRound)
 */

import {
  Activity,
  Archive,
  Ban,
  BellOff,
  Bot,
  Box,
  Boxes,
  Building2,
  ClipboardCheck,
  Code2,
  FileKey,
  Fingerprint,
  FolderKanban,
  Gauge,
  Ghost,
  GitPullRequest,
  Group,
  Hand,
  House,
  IdCard,
  KeyRound,
  Landmark,
  Laptop,
  ListChecks,
  Lock,
  MessagesSquare,
  Plug,
  Puzzle,
  Radar,
  Receipt,
  Scale,
  Server,
  Settings,
  ShieldCheck,
  ShieldUser,
  Siren,
  Sparkles,
  Tags,
  TerminalSquare,
  ToggleRight,
  User,
  UsersRound,
  type LucideIcon,
} from "lucide-react"

export const ENTITY_ICONS = {
  home: House,
  agent: Bot,
  device: Laptop,
  fleet: Boxes,
  activity: Activity,
  event: Activity,
  alert: Siren,
  alert_rule: ListChecks,
  suppression: BellOff,
  approval: Hand,
  revision: GitPullRequest,
  change_review: GitPullRequest,
  policy: Scale,
  capability: ToggleRight,
  credential: Lock,
  vault: Lock,
  api_key: KeyRound,
  audit_key: FileKey,
  security_key: Fingerprint,
  mcp: Plug,
  mcp_server: Server,
  addon: Puzzle,
  member: UsersRound,
  people: UsersRound,
  user: User,
  end_user: User,
  // Not Users: that glyph is too close to `people` (Team) in the rail.
  group: Group,
  access: ShieldUser,
  posture: Gauge,
  shadow: Radar,
  orphan: Ghost,
  workspace: Building2,
  project: FolderKanban,
  tenant: Landmark,
  settings: Settings,
  session: MessagesSquare,
  compliance: ClipboardCheck,
  billing: Receipt,
  retention: Archive,
  classification: Tags,
  prompt_blocklist: Ban,
  governance: ShieldCheck,
  unknown: Box,
} as const satisfies Record<string, LucideIcon>

export type EntityKind = keyof typeof ENTITY_ICONS

export const PLANE_ICONS = {
  sdk: Code2,
  endpoint: Laptop,
  infra: Server,
  llm: Sparkles,
  shell: TerminalSquare,
  identity: IdCard,
  policy_decision: Scale,
} as const satisfies Record<string, LucideIcon>

export type PlaneKind = keyof typeof PLANE_ICONS

function normalizeKind(kind: string): string {
  return kind
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[\s.-]+/g, "_")
    .toLowerCase()
}

const PLURAL_ALIASES: Record<string, string> = {
  agents: "agent",
  devices: "device",
  fleets: "fleet",
  events: "event",
  alerts: "alert",
  alert_rules: "alert_rule",
  approvals: "approval",
  revisions: "revision",
  change_reviews: "change_review",
  policies: "policy",
  capabilities: "capability",
  credentials: "credential",
  api_keys: "api_key",
  audit_keys: "audit_key",
  security_keys: "security_key",
  mcp_servers: "mcp_server",
  addons: "addon",
  add_ons: "addon",
  add_on: "addon",
  members: "member",
  users: "user",
  end_users: "end_user",
  groups: "group",
  orphans: "orphan",
  workspaces: "workspace",
  projects: "project",
  tenants: "tenant",
  sessions: "session",
  classifications: "classification",
}

/**
 * Icon for an entity or plane kind. Accepts the canonical keys plus
 * plurals, camelCase, kebab-case and dotted forms (`"mcpServer"`,
 * `"mcp-servers"`, `"api.keys"`). Unknown kinds fall back to `Box`.
 */
export function iconFor(kind: string | null | undefined): LucideIcon {
  if (!kind) return ENTITY_ICONS.unknown
  const k = normalizeKind(kind)
  const canonical = PLURAL_ALIASES[k] ?? k
  if (canonical in ENTITY_ICONS) return ENTITY_ICONS[canonical as EntityKind]
  if (canonical in PLANE_ICONS) return PLANE_ICONS[canonical as PlaneKind]
  return ENTITY_ICONS.unknown
}
