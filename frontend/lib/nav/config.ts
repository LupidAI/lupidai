/**
 * The one navigation config (UX plan §2 Principle 5, §3b–3d, W2-T1).
 *
 * Every nav destination in the console is declared here, once. The sidebar,
 * the sub-tab row, the command palette, the G-chords, the crumbs, the tenant
 * settings sub-nav and the badges all read these lists through
 * `lib/nav/resolve.ts`. Do not hand-write another nav list in a component:
 * add the destination here and let the renderers pick it up.
 *
 * RBAC `action` / add-on `requiresAddon` / `minRole` / `allowedKinds` values
 * are copied from the pre-W2 PROJECT_TABS, WORKSPACE_TABS, TENANT_TABS and
 * the LupiShell MODULES list (they mirror each destination's backend route
 * gate, so an operator never sees a link whose data fetch 403s).
 *
 * Parents with `children` carry no RBAC action of their own: they are shown
 * when at least one child is, and link to the first child that is. Kind and
 * add-on gates on a parent apply to every child.
 *
 * Every route under `app/(dashboard)/` must be reachable from this config or
 * be listed (with a reason) in the allowlist of
 * `lib/nav/__tests__/route-coverage.test.ts`.
 */

import {
  HeartPulse,
  History,
  Keyboard,
  LayoutList,
  LogOut,
  Send,
  SunMoon,
  Type,
} from "lucide-react"

import { ENTITY_ICONS, PLANE_ICONS } from "@/lib/entity-icons"

import type {
  AccountMenuEntry,
  NavHrefCtx,
  NavSection,
  TaskAction,
} from "./types"

// ── href builders ─────────────────────────────────────────────────────────

/** `/workspaces/:ws` + `path`. */
const ws =
  (path = "") =>
  (c: NavHrefCtx): string =>
    `/workspaces/${c.ws}${path}`

/** `/workspaces/:ws/projects/:p` + `path`. */
const proj =
  (path = "") =>
  (c: NavHrefCtx): string =>
    `/workspaces/${c.ws}/projects/${c.p}${path}`

/** A fixed absolute path (tenant plane). */
const abs = (path: string) => (): string => path

/** Match-pattern prefixes (see `NavItem.match`). */
const WS_BASE = "/workspaces/:ws"
const PROJ_BASE = "/workspaces/:ws/projects/:p"

// ── Add-on display names (used in "Turn on the <name> add-on") ────────────

/**
 * Short, glossary-compliant names for the add-ons the nav gates on. The
 * backend catalog names ("Core Audit Log", "Human-in-the-Loop Gates") use
 * terms §4 keeps out of the UI.
 */
export const NAV_ADDON_LABELS: Readonly<Record<string, string>> = {
  "addon.audit.core": "Activity log",
  "addon.detection.alerts": "Alerts",
  "addon.policy.hitl": "Approvals",
}

// ── Workspace scope (§3b) ─────────────────────────────────────────────────

export const WORKSPACE_NAV: ReadonlyArray<NavSection> = [
  {
    id: "main",
    items: [
      {
        id: "home",
        label: "Home",
        icon: ENTITY_ICONS.home,
        href: ws(),
        exact: true,
        // "Posture details" is linked from Home and has no nav entry of its own.
        match: [`${WS_BASE}/posture`],
        action: "WorkspaceRead",
        chord: "h",
        keywords: ["overview", "posture", "dashboard"],
        legacyTestId: "workspace-tab-overview",
      },
      {
        id: "agents",
        label: "Agents",
        icon: ENTITY_ICONS.agent,
        href: ws("/agents"),
        action: "WorkspaceRead",
        chord: "a",
        keywords: ["inventory", "devices", "sdk"],
      },
      {
        id: "activity",
        label: "Activity",
        icon: ENTITY_ICONS.activity,
        href: ws("/audit"),
        action: "WorkspaceAuditRead",
        chord: "l",
        keywords: ["events", "audit", "log"],
        legacyTestId: "workspace-tab-audit",
      },
      {
        id: "alerts",
        label: "Alerts",
        icon: ENTITY_ICONS.alert,
        href: ws("/alerts"),
        action: "WorkspaceAlertsView",
        badgeKey: "alerts",
        chord: "n",
        keywords: ["firings", "incidents", "threats"],
      },
      {
        id: "approvals",
        label: "Approvals",
        icon: ENTITY_ICONS.approval,
        href: ws("/approvals"),
        action: "WorkspaceHitlView",
        badgeKey: "approvals",
        chord: "p",
        keywords: ["hitl", "pending", "change reviews", "sign-off"],
        legacyTestId: "workspace-tab-approvals",
      },
      {
        id: "shadow",
        label: "Shadow & drift",
        icon: ENTITY_ICONS.shadow,
        href: ws("/drift-review"),
        badgeKey: "drift",
        keywords: ["drift", "orphans", "shadow agents"],
        legacyTestId: "workspace-tab-drift",
        children: [
          {
            id: "drift",
            label: "Drift",
            icon: ENTITY_ICONS.shadow,
            href: ws("/drift-review"),
            // Reading observed-vs-declared drift is an audit read.
            action: "WorkspaceAuditRead",
          },
          {
            id: "orphans",
            label: "Orphaned agents",
            icon: ENTITY_ICONS.orphan,
            href: ws("/orphans"),
            action: "WorkspaceRead",
            legacyTestId: "workspace-tab-orphans",
          },
        ],
      },
    ],
  },
  {
    id: "projects",
    label: "Projects",
    // The sidebar lists the workspace's projects here (each enters project scope).
    dynamic: "projects",
    items: [
      {
        id: "new-project",
        label: "New project",
        icon: ENTITY_ICONS.project,
        href: ws("/projects/new"),
        action: "WorkspaceProjectCreate",
        keywords: ["create project", "add agent"],
      },
    ],
  },
  {
    id: "admin",
    label: "Admin",
    items: [
      {
        id: "people",
        label: "People & access",
        icon: ENTITY_ICONS.people,
        href: ws("/members"),
        keywords: ["members", "access", "invite", "roles"],
        legacyTestId: "workspace-tab-members",
        children: [
          {
            id: "members",
            label: "Members",
            icon: ENTITY_ICONS.member,
            href: ws("/members"),
            action: "WorkspaceRead",
          },
          {
            id: "access",
            label: "Access provenance",
            icon: ENTITY_ICONS.access,
            href: ws("/access"),
            action: "WorkspaceAccessRead",
            legacyTestId: "workspace-tab-access",
          },
        ],
      },
      {
        id: "addons",
        label: "Add-ons",
        icon: ENTITY_ICONS.addon,
        href: ws("/addons"),
        action: "WorkspaceRead",
        keywords: ["integrations", "marketplace"],
      },
      {
        id: "settings",
        label: "Settings",
        icon: ENTITY_ICONS.settings,
        href: ws("/settings"),
        action: "WorkspaceSettingsWrite",
        legacyTestId: "workspace-tab-settings",
      },
    ],
  },
]

// ── Project scope (§3c) ───────────────────────────────────────────────────

export const PROJECT_NAV: ReadonlyArray<NavSection> = [
  {
    id: "overview",
    items: [
      {
        id: "overview",
        label: "Overview",
        icon: ENTITY_ICONS.home,
        href: proj(),
        exact: true,
        action: "ProjectRead",
        chord: "h",
        keywords: ["home", "dashboard"],
        legacyTestId: "project-tab-overview",
      },
    ],
  },
  {
    id: "monitor",
    label: "Monitor",
    items: [
      {
        id: "activity",
        label: "Activity",
        icon: ENTITY_ICONS.activity,
        href: proj("/audit"),
        requiresAddon: "addon.audit.core",
        chord: "l",
        keywords: ["events", "audit", "log"],
        legacyTestId: "project-tab-audit",
        children: [
          {
            id: "events",
            label: "Events",
            icon: ENTITY_ICONS.event,
            href: proj("/audit"),
            action: "ProjectAuditRead",
            // The audit explorer renders edge-to-edge.
            bleed: true,
          },
          {
            id: "sessions",
            label: "Sessions",
            icon: ENTITY_ICONS.session,
            href: proj("/sessions"),
            action: "ProjectSessionsRead",
            chord: "s",
            legacyTestId: "project-tab-sessions",
          },
          {
            id: "end-users",
            label: "End users",
            icon: ENTITY_ICONS.end_user,
            href: proj("/users"),
            action: "ProjectUsersRead",
            keywords: ["users", "customers"],
            legacyTestId: "project-tab-users",
          },
        ],
      },
      {
        id: "alerts",
        label: "Alerts",
        icon: ENTITY_ICONS.alert,
        href: proj("/alerts"),
        requiresAddon: "addon.detection.alerts",
        badgeKey: "alerts",
        chord: "n",
        keywords: ["firings", "detections", "threats"],
        legacyTestId: "project-tab-alerts",
        children: [
          {
            id: "alerts-list",
            label: "Alerts",
            icon: ENTITY_ICONS.alert,
            href: proj("/alerts"),
            action: "ProjectAlertsView",
          },
          {
            id: "alert-rules",
            label: "Alert rules",
            icon: ENTITY_ICONS.alert_rule,
            href: proj("/alert-rules"),
            action: "ProjectAlertsView",
            legacyTestId: "project-tab-alert-rules",
          },
          {
            id: "suppression",
            label: "Suppression",
            icon: ENTITY_ICONS.suppression,
            href: proj("/suppression-rules"),
            action: "ProjectAlertsView",
            keywords: ["mute", "silence"],
            legacyTestId: "project-tab-suppression",
          },
        ],
      },
    ],
  },
  {
    id: "govern",
    label: "Govern",
    items: [
      {
        id: "policies",
        label: "Policies",
        icon: ENTITY_ICONS.policy,
        href: proj("/policies"),
        badgeKey: "revisionsPending",
        chord: "y",
        keywords: ["cedar", "rules", "guardrails"],
        legacyTestId: "project-tab-policies",
        children: [
          {
            id: "policy",
            label: "Policies",
            icon: ENTITY_ICONS.policy,
            href: proj("/policies"),
            action: "ProjectPoliciesRead",
          },
          {
            id: "builder",
            label: "Guided builder",
            icon: ENTITY_ICONS.policy,
            href: proj("/policies/builder"),
            action: "ProjectPoliciesRead",
            keywords: ["templates", "new policy"],
            // The builder canvas renders edge-to-edge.
            bleed: true,
          },
          {
            id: "import",
            label: "Import",
            icon: ENTITY_ICONS.policy,
            href: proj("/policies/import"),
            action: "ProjectPoliciesRead",
            keywords: ["bulk", "upload"],
          },
          {
            id: "revisions",
            label: "Revisions",
            icon: ENTITY_ICONS.revision,
            href: proj("/revisions"),
            action: "ProjectRevisionRead",
            badgeKey: "revisionsPending",
            keywords: ["change reviews", "history", "rollback"],
            legacyTestId: "project-tab-revisions",
          },
          {
            id: "capabilities",
            label: "Capabilities",
            icon: ENTITY_ICONS.capability,
            href: proj("/capabilities"),
            action: "ProjectCapabilityRead",
            allowedKinds: ["agent", "infra"],
            keywords: ["toggles"],
          },
        ],
      },
      {
        id: "approvals",
        label: "Approvals",
        icon: ENTITY_ICONS.approval,
        href: proj("/hitl"),
        requiresAddon: "addon.policy.hitl",
        action: "ProjectHitlView",
        badgeKey: "approvals",
        chord: "p",
        keywords: ["hitl", "pending", "human review"],
        legacyTestId: "project-tab-hitl",
      },
    ],
  },
  {
    id: "assets",
    label: "Assets",
    items: [
      {
        id: "agent",
        label: "Agent",
        icon: ENTITY_ICONS.agent,
        href: proj("/agent"),
        action: "ProjectRead",
        allowedKinds: ["agent", "infra"],
        chord: "a",
        keywords: ["sdk", "customers", "tools"],
        legacyTestId: "project-tab-agent",
      },
      {
        id: "devices",
        label: "Devices",
        icon: ENTITY_ICONS.device,
        href: proj("/devices"),
        // Fleet detail lives under Devices (there is no fleets index page).
        match: [`${PROJ_BASE}/fleets`],
        action: "ProjectRead",
        allowedKinds: ["endpoint"],
        badgeKey: "silentDevices",
        chord: "a",
        keywords: ["endpoints", "laptops", "fleets", "enroll"],
        legacyTestId: "project-tab-devices",
      },
      {
        id: "credentials",
        label: "Credentials",
        icon: ENTITY_ICONS.credential,
        href: proj("/vault"),
        // Endpoint projects use launcher-minted and device credentials instead.
        allowedKinds: ["agent", "infra"],
        chord: "v",
        keywords: ["vault", "secrets", "api keys", "keys"],
        legacyTestId: "project-tab-vault",
        children: [
          {
            id: "vault",
            label: "Vault",
            icon: ENTITY_ICONS.vault,
            href: proj("/vault"),
            action: "ProjectVaultRead",
          },
          {
            id: "api-keys",
            label: "API keys",
            icon: ENTITY_ICONS.api_key,
            href: proj("/api-keys"),
            action: "ProjectKeyManage",
            legacyTestId: "project-tab-api-keys",
          },
        ],
      },
      {
        id: "mcp",
        label: "MCP",
        icon: ENTITY_ICONS.mcp,
        href: proj("/mcp"),
        chord: "m",
        keywords: ["tools", "servers", "model context protocol"],
        legacyTestId: "project-tab-mcp",
        children: [
          {
            id: "tool-calls",
            label: "Tool calls",
            icon: ENTITY_ICONS.mcp,
            href: proj("/mcp"),
            action: "ProjectSessionsRead",
          },
          {
            id: "servers",
            label: "Servers",
            icon: ENTITY_ICONS.mcp_server,
            href: proj("/mcp-servers"),
            action: "ProjectRead",
            keywords: ["register server", "import servers"],
            legacyTestId: "project-tab-mcp-servers",
          },
        ],
      },
    ],
  },
  {
    id: "admin",
    label: "Admin",
    items: [
      {
        id: "addons",
        label: "Add-ons",
        icon: ENTITY_ICONS.addon,
        href: proj("/integrations"),
        action: "ProjectAddonConfigure",
        keywords: ["integrations", "marketplace"],
        legacyTestId: "project-tab-integrations",
      },
      {
        id: "people",
        label: "People & access",
        icon: ENTITY_ICONS.people,
        href: proj("/members"),
        keywords: ["members", "access", "invite", "roles"],
        legacyTestId: "project-tab-members",
        children: [
          {
            id: "members",
            label: "Members",
            icon: ENTITY_ICONS.member,
            href: proj("/members"),
            action: "ProjectRead",
          },
          {
            id: "access",
            label: "Access provenance",
            icon: ENTITY_ICONS.access,
            href: proj("/access"),
            action: "ProjectAccessRead",
            legacyTestId: "project-tab-access",
          },
        ],
      },
      {
        id: "settings",
        label: "Settings",
        icon: ENTITY_ICONS.settings,
        href: proj("/settings"),
        legacyTestId: "project-tab-settings",
        children: [
          {
            id: "general",
            label: "General",
            icon: ENTITY_ICONS.settings,
            href: proj("/settings"),
            action: "ProjectSettingsWrite",
          },
          {
            id: "push-access",
            label: "CI push access",
            icon: ENTITY_ICONS.api_key,
            href: proj("/settings/push-principals"),
            action: "ProjectSettingsWrite",
            keywords: ["push principals", "ci", "revisions push"],
          },
        ],
      },
    ],
  },
]

// ── Tenant scope (§3d) ────────────────────────────────────────────────────

// Flight recorder, SIEM, the access-change Audit log and the tenant
// workspace index use plain lucide glyphs until `lib/entity-icons.ts` (W1)
// gains concepts for them; each glyph is unused by ENTITY_ICONS/PLANE_ICONS.

export const TENANT_NAV: ReadonlyArray<NavSection> = [
  {
    id: "tenant",
    items: [
      {
        id: "overview",
        label: "Overview",
        // Scope root, like project Overview (Landmark is the shell's Tenant admin).
        icon: ENTITY_ICONS.home,
        href: abs("/tenant"),
        exact: true,
        legacyTestId: "tenant-tab-overview",
      },
      {
        // Not `workspaces`: SHELL_NAV's Workspaces picker renders beside this
        // list on /tenant/*, so ids, labels and glyphs must differ.
        id: "tenant-workspaces",
        label: "All workspaces",
        // The tenant-wide workspace index, not one workspace (that is Building2).
        icon: LayoutList,
        href: abs("/tenant/workspaces"),
        keywords: ["workspaces", "every workspace", "workspace list"],
      },
      {
        id: "team",
        label: "Team",
        icon: ENTITY_ICONS.people,
        href: abs("/tenant/operators"),
        minRole: "admin",
        chord: "u",
        keywords: ["operators", "members", "invite", "audit log"],
        legacyTestId: "tenant-tab-operators",
        // No children: the Team page renders its own Members | Audit log
        // tabs, so a sub-tab strip here only duplicated "Members" (W6P-T4).
      },
      {
        id: "groups",
        label: "Groups",
        icon: ENTITY_ICONS.group,
        href: abs("/tenant/groups"),
        minRole: "admin",
        legacyTestId: "tenant-tab-groups",
      },
      {
        id: "activity",
        label: "Activity",
        icon: ENTITY_ICONS.activity,
        href: abs("/tenant/audit"),
        minRole: "superadmin",
        keywords: ["audit", "events", "cross-workspace"],
        legacyTestId: "tenant-tab-audit",
        // The access-change log narrows this same cross-workspace feed, so it
        // lives here rather than as a Team sub-tab (W6P-T4).
        children: [
          {
            id: "activity-all-events",
            label: "All events",
            icon: ENTITY_ICONS.activity,
            href: abs("/tenant/audit"),
            exact: true,
            minRole: "superadmin",
          },
          {
            id: "activity-access-changes",
            label: "Access changes",
            // Access-change history; Activity's glyph belongs to the event feed.
            icon: History,
            href: abs("/tenant/audit/changes"),
            // Same gate as the cross-workspace audit feed it narrows.
            minRole: "superadmin",
            keywords: ["access changes", "who changed access", "audit log"],
          },
        ],
      },
      {
        id: "compliance",
        label: "Compliance",
        icon: ENTITY_ICONS.compliance,
        href: abs("/tenant/compliance"),
        chord: "c",
        keywords: ["soc 2", "hipaa", "breach investigation"],
        legacyTestId: "tenant-tab-compliance",
      },
      {
        id: "billing",
        // Matches the page title; plan limits are Settings › Plan & usage.
        label: "Billing",
        icon: ENTITY_ICONS.billing,
        href: abs("/tenant/billing"),
        minRole: "admin",
        keywords: ["invoice", "usage", "plan"],
        legacyTestId: "tenant-tab-billing",
      },
      {
        id: "settings",
        label: "Settings",
        icon: ENTITY_ICONS.settings,
        href: abs("/tenant/settings"),
        // The settings layout's left sub-nav (SETTINGS_NAV) covers both trees.
        match: ["/tenant/settings", "/tenant/platform"],
        keywords: ["guardrails", "security", "platform"],
      },
      {
        id: "flight-recorder",
        label: "Flight recorder",
        // Pipeline health (DLQ, integrity), not the event feed itself.
        icon: HeartPulse,
        href: abs("/tenant/flight-recorder"),
        minRole: "superadmin",
        keywords: ["pipeline", "dlq", "integrity"],
        legacyTestId: "tenant-tab-flight-recorder",
      },
    ],
  },
]

// ── Tenant settings sub-nav (§3d "Settings") ──────────────────────────────

export const SETTINGS_NAV: ReadonlyArray<NavSection> = [
  {
    id: "guardrails",
    label: "Guardrails",
    items: [
      { id: "governance", label: "Governance", icon: ENTITY_ICONS.governance, href: abs("/tenant/settings/governance"), minRole: "admin", keywords: ["two-person approval", "mcp fence"] },
      { id: "prompt-blocklist", label: "Prompt blocklist", icon: ENTITY_ICONS.prompt_blocklist, href: abs("/tenant/settings/prompt-blocklist"), minRole: "admin", keywords: ["prompt injection"] },
      { id: "classifications", label: "Data classification", icon: ENTITY_ICONS.classification, href: abs("/tenant/settings/classifications"), minRole: "admin", keywords: ["sensitivity", "labels"] },
      { id: "compliance-profile", label: "Compliance profile", icon: ENTITY_ICONS.compliance, href: abs("/tenant/settings/compliance"), minRole: "admin", keywords: ["soc 2", "hipaa", "pci", "gdpr"] },
      { id: "user-tiers", label: "End-user tiers", icon: ENTITY_ICONS.end_user, href: abs("/tenant/settings/user-tiers"), minRole: "admin" },
    ],
  },
  {
    id: "security",
    label: "Security",
    items: [
      { id: "api-keys", label: "API keys", icon: ENTITY_ICONS.api_key, href: abs("/tenant/settings/api-keys"), minRole: "admin", keywords: ["cli", "ci", "launcher"] },
      { id: "audit-keys", label: "Audit signing keys", icon: ENTITY_ICONS.audit_key, href: abs("/tenant/settings/audit-keys"), minRole: "admin", keywords: ["rotate audit key"] },
      // Per-operator authenticators: any signed-in approver can enroll their own.
      { id: "security-keys", label: "Security keys", icon: ENTITY_ICONS.security_key, href: abs("/tenant/settings/security-keys"), keywords: ["passkey", "webauthn"] },
      { id: "retention", label: "Retention", icon: ENTITY_ICONS.retention, href: abs("/tenant/settings/retention"), minRole: "admin", keywords: ["audit retention", "purge"] },
    ],
  },
  {
    id: "plan",
    label: "Plan",
    items: [
      { id: "plan", label: "Plan & usage", icon: ENTITY_ICONS.billing, href: abs("/tenant/settings/plan"), minRole: "admin", keywords: ["tier", "limits"] },
    ],
  },
  {
    id: "platform",
    label: "Platform",
    items: [
      { id: "identity-provider", label: "Identity provider", icon: PLANE_ICONS.identity, href: abs("/tenant/platform/identity-provider"), minRole: "superadmin", keywords: ["sso", "oidc"] },
      // Outbound event forwarding: its own glyph, not Activity's.
      { id: "siem", label: "SIEM", icon: Send, href: abs("/tenant/platform/siem"), minRole: "superadmin", keywords: ["forwarding", "splunk"] },
      // `/tenant/platform` itself redirects here.
      { id: "tenants", label: "Tenants", icon: ENTITY_ICONS.tenant, href: abs("/tenant/platform/tenants"), match: ["/tenant/platform"], minRole: "superadmin", keywords: ["tenant management"] },
    ],
  },
]

// ── Sidebar bottom group (§3a) ────────────────────────────────────────────

/**
 * The workspace picker as a "show me the list" destination. The bare
 * `/workspaces` forwards an operator with exactly one workspace straight
 * into it (W3-T2); `?pick=1` keeps the picker on screen. Every
 * "Workspaces" / "Switch workspace" / "Browse all workspaces" link uses
 * this; post-login landings keep the bare path so they still forward.
 */
export const WORKSPACE_PICKER_HREF = "/workspaces?pick=1"

export const SHELL_NAV: ReadonlyArray<NavSection> = [
  {
    id: "shell",
    items: [
      {
        id: "workspaces",
        label: "Workspaces",
        icon: ENTITY_ICONS.workspace,
        // `?pick=1` keeps the picker on screen for a single-workspace
        // operator (the bare page forwards straight into their workspace).
        // Active matching ignores the query, so `/workspaces` still lights it.
        href: abs(WORKSPACE_PICKER_HREF),
        // `/workspaces/new` is the create-workspace page of the picker.
        match: ["/workspaces/new"],
        exact: true,
        keywords: ["switch workspace", "picker"],
      },
      {
        id: "tenant-admin",
        label: "Tenant admin",
        icon: ENTITY_ICONS.tenant,
        href: abs("/tenant"),
        match: ["/tenant"],
        minRole: "admin",
        keywords: ["tenant", "organisation", "organization"],
      },
    ],
  },
]

// ── Account menu (W2-T3) ──────────────────────────────────────────────────

export const ACCOUNT_NAV: ReadonlyArray<AccountMenuEntry> = [
  // Account commands are not entity concepts, so they use plain lucide glyphs.
  { id: "theme", label: "Theme", icon: SunMoon, command: "theme" },
  { id: "comfort-mode", label: "Comfort mode", icon: Type, command: "comfortMode" },
  { id: "security-keys", label: "Security keys", icon: ENTITY_ICONS.security_key, href: "/tenant/settings/security-keys" },
  { id: "shortcuts", label: "Keyboard shortcuts", icon: Keyboard, command: "shortcuts" },
  { id: "sign-out", label: "Sign out", icon: LogOut, command: "signOut" },
]

// ── Task verbs for the command palette (W2-T6) ────────────────────────────

export const TASK_ACTIONS: ReadonlyArray<TaskAction> = [
  {
    id: "new-policy",
    label: "New policy",
    icon: ENTITY_ICONS.policy,
    scope: "project",
    href: proj("/policies/builder"),
    action: "ProjectPoliciesWrite",
    keywords: ["create policy", "guided builder", "rule"],
  },
  {
    id: "enroll-device",
    label: "Enroll device",
    icon: ENTITY_ICONS.device,
    scope: "project",
    href: proj("/devices?enroll=1"),
    action: "ProjectDevicesWrite",
    allowedKinds: ["endpoint"],
    keywords: ["add laptop", "install"],
  },
  {
    id: "invite-project-member",
    label: "Invite member",
    icon: ENTITY_ICONS.member,
    scope: "project",
    href: proj("/members"),
    action: "ProjectMemberInvite",
    keywords: ["add person", "share"],
  },
  {
    id: "invite-workspace-member",
    label: "Invite member",
    icon: ENTITY_ICONS.member,
    scope: "workspace",
    href: ws("/members"),
    action: "WorkspaceMemberInvite",
    keywords: ["add person", "share"],
  },
  {
    id: "review-project-approvals",
    label: "Review approvals",
    icon: ENTITY_ICONS.approval,
    scope: "project",
    href: proj("/hitl"),
    action: "ProjectHitlView",
    requiresAddon: "addon.policy.hitl",
    keywords: ["pending", "hitl"],
  },
  {
    id: "review-workspace-approvals",
    label: "Review approvals",
    icon: ENTITY_ICONS.approval,
    scope: "workspace",
    href: ws("/approvals"),
    action: "WorkspaceHitlView",
    keywords: ["pending", "hitl"],
  },
  {
    id: "create-project",
    label: "Create project",
    icon: ENTITY_ICONS.project,
    scope: "workspace",
    href: ws("/projects/new"),
    action: "WorkspaceProjectCreate",
    keywords: ["new project", "add agent", "onboard"],
  },
  {
    id: "register-mcp-server",
    label: "Register MCP server",
    icon: ENTITY_ICONS.mcp_server,
    scope: "project",
    href: proj("/mcp-servers"),
    action: "ProjectRead",
    // MCP server CRUD is tenant-shared and gates on TenantSettingsWrite (admin+).
    minRole: "admin",
    keywords: ["add mcp", "tools"],
  },
]

/** The nav list for a scope. */
export const NAV_BY_SCOPE = {
  workspace: WORKSPACE_NAV,
  project: PROJECT_NAV,
  tenant: TENANT_NAV,
  settings: SETTINGS_NAV,
  shell: SHELL_NAV,
} as const
