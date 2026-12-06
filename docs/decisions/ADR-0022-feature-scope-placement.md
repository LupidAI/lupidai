# ADR-0022: Feature scope-level placement (tenant / workspace / project) × agent-type

**Status:** Accepted (2026-06-10)
**Deciders:** product owner + backend
**Context:** Tenant > Workspace > Project (1 agent/project). `ProjectKind ∈ {Agent (web/SDK), Endpoint (device)}`; a future `ClusterAgent` kind is planned. RBAC = `role_grants` + `scope_access.rs::ROLE_ACTIONS`, enforced per route via `require_action` with a `ResourceRef` (Tenant/Workspace/Project), with workspace→tenant cascade.

## Decision — placement rules

**Default to PROJECT scope.** Anything that is about one agent's runtime behavior, its customers, its telemetry, or its change-control lives at the project level and is gated by a `Project*` action resolved against the project's `role_grants` (with workspace/tenant cascade). This is the safest default and the unit of ACL isolation.

**Promote to WORKSPACE scope** only for things that span the projects in a workspace: membership/role cascade, the workspace audit rollup, and add-on *defaults* that projects inherit.

**Promote to TENANT scope** only for things that are inherently shared across all workspaces: operators, groups, compliance, billing, the identity *schema* (dimension definitions), tenant-wide add-on defaults, and shared infrastructure registries (the upstream MCP server registry — multiple agents intentionally share one registered server).

**Cascade, don't duplicate.** Workspace/tenant settings cascade *down* (a tenant-disabled add-on silences all projects); a project may override where the model allows. Never expose the same writable state at two scopes with independent values.

## The map (as enforced today)

| Feature | Scope | Action | Agent-type |
|---|---|---|---|
| Capabilities (per-scope toggle) | **Project** | `ProjectScopesRead` (read) / `ProjectPoliciesWrite` (toggle) — *fixed in R53; previously tenant-only* | Agent |
| Customers, Sessions, Users, Audit, Alerts, Rules, Suppress, HITL | Project | `Project*Read`/`*View` | shared |
| Policies (Cedar per-agent) | Project | `ProjectPoliciesRead/Write` | shared |
| Revisions (change-control) | Project | `ProjectRevisionRead` + approver threshold | shared |
| Vault, Keys | Project | `ProjectVaultRead/Write`, key-mgmt | **Agent only** |
| Devices, MCP sessions/servers | Project tab | `ProjectRead` + `addon.enforcement.mcp-gateway` | **Endpoint only** |
| Integrations / Add-ons | **Project ∥ Workspace ∥ Tenant** (3-tier `*_addon_state`, `project→workspace→tenant→default` resolver) | `ProjectAddonEnable` / `WorkspaceAddonEnable` / `TenantSettingsWrite` | shared |
| Members / Access | Project + Workspace cascade | `ProjectMember*` / `ProjectAccessRead` (R54) | shared |
| Settings | Project | `ProjectSettingsWrite` | shared |
| Identity schema (dimension defs) | **Tenant** | role-gated | shared |
| Identity model threads/rules | Project (per-agent row) | operator | Agent |
| Operators, Groups, Compliance, Billing | **Tenant** | `Tenant*` | shared |

## Agent-type gating
`project-tab-strip.tsx` filters tabs by `ProjectKind` (`allowed_kinds`) BEFORE the add-on gate. Agent-only: agent config, capabilities, vault, keys. Endpoint-only: devices, mcp, mcp-servers. Everything else is shared. The kind is locked at first enrol (`kind_locked_at`).

## Forward-looking: ClusterAgent
When `ClusterAgent` lands it is a third `ProjectKind`, still **project-scoped** like the others (one cluster = one project + agent identity). It gets cluster-specific tabs gated by `allowed_kinds: [ClusterAgent]` (e.g. node/pod inventory, cluster-wide policy distribution) and reuses the same `Project*` ACL actions. No new scope *level* is introduced — the cluster is the project. Shared cluster infrastructure (e.g. a shared admission-controller registry) would sit at tenant scope, mirroring the MCP-server-registry precedent.

## Consequences
- Capability read+toggle is now project-ACL-gated (R53), closing the cross-project write hole.
- The add-on three-tier model is the canonical pattern for any future "inheritable setting" — reuse it rather than inventing per-feature cascade.
- New features must declare their scope level + `ResourceRef` + agent-type `allowed_kinds` up front; default to project unless the sharing rule above applies.
