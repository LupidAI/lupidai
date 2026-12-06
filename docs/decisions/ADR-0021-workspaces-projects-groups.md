# ADR-0021: Workspaces, Projects, and Groups

**Status:** Accepted (2026-05-25)
**Deciders:** Backend (Rust) + Frontend, Workspaces/Projects/Groups working group
**Supersedes:** none
**Amends:** none (this ADR is the umbrella record for the workspaces/projects/groups design)
**Related (narrow follow-on ADRs that sit UNDER this one — referenced, not superseded):** [ADR-0018](ADR-0018-workspace-soft-delete-project-filter.md) (soft-delete cascades via `projects.deleted_at`, not `agents.status`), [ADR-0019](ADR-0019-addon-version-increment-protocol.md) (add-on version-increment protocol), [ADR-0020](ADR-0020-pgpool-migration.md) (native `PgPool` for UUID/BOOL/TIMESTAMPTZ binds the shared `AnyPool` can't decode)

---

## Context

Lupid's identity model was flat: `Tenant → Agent`. For B2B SaaS deployments serving multiple internal teams (Customer Support, IT, Compliance) and multiple agent types, the flat model forces operators to mix concerns in one global view — there is no business-unit container, no per-team RBAC, and no per-team modular feature toggling.

The empirical archetypes work and the first design-partner pilot crystallized the need for a hierarchical organizational layer below `Tenant` and above `Agent`, plus a modular add-on registry so individual teams/agents opt into features (alerts, sinks, PII masking, endpoint enforcement, etc.). The master design (`WORKSPACES_PROJECTS_GROUPS.md`) is the architectural source of truth; this ADR records the *decision* so the `docs/decisions/` series stays authoritative as the planning docs evolve.

## Decision

Introduce three new primitives under `Tenant` (master design §3):

1. **Workspace** — business-unit container. **Sovereign by default**: the creator becomes `WorkspaceOwner`; tenant-level admins do **not** auto-cascade into workspace contents unless the workspace opts in via `workspaces.cascade_tenant_admins = TRUE` (§6, §4.3 cascade table). Slack-Enterprise-Grid model.
2. **Project** — leaf container holding **exactly one agent (1:1, strict, immutable)** — applies uniformly to SDK-plane and endpoint-plane agents (§3.3). The project owns its agent's audit/alerts/sessions/policies/add-ons. Heroku-App / Vercel-Project analog.
3. **Group** — tenant-scoped member set, non-hierarchical. Groups are **not** workspace/project members; they receive role grants via `role_grants`, and the group's members inherit those grants (§5.6). AWS-IAM-Groups / Google-Groups model.

Plus an **add-on registry** — a Lupid-authored Rust const catalog (`crates/agentum-core/src/addons/catalog.rs`, gated through code review, §7.2). Add-ons toggle at tenant/workspace/project scope; effective state resolves **project ∪ workspace ∪ tenant ∪ catalog-default** per query (§7.2: `project_addon_state ELSE workspace_addon_state ELSE tenant_addon_state ELSE catalog.default_enabled`).

Two non-cascading role planes (workspace + project); the one auto-cascade is workspace → its projects. Tenant → workspace cascade is opt-in per workspace (the sovereignty rule above).

End-users (`AgentUser`) remain invisible to the workspace layer — workspaces/projects/groups are **operator-facing** console RBAC only.

**The Cedar PDP is unchanged.** `parents[]` in the Cedar entity graph stays empty for workspace/project (§ "non-goals": Cedar group-membership / `acl_sources` is a separate future feature). The console RBAC plane and the agent-governance plane share only `tenant_id`; workspace/project membership is NOT propagated into Cedar context, so agent runtime decisions don't know about workspaces and the hot path is unaffected.

## Alternatives considered

- **Cascading inheritance (GCP-style — tenant admins auto-access all workspaces).** Rejected for **workspace sovereignty** (master design §6, principle §1.4): workspaces represent business units that may want to keep tenant IT out. Recovered when needed via audited **break-glass** (§6.2, SuperAdmin-only; see WS-19).
- **"Team" as the leaf name.** Renamed to **Project** because "team" means a group-of-humans in every other tool; the leaf here is unambiguously a unit-of-work with one agent (Vercel Project / Heroku App / GitHub Repo).
- **Group as a direct workspace member.** Rejected (§5.6): groups are member-sets that receive role grants via `role_grants`; the grant recipients (members) inherit. Matches AWS IAM Groups / Google Groups.
- **Add-ons as operator-editable YAML at runtime.** Rejected (§7.2): code review is the right gate for adding/removing add-ons in v1 (Rust const catalog).
- **Per-workspace SIEM in v1.** Rejected: SIEM Phase 1 shipped tenant-scoped; workspace-scoped SIEM deferred to v1.5. Webhooks still move to workspace scope.
- **Multi-agent project.** Rejected (§3.3): per-agent module scoping is unambiguous with 1:1; multi-agent projects would force the module tabs to multiplex.

## Consequences

**Positive:**
- Clean per-project module scope (audit, alerts, sessions all bound to one agent).
- Sovereignty matches enterprise expectations (one business unit's workspace is not another admin's concern).
- Modular add-ons → predictable surface area; each customer enables only what they need; a new feature = a new catalog entry + a few wiring sites.
- Console RBAC is independent of agent governance — Cedar unchanged, no hot-path cost.

**Negative / costs:**
- Major UI refactor (the WS-22..30 + WS-FE-* phases); operators with bookmarks to legacy flat paths get 404s.
- A large ticket series (the `WS-01..34` backend/frontend tickets + the `WS-FE-*` refinement phases + `WS-AUTH-OWNER-ROLE-DROP`).
- `tenant_id` denormalization on `projects` (and elsewhere) for fast scope checks adds a little write-time complexity.

**Neutral / explicitly deferred to v1.5** (per `WORKSPACES_FRONTEND_REFINEMENT.md:11`, `:619`):
- **Tier enforcement** — the `tier_required` add-on field + tier-locked card state are *advisory* in v1 (UI surfaces it; the backend does not yet reject a tier-locked enable). Real enforcement is v1.5.
- **Fine-grained RBAC** — the v1 console uses a coarse single-role-per-session model (`coarseRoleActions`); the fine `/me/effective-actions` swap + the SSE bridge for role-grant changes are v1.5.

## How to apply / where it lives

- Data model + migrations 107–116: master design §4; `migrations/107_workspaces.sql` … `116_alerts_workspace_project.sql` (+ later `122..131`).
- RBAC middleware: `crates/agentum-api/src/middleware/scope_access.rs` (reads `role_grants`).
- Add-on catalog + resolver: `crates/agentum-core/src/addons/{catalog,resolver}.rs`.
- Routes: `crates/agentum-api/src/routes/{workspaces,projects,groups,addons,search}.rs`.
- Frontend: `frontend/app/(dashboard)/workspaces/[ws]/projects/[p]/*`, `/tenant/*`, `/integrations/*`.
- The narrow follow-on decisions are recorded in **ADR-0018/0019/0020** (referenced above) — this ADR does not restate them.

## References

- Industry models: Slack Enterprise Grid, AWS Organizations/IAM Groups, GitHub Enterprise, Heroku Apps, Vercel Projects, Google Groups.

