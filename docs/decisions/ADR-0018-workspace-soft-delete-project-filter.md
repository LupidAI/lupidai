# ADR-0018: Workspace soft-delete cascades via `projects.deleted_at`, not `agents.status`

**Status:** Accepted (2026-05-21)
**Deciders:** Backend (Rust), Workspaces/Projects/Groups working group
**Supersedes:** none
**Amends:** the original workspaces/projects/groups design (project lifecycle, "Delete" bullet and the SoftDeleted state-machine note)
**Related:** WS-03 (`migrations/113_agents_attach_project.sql` — added `agents.project_id` FK), WS-07 (workspace CRUD + member routes — this ADR is part of WS-07's commit)
**Blocks:** WS-07b (sweep flat agent-reading queries to add the `projects.deleted_at IS NULL` filter)

---

## Context

The original master design says workspace/project soft-delete cascades the lifecycle change all the way down to the individual agent row:

> Original design: "Delete — soft delete + 30-day retention. Underlying agent record marked suspended (`agents.status = 'archived'`)."

The implementer's audit during the WS-07 spec refresh found that `'archived'` is **not** a value the `agents.status` column accepts:

- `migrations/026_check_constraints.sql:11-14` enforces a CHECK constraint with five named values: `provisioning | active | suspended | quarantined | decommissioned`. `'archived'` would be rejected at INSERT/UPDATE.
- `crates/agentum-core/src/models/agent.rs` declares the `AgentStatus` enum + `FromStr` impl over the same five values. Adding `'archived'` requires a new variant + serde round-trip update.
- `crates/agentum-lifecycle/src/state_machine.rs:86-112` is `validate_transition`'s authoritative state-machine table. Every legal status transition is enumerated; adding `Archived` requires deciding which states may transition to it and which transitions out of it are legal.
- `crates/agentum-api/src/routes/launcher.rs:281-305` is the heartbeat handler whose `match agent.status { … }` arms today end in `_ => {}`. An archived agent would fall into that wildcard arm and **keep heartbeating** — a real correctness bug that the design's terse "marked archived" sentence does not flag.
- Restore semantics become ambiguous: does workspace restore auto-flip the agent back to its prior `active`/`suspended`/etc. status, or does the agent stay archived until an operator manually unsuspends it? The design does not say.

Adding `'archived'` is therefore a four-file change with a state-machine design decision attached. WS-07 is meant to ship workspace CRUD + member-management; it should not also re-shape the agent lifecycle.

There is a simpler invariant available: WS-03 (commit `55c8c769`, `migrations/113_agents_attach_project.sql:9`) already added a real FK from `agents.project_id` to `projects.project_id`. Every agent-reading query that should respect workspace lifecycle can JOIN `agents → projects` and filter `projects.deleted_at IS NULL`.

---

## Decision

Workspace soft-delete cascades soft-delete to `projects.deleted_at` only. It does **not** modify `agents.status`.

Agent visibility under a soft-deleted workspace is controlled at query time. Queries that should hide cascaded agents JOIN `agents → projects (via project_id)` and filter `projects.deleted_at IS NULL`. The WS-07 handler (`crates/agentum-api/src/routes/workspaces.rs::delete_workspace`) updates `workspaces.deleted_at` and cascades the same UPDATE to `projects.deleted_at` in one transaction; agents are untouched.

Restore is symmetric: `POST /workspaces/{ws_id}/restore` clears `deleted_at` + `delete_purge_after` on the workspace and on every cascaded project. The agent's prior lifecycle state (`active` / `suspended` / `quarantined` / `decommissioned`) is preserved and becomes visible again automatically through the same JOIN.

---

## § Frozen-during-grace semantics (added by WS-07b)

The "Decision" section above says workspace soft-delete cascades to
`projects.deleted_at` only and does not modify `agents.status`. WS-07b
refines what that means at each call site during the 30-day grace window
between soft-delete and hard purge:

**Cascaded agents remain frozen, not invisible:**

| Surface                              | Behavior during grace                                                       |
|--------------------------------------|-----------------------------------------------------------------------------|
| Quota counting (`count_agents`)      | Counted — slots released only at hard purge                                |
| Audit ingest (`batch_audit_ingest`)  | Accepted — retention contract preserved                                    |
| Existing API keys (`verify_agent_in_tenant`) | Authenticate normally; WARN log                                      |
| New API key creation                 | Rejected — `error="workspace_archived"`                                    |
| Heartbeat (`launcher::heartbeat`)    | Returns 410 GONE with `workspace_archived_at`                              |
| Operator dashboards (list, stats)    | Hidden by default; `?include_archived=true` opt-in for WorkspaceOwner/ProjectAdmin |

**Cache invariant.** The `Agent` struct carries
`workspace_archived_at: Option<DateTime<Utc>>`, populated by
`registry.rs::agent_select()` via a LEFT JOIN on `projects.deleted_at`.
Branch sites consult this flag. `delete_workspace` /
`restore_workspace` handlers call `state.registry.invalidate(agent_id)`
AFTER `tx.commit()` for each cascaded agent so the cached flag refreshes.

**Why frozen and not invisible.** The "invisible" model (rejecting
cascaded agents at every code path) contradicts ADR-0018:60 (audit
retention), enables a quota double-book exploit (soft-delete N →
register N → restore), and breaks existing API keys without an advance
signal. The frozen model preserves the 30-day grace period's spirit: a
workspace can be restored without service disruption or data loss.

---

## Consequences

**Positive**

- No new `agents.status` value. The CHECK constraint, `AgentStatus` enum + FromStr, `state_machine::validate_transition`, and `launcher::heartbeat` are unchanged.
- Restore semantics auto-correct: clearing `projects.deleted_at` lifts the visibility filter; the agent resumes in whatever state it was in pre-delete. No "should we auto-unsuspend?" ambiguity.
- Consistent soft-delete pattern across every new workspace-model table (`workspaces`, `projects`, `groups`) — all three use the same `deleted_at IS NULL` predicate.
- Smaller WS-07 footprint: the spec ships workspace CRUD without touching the agent state machine.

**Negative**

- Legacy flat agent-reading routes (heartbeat, dashboard listings, API-key minting) currently lack the JOIN and would still see soft-deleted-workspace agents until they are updated. Tracked as **WS-07b** (a follow-up sweep): the actual touch surface is `registry.rs` (helpers + `invalidate`) plus 5 call sites in `agents.rs` / `admin_keys.rs` / `launcher.rs` plus cache invalidation in `workspaces.rs::delete_workspace` / `restore_workspace`. WS-07b does not block WS-07 — workspace-scoped queries added by WS-07/08/09 carry the filter; only pre-existing flat queries are affected. The original prose in this ADR said "sweep `launcher.rs`, `sessions.rs`, `audit.rs`" — that was wrong on two counts (`sessions.rs` / `audit.rs` have zero direct `FROM agents` queries) and is corrected in the addendum below.
- The master design and the architecture diagram referenced "agents marked archived" prose; both documents are amended inline in the same commit as this ADR.

**Neutral**

- ClickHouse `audit_events` continues to retain rows for soft-deleted workspaces. Audit retention is governed by the existing tier-based retention engine; workspace soft-delete does not purge audit data. Documented in the existing master design §8.1.

---

## Alternatives considered

- **Add `agents.status = 'archived'` as a new lifecycle state.** Rejected: requires (a) a new migration extending the CHECK, (b) `AgentStatus` enum + FromStr update, (c) state-machine `validate_transition` decisions, (d) fixing the `launcher.rs` wildcard, (e) defining restore semantics. Four-file change with at least one design decision attached. Not WS-07's scope.
- **Use a separate `agents.visibility` column.** Rejected: introduces a second axis of agent state that has to stay coherent with `status` and with workspace soft-delete; the JOIN-with-filter approach achieves the same effect without a new column.
- **Cascade hard-delete inside the 30-day window.** Rejected: breaks the restore contract.

---

## How to apply

- **WS-07 handler** (`crates/agentum-api/src/routes/workspaces.rs`): `delete_workspace` updates `workspaces.deleted_at` + `projects.deleted_at` in one transaction. Does not touch `agents.*`.
- **New agent-reading queries** (`WS-08` `/projects/...`, `WS-09` `/agents/...`, etc.): join on `projects` and filter `projects.deleted_at IS NULL`.
- **WS-07b** (follow-up): sweep the call sites listed in WS-07b (`registry.rs` helpers + 5 call sites in `agents.rs` / `admin_keys.rs` / `launcher.rs` + cache invalidation in `workspaces.rs::delete_workspace` / `restore_workspace`).
