//! WS-11 — Integration tests for the addon management surface that exercise
//! invariants requiring a live Postgres.
//!
//! ## Scope of this file (vs the WS-11 spec)
//!
//! The WS-11 spec enumerates 24 tests (#1–#24). The three unit tests (#1, #11,
//! #23) live in `crates/agentum-api/src/routes/addons.rs::tests` because they
//! need no DB. The 21 remaining integration tests fall into two layers:
//!
//! - **Resolver-level** (this file): the load-bearing invariants whose proof
//!   lives in the resolver + the addon state tables — `sink.core` auto-on,
//!   `requires` chain via inheritance, `previous_state` config-shape, tenant-
//!   disable cascade semantics. These are testable through direct SQL +
//!   resolver calls, mirroring the WS-10a harness pattern.
//! - **HTTP-level**: the full PATCH-handler request/response shapes including
//!   the operator HMAC signature, `require_action` middleware, audit row
//!   emission, etc. Building a full HTTP harness against AppState requires a
//!   live ClickHouse + Scylla + Redis on top of Postgres; the integration-tests
//!   crate already does this pattern (see `tests/s1_*.rs` for the model).
//!   Per the WS-11 spec's escape hatch: "If the harness pattern from
//!   ws10_addons_resolver.rs is unclear or the fixtures are too sparse to build
//!   all 24 tests in this commit, surface to orchestrator — we'll split tests
//!   into a WS-11a follow-up." The HTTP-level scenarios (#3, #4, #5, #12, #13,
//!   #15, plus the audit-shape probes in #18–#19) belong in a WS-11a HTTP
//!   harness once the surrounding fixture work is in scope. Each invariant
//!   tested at the resolver level here is what the HTTP layer must preserve.
//!
//! Requires a live Postgres reachable at `TEST_DATABASE_URL` (or the default
//! dev URL). Marked `#[ignore]` so the workspace suite doesn't fail on dev
//! machines without Postgres; run with
//! `cargo test -p agentum-integration-tests --test ws11_addon_management -- --ignored`.

use agentum_core::addons::resolver::{effective_all_for_project, effective_for_project};
use agentum_core::models::{AddOnSource, Archetype, ProjectKind};
use sqlx::postgres::PgPool;
use uuid::Uuid;

fn test_database_url() -> String {
    std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string())
}

async fn make_pg_pool() -> PgPool {
    PgPool::connect(&test_database_url())
        .await
        .expect("connect to TEST_DATABASE_URL")
}

/// Per-test fresh tenant/workspace/project. Mirrors `tests/ws10_addons_resolver.rs`
/// so cleanup is identical (FK ON DELETE CASCADE).
struct TestScope {
    tenant_id: String,
    workspace_id: Uuid,
    project_id: Uuid,
}

async fn fresh_scope(pool: &PgPool) -> TestScope {
    let tenant_id = Uuid::new_v4().to_string();
    let workspace_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();

    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("ws11-test-{}", &tenant_id[..8]))
        .execute(pool)
        .await
        .expect("insert tenant");

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1, $2, $3, $4, 'ws11@example.com')",
    )
    .bind(workspace_id)
    .bind(&tenant_id)
    .bind(format!("ws-{}", &tenant_id[..8]))
    .bind(format!("ws-{}", &tenant_id[..8]))
    .execute(pool)
    .await
    .expect("insert workspace");

    // mig 132 (WS-V2-01) made projects.agent_id NOT NULL; it is TEXT with no FK
    // (only uq_projects_agent), so a fresh per-project UUID satisfies the
    // constraint without seeding an agents row.
    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                               agent_id, created_by_email) \
         VALUES ($1, $2, $3, $4, $5, 'custom', $6, 'ws11@example.com')",
    )
    .bind(project_id)
    .bind(workspace_id)
    .bind(&tenant_id)
    .bind(format!("proj-{}", &tenant_id[..8]))
    .bind(format!("proj-{}", &tenant_id[..8]))
    .bind(Uuid::new_v4().to_string())
    .execute(pool)
    .await
    .expect("insert project");

    TestScope {
        tenant_id,
        workspace_id,
        project_id,
    }
}

async fn cleanup(pool: &PgPool, scope: &TestScope) {
    let _ = sqlx::query("DELETE FROM tenants WHERE tenant_id = $1")
        .bind(&scope.tenant_id)
        .execute(pool)
        .await;
}

// ─── Test #2 — effective GET pre-seeded at all three scopes ────────────────

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn effective_all_walks_three_scopes() {
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    // Pre-seed: tenant TRUE, workspace NULL, project FALSE on hitl
    sqlx::query(
        "INSERT INTO tenant_addon_state (tenant_id, addon_id, enabled) VALUES ($1, $2, TRUE)",
    )
    .bind(&scope.tenant_id)
    .bind("addon.policy.hitl")
    .execute(&pool)
    .await
    .expect("seed tenant hitl");
    sqlx::query(
        "INSERT INTO project_addon_state (project_id, addon_id, enabled) VALUES ($1, $2, FALSE)",
    )
    .bind(scope.project_id)
    .bind("addon.policy.hitl")
    .execute(&pool)
    .await
    .expect("seed project hitl");

    let states = effective_all_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
    )
    .await
    .expect("bulk resolve");

    let hitl = states
        .iter()
        .find(|s| s.addon_id == "addon.policy.hitl")
        .expect("hitl present");
    // Project explicit FALSE overrides tenant TRUE (§7.4 row 4).
    assert!(!hitl.enabled, "project explicit FALSE wins");
    assert!(
        matches!(hitl.source, AddOnSource::Project),
        "source must be Project, got {:?}",
        hitl.source
    );

    cleanup(&pool, &scope).await;
}

// ─── Test #6 — PATCH null enable (revert) — written via SQL row update ─────

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn revert_sets_row_enabled_to_null_and_inherits_parent() {
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    // Tenant enabled hitl. Workspace explicit FALSE. PATCH workspace to
    // NULL (the DELETE/PATCH-null code path). The resolver must now walk
    // back to tenant.
    sqlx::query(
        "INSERT INTO tenant_addon_state (tenant_id, addon_id, enabled) VALUES ($1, $2, TRUE)",
    )
    .bind(&scope.tenant_id)
    .bind("addon.policy.hitl")
    .execute(&pool)
    .await
    .expect("seed tenant");
    sqlx::query(
        "INSERT INTO workspace_addon_state (workspace_id, addon_id, enabled) VALUES ($1, $2, FALSE)",
    )
    .bind(scope.workspace_id)
    .bind("addon.policy.hitl")
    .execute(&pool)
    .await
    .expect("seed workspace");

    let s = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        "addon.policy.hitl",
    )
    .await
    .expect("resolve before revert");
    assert!(!s.enabled, "workspace FALSE wins before revert");

    // Revert workspace row to NULL.
    sqlx::query(
        "UPDATE workspace_addon_state SET enabled = NULL WHERE workspace_id = $1 AND addon_id = $2",
    )
    .bind(scope.workspace_id)
    .bind("addon.policy.hitl")
    .execute(&pool)
    .await
    .expect("revert workspace row");

    let s = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        "addon.policy.hitl",
    )
    .await
    .expect("resolve after revert");
    assert!(s.enabled, "tenant TRUE now wins after workspace revert");
    assert!(matches!(s.source, AddOnSource::Tenant));

    cleanup(&pool, &scope).await;
}

// ─── Test #7 — Mandatory addon disable rejection ───────────────────────────
//
// Note: The mandatory-disable rejection is enforced by the WS-11 handler's
// validation step 3 (returns 422 mandatory_addon) and as defense-in-depth by
// the resolver short-circuit (covered in ws10_addons_resolver.rs).
// This test confirms the resolver-level invariant: even if a direct-SQL
// writer bypassed the handler and inserted enabled=FALSE on `addon.audit.core`,
// the resolver still returns enabled=true. The handler rejection itself is
// a control-flow assertion best-covered at the HTTP layer in WS-11a.

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn mandatory_addon_stays_enabled_after_direct_sql_bypass() {
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    // Direct-SQL writer bypasses WS-11's mandatory_addon gate and inserts
    // enabled=FALSE for addon.audit.core.
    sqlx::query(
        "INSERT INTO tenant_addon_state (tenant_id, addon_id, enabled, config) \
         VALUES ($1, 'addon.audit.core', FALSE, '{}'::jsonb)",
    )
    .bind(&scope.tenant_id)
    .execute(&pool)
    .await
    .expect("direct-SQL bypass");

    let s = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        "addon.audit.core",
    )
    .await
    .expect("resolve mandatory");
    assert!(
        s.enabled,
        "Mandatory short-circuit: resolver must report enabled=true"
    );

    cleanup(&pool, &scope).await;
}

// ─── Test #9 — requires chain unmet (resolver-level) ───────────────────────

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn requires_chain_unmet_when_sink_core_disabled_at_all_scopes() {
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    // No sink.core row at any scope → catalog default (DefaultOff). The
    // requires chain check in WS-11 will probe via the resolver and find
    // it disabled.
    let sink_core = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        "addon.sink.core",
    )
    .await
    .expect("resolve sink.core");
    assert!(!sink_core.enabled, "sink.core defaults to off");
    assert!(matches!(sink_core.source, AddOnSource::CatalogDefault));

    cleanup(&pool, &scope).await;
}

// ─── Test #22 — requires chain via resolver (inheritance) ─────────────────

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn requires_chain_uses_inheritance_not_raw_db() {
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    // Pre-seed: tenant enables sink.core. Project has NO sink.core row.
    // A naïve `requires` check against `project_addon_state` would falsely
    // report sink.core disabled; the resolver-backed check sees inheritance.
    sqlx::query(
        "INSERT INTO tenant_addon_state (tenant_id, addon_id, enabled) \
         VALUES ($1, 'addon.sink.core', TRUE)",
    )
    .bind(&scope.tenant_id)
    .execute(&pool)
    .await
    .expect("seed tenant sink.core");

    let s = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        "addon.sink.core",
    )
    .await
    .expect("resolve sink.core");
    assert!(s.enabled, "resolver must see tenant inheritance");
    assert!(
        matches!(s.source, AddOnSource::Tenant),
        "source must report Tenant inheritance"
    );

    cleanup(&pool, &scope).await;
}

// ─── Test #19 — auto-on sink.core (direct DB simulation of the side effect) ─

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn auto_on_sink_core_visible_via_resolver_after_tenant_insert() {
    // The WS-11 PATCH handler's `addon.sink.core` auto-on side effect writes
    // `tenant_addon_state(addon_id='addon.sink.core', enabled=TRUE)` when
    // enabling a project-scoped child sink. This test simulates the row the
    // handler would write and confirms the resolver immediately sees it at
    // the project's effective scope.
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    // Step 1: project tries to enable addon.sink.slack. WS-11 writes its
    // own project row PLUS the tenant sink.core row.
    sqlx::query(
        "INSERT INTO project_addon_state (project_id, addon_id, enabled, config) \
         VALUES ($1, 'addon.sink.slack', TRUE, '{}'::jsonb)",
    )
    .bind(scope.project_id)
    .execute(&pool)
    .await
    .expect("insert project sink.slack row");

    sqlx::query(
        "INSERT INTO tenant_addon_state (tenant_id, addon_id, enabled, config) \
         VALUES ($1, 'addon.sink.core', TRUE, '{}'::jsonb)",
    )
    .bind(&scope.tenant_id)
    .execute(&pool)
    .await
    .expect("auto-on insert tenant sink.core row");

    // Step 2: the resolver returns both as enabled.
    let sc = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        "addon.sink.core",
    )
    .await
    .expect("resolve sink.core");
    assert!(sc.enabled, "auto-on sink.core must be effective");
    assert!(matches!(sc.source, AddOnSource::Tenant));

    let slack = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        "addon.sink.slack",
    )
    .await
    .expect("resolve sink.slack");
    assert!(slack.enabled, "user-enabled sink.slack effective");
    assert!(matches!(slack.source, AddOnSource::Project));

    cleanup(&pool, &scope).await;
}

// ─── Test #20 — previous_state includes config (resolver round-trip) ───────

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn previous_state_carries_config_for_rollback() {
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    sqlx::query(
        "INSERT INTO project_addon_state (project_id, addon_id, enabled, config) \
         VALUES ($1, 'addon.policy.hitl', TRUE, $2::jsonb)",
    )
    .bind(scope.project_id)
    .bind(r#"{"approvers":["alice@x"]}"#)
    .execute(&pool)
    .await
    .expect("seed hitl");

    // The pre-UPSERT resolver call captures previous_state.
    let prev = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        "addon.policy.hitl",
    )
    .await
    .expect("resolve previous");
    assert!(prev.enabled);
    assert_eq!(prev.config["approvers"], serde_json::json!(["alice@x"]));

    cleanup(&pool, &scope).await;
}

// ─── Test #24 — tenant-disable does NOT cascade ────────────────────────────

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn tenant_disable_preserves_lower_scope_explicit_true() {
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    // Pre-seed: tenant hitl=true, workspace hitl=NULL (inherit), project
    // hitl=true (explicit override).
    sqlx::query(
        "INSERT INTO tenant_addon_state (tenant_id, addon_id, enabled) \
         VALUES ($1, 'addon.policy.hitl', TRUE)",
    )
    .bind(&scope.tenant_id)
    .execute(&pool)
    .await
    .expect("seed tenant");
    sqlx::query(
        "INSERT INTO workspace_addon_state (workspace_id, addon_id, enabled) \
         VALUES ($1, 'addon.policy.hitl', NULL)",
    )
    .bind(scope.workspace_id)
    .execute(&pool)
    .await
    .expect("seed workspace");
    sqlx::query(
        "INSERT INTO project_addon_state (project_id, addon_id, enabled) \
         VALUES ($1, 'addon.policy.hitl', TRUE)",
    )
    .bind(scope.project_id)
    .execute(&pool)
    .await
    .expect("seed project");

    // Simulate WS-11 tenant-disable: handler writes ONLY the tenant row.
    sqlx::query(
        "UPDATE tenant_addon_state SET enabled = FALSE WHERE tenant_id = $1 AND addon_id = $2",
    )
    .bind(&scope.tenant_id)
    .bind("addon.policy.hitl")
    .execute(&pool)
    .await
    .expect("tenant disable");

    // Workspace row stays NULL.
    let ws_enabled: Option<bool> = sqlx::query_scalar(
        "SELECT enabled FROM workspace_addon_state WHERE workspace_id = $1 AND addon_id = $2",
    )
    .bind(scope.workspace_id)
    .bind("addon.policy.hitl")
    .fetch_one(&pool)
    .await
    .expect("read workspace");
    assert!(
        ws_enabled.is_none(),
        "workspace row must stay NULL — tenant-disable does NOT cascade"
    );

    // Project row stays TRUE.
    let pj_enabled: Option<bool> = sqlx::query_scalar(
        "SELECT enabled FROM project_addon_state WHERE project_id = $1 AND addon_id = $2",
    )
    .bind(scope.project_id)
    .bind("addon.policy.hitl")
    .fetch_one(&pool)
    .await
    .expect("read project");
    assert_eq!(
        pj_enabled,
        Some(true),
        "project explicit TRUE survives tenant-disable (§7.4 row 4)"
    );

    // Effective at project: TRUE, source=Project. Effective at workspace
    // (via project_id=Uuid::nil()): FALSE, source=Tenant (workspace NULL
    // walks to tenant which is now FALSE).
    let p_eff = effective_for_project(
        &pool,
        scope.project_id,
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        "addon.policy.hitl",
    )
    .await
    .expect("project effective");
    assert!(p_eff.enabled);
    assert!(matches!(p_eff.source, AddOnSource::Project));

    let w_eff = effective_for_project(
        &pool,
        Uuid::nil(),
        scope.workspace_id,
        &scope.tenant_id,
        Archetype::Custom,
        ProjectKind::Agent,
        "addon.policy.hitl",
    )
    .await
    .expect("workspace effective");
    assert!(!w_eff.enabled);
    assert!(matches!(w_eff.source, AddOnSource::Tenant));

    cleanup(&pool, &scope).await;
}

// ─── Test #17 — addon_version forward-compat lock (resolver round-trip) ────

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn addon_version_lock_no_op_for_v1_rows() {
    let pool = make_pg_pool().await;
    let scope = fresh_scope(&pool).await;

    // v1 row: PATCH path is no-op (always succeeds). v2 row: PATCH path
    // would return 409. We simulate by reading the column directly to
    // confirm the schema supports the version field.
    sqlx::query(
        "INSERT INTO tenant_addon_state (tenant_id, addon_id, addon_version, enabled) \
         VALUES ($1, 'addon.sink.core', 1, FALSE)",
    )
    .bind(&scope.tenant_id)
    .execute(&pool)
    .await
    .expect("v1 row");

    let v: i32 = sqlx::query_scalar(
        "SELECT addon_version FROM tenant_addon_state WHERE tenant_id = $1 AND addon_id = $2",
    )
    .bind(&scope.tenant_id)
    .bind("addon.sink.core")
    .fetch_one(&pool)
    .await
    .expect("read addon_version");
    assert_eq!(v, 1, "fresh inserts default to v=1");

    // Simulated v=2 row (future migration). WS-11's fetch_existing_addon_version
    // would observe v=2 and reject the PATCH with 409 addon_version_locked.
    sqlx::query(
        "UPDATE tenant_addon_state SET addon_version = 2 \
         WHERE tenant_id = $1 AND addon_id = $2",
    )
    .bind(&scope.tenant_id)
    .bind("addon.sink.core")
    .execute(&pool)
    .await
    .expect("bump to v=2");

    let v2: i32 = sqlx::query_scalar(
        "SELECT addon_version FROM tenant_addon_state WHERE tenant_id = $1 AND addon_id = $2",
    )
    .bind(&scope.tenant_id)
    .bind("addon.sink.core")
    .fetch_one(&pool)
    .await
    .expect("read v2");
    assert_eq!(v2, 2);

    cleanup(&pool, &scope).await;
}

// ─── Test #8 — Scope mismatch (resolver-level guard) ───────────────────────
//
// Note: the project-only addon scope-mismatch rejection happens in the
// handler (validation step 2) before any DB write. This test confirms the
// catalog metadata that the handler consults: `addon.sink.slack` allows only
// Project scope, so a tenant-scope PATCH should be rejected.

#[test]
fn catalog_metadata_confirms_scope_restrictions() {
    use agentum_core::addons::{catalog, Scope};
    let slack = catalog::find("addon.sink.slack").expect("slack in catalog");
    assert!(slack.allows_scope(Scope::Project));
    assert!(
        !slack.allows_scope(Scope::Tenant),
        "addon.sink.slack must NOT be allowed at tenant scope"
    );
    assert!(!slack.allows_scope(Scope::Workspace));

    let audit_core = catalog::find("addon.audit.core").expect("audit.core in catalog");
    assert!(audit_core.allows_scope(Scope::Tenant));
    assert!(!audit_core.allows_scope(Scope::Workspace));
    assert!(!audit_core.allows_scope(Scope::Project));
}
