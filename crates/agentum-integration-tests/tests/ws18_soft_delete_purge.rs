//! WS-18 — integration tests for the soft-delete purge sweeper and the
//! role-grant expiry sweeper.
//!
//! Both helpers (`agentum_api::purge_soft_deleted_scopes` /
//! `agentum_api::expire_role_grants`) are called **directly** so each test
//! drives exactly one tick without waiting on the 6h / 1h background timer.
//! Deadlines are forced into the past with `NOW() - INTERVAL '1 day'`.
//!
//! Harness shape mirrors `tests/ws08_projects_http.rs`. Every test is gated
//! behind `#[ignore]` because it needs a live Postgres (native UUID /
//! TIMESTAMPTZ binds via `state.workspaces_pg_pool`) plus a ClickHouse +
//! Scylla `AppState`. Run with:
//!
//! ```bash
//! cargo test -p agentum-integration-tests ws18 -- --ignored
//! ```

use std::sync::Arc;

use agentum_api::{expire_role_grants, purge_soft_deleted_scopes, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
use uuid::Uuid;

// ─── Harness (mirrors ws08_projects_http.rs) ────────────────────────────────────

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

struct TestPoolCtx {
    pool: sqlx::AnyPool,
    #[allow(dead_code)]
    schema: String,
    database_url: String,
}

async fn build_test_pool() -> TestPoolCtx {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("error")),
        )
        .with_test_writer()
        .try_init();
    sqlx::any::install_default_drivers();
    let db_url = std::env::var("TEST_DATABASE_URL")
        .or_else(|_| std::env::var("AGENTUM_PG_TEST_URL"))
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string());
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .expect("connect TEST_DATABASE_URL");
    let schema = format!("test_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&pool)
        .await
        .expect("create test schema");
    sqlx::query(&format!("SET search_path TO \"{schema}\", public"))
        .execute(&pool)
        .await
        .expect("set search_path");
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("run workspace migrations against test schema");
    let database_url = format!("{db_url}?options=-c%20search_path%3D{}%2Cpublic", schema);
    TestPoolCtx {
        pool,
        schema,
        database_url,
    }
}

async fn build_test_state(ctx: TestPoolCtx) -> Arc<AppState> {
    let (_, enc_hex) = CredentialEncryptor::generate();
    let (_, cap_hex) = CredentialEncryptor::generate();
    let cfg = AgentumConfig {
        encryption_key_hex: enc_hex,
        capability_secret_hex: cap_hex[..64].to_string(),
        operator_secret_hex: TEST_OPERATOR_SECRET_HEX.to_string(),
        hitl_timeout_seconds: 5,
        access_review_days: 90,
        clickhouse_url: Some("http://agentum:agentum_secret@localhost:8123".to_string()),
        scylla_nodes: vec!["127.0.0.1:9042".to_string()],
        database_url: ctx.database_url.clone(),
        ..AgentumConfig::default()
    };
    Arc::new(
        AppState::from_config(&cfg, ctx.pool)
            .await
            .expect("AppState builds against the test stack"),
    )
}

// ─── Seed helpers ───────────────────────────────────────────────────────────────

/// Insert a tenant + workspace. Returns (tenant_id, workspace_id).
async fn seed_tenant_workspace(state: &AppState) -> (String, Uuid) {
    let tenant_id = Uuid::new_v4().to_string();
    let workspace_id = Uuid::new_v4();
    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("ws18-test-{}", &tenant_id[..8]))
        .execute(&state.pool)
        .await
        .expect("insert tenant");
    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'ws18@example.com')",
    )
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("ws-{}", &tenant_id[..8]))
    .bind(format!("ws-{}", &tenant_id[..8]))
    .execute(&state.pool)
    .await
    .expect("insert workspace");
    (tenant_id, workspace_id)
}

/// Soft-delete a workspace with an already-elapsed grace window.
async fn soft_delete_workspace_expired(state: &AppState, workspace_id: Uuid) {
    sqlx::query(
        "UPDATE workspaces \
            SET deleted_at = NOW() - INTERVAL '31 days', \
                delete_purge_after = NOW() - INTERVAL '1 day' \
          WHERE workspace_id = $1::uuid",
    )
    .bind(workspace_id.to_string())
    .execute(&state.workspaces_pg_pool)
    .await
    .expect("soft-delete workspace (expired)");
}

/// Soft-delete a workspace whose grace window is still open.
async fn soft_delete_workspace_in_grace(state: &AppState, workspace_id: Uuid) {
    sqlx::query(
        "UPDATE workspaces \
            SET deleted_at = NOW(), \
                delete_purge_after = NOW() + INTERVAL '29 days' \
          WHERE workspace_id = $1::uuid",
    )
    .bind(workspace_id.to_string())
    .execute(&state.workspaces_pg_pool)
    .await
    .expect("soft-delete workspace (in grace)");
}

/// Insert a project under a workspace. Returns project_id.
async fn seed_project(state: &AppState, tenant_id: &str, workspace_id: Uuid) -> Uuid {
    let project_id = Uuid::new_v4();
    // mig 132 (WS-V2-01) made projects.agent_id NOT NULL; it is TEXT with no FK
    // (only uq_projects_agent), so a fresh per-project UUID satisfies the
    // constraint without seeding an agents row.
    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                               agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, 'ws18@example.com')",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(format!("proj-{}", &project_id.simple().to_string()[..8]))
    .bind(format!("proj-{}", &project_id.simple().to_string()[..8]))
    .bind(Uuid::new_v4().to_string())
    .execute(&state.workspaces_pg_pool)
    .await
    .expect("insert project");
    project_id
}

/// Soft-delete a project with an already-elapsed grace window.
async fn soft_delete_project_expired(state: &AppState, project_id: Uuid) {
    sqlx::query(
        "UPDATE projects \
            SET deleted_at = NOW() - INTERVAL '31 days', \
                delete_purge_after = NOW() - INTERVAL '1 day' \
          WHERE project_id = $1::uuid",
    )
    .bind(project_id.to_string())
    .execute(&state.workspaces_pg_pool)
    .await
    .expect("soft-delete project (expired)");
}

/// Insert an agent attached to `project_id` (1:1). Returns agent_id.
/// `status='active'` so it is counted by `count_agents`.
async fn seed_agent_on_project(state: &AppState, tenant_id: &str, project_id: Uuid) -> String {
    let agent_id = format!("agt_{}", Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO agents (agent_id, tenant_id, name, owner_email, status, public_key_pem, \
                             private_key_enc, project_id) \
         VALUES ($1, $2, $3, 'owner@ws18.example', 'active', 'PEM', 'ENC', $4::uuid)",
    )
    .bind(&agent_id)
    .bind(tenant_id)
    .bind(format!("agent-{}", &agent_id[4..12]))
    .bind(project_id.to_string())
    .execute(&state.workspaces_pg_pool)
    .await
    .expect("insert agent");
    agent_id
}

/// Insert one `credentials` row + one `sessions` row for an agent (FK children
/// that must cascade-delete when the agent is purged).
async fn seed_agent_children(state: &AppState, agent_id: &str) {
    sqlx::query(
        "INSERT INTO credentials (cred_id, agent_id, service_name, cred_type, encrypted_value) \
         VALUES ($1, $2, 'openai', 'api_key', 'cipher')",
    )
    .bind(format!("cred_{}", Uuid::new_v4().simple()))
    .bind(agent_id)
    .execute(&state.workspaces_pg_pool)
    .await
    .expect("insert credential");
    sqlx::query(
        "INSERT INTO sessions (session_id, agent_id, jwt_jti, status) \
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(format!("sess_{}", Uuid::new_v4().simple()))
    .bind(agent_id)
    .bind(Uuid::new_v4().to_string())
    .execute(&state.workspaces_pg_pool)
    .await
    .expect("insert session");
}

/// Insert a project/workspace-scoped role_grant with a controllable `expires_at`.
/// `expires_clause` is a raw SQL expression (e.g. `"NOW() - INTERVAL '1 day'"`,
/// `"NOW() + INTERVAL '1 day'"`, or `"NULL"`). Returns grant_id.
async fn seed_grant(
    state: &AppState,
    tenant_id: &str,
    scope_kind: &str,
    scope_id: &str,
    granted_by_email: &str,
    expires_clause: &str,
) -> Uuid {
    let grant_id = Uuid::new_v4();
    // `role_grants.grantee_kind`/`scope_kind` are native Postgres ENUMs
    // (`grantee_kind_t`/`scope_kind_t`, migration `110_role_grants.sql:4-5`).
    // The literal `'operator'` is implicitly cast, but the `scope_kind` bind
    // (`$4`) arrives as untyped text and Postgres rejects it with error 42804
    // ("column is of type scope_kind_t but expression is of type text") unless
    // we cast it explicitly. The production sweeper uses SQL string literals
    // so it never hits this — this cast is purely a test-bind concern.
    let sql = format!(
        "INSERT INTO role_grants (grant_id, tenant_id, grantee_kind, grantee_id, role, \
            scope_kind, scope_id, granted_by_email, granted_at, expires_at) \
         VALUES ($1::uuid, $2, 'operator'::grantee_kind_t, $3, 'WorkspaceOwner', \
                 $4::scope_kind_t, $5, $3, NOW(), {expires_clause})"
    );
    sqlx::query(&sql)
        .bind(grant_id.to_string())
        .bind(tenant_id)
        .bind(granted_by_email)
        .bind(scope_kind)
        .bind(scope_id)
        .execute(&state.workspaces_pg_pool)
        .await
        .expect("insert role_grant");
    grant_id
}

async fn workspace_exists(state: &AppState, workspace_id: Uuid) -> bool {
    let n: (i64,) =
        sqlx::query_as("SELECT COUNT(*)::bigint FROM workspaces WHERE workspace_id = $1::uuid")
            .bind(workspace_id.to_string())
            .fetch_one(&state.workspaces_pg_pool)
            .await
            .expect("count workspace");
    n.0 > 0
}

async fn project_exists(state: &AppState, project_id: Uuid) -> bool {
    let n: (i64,) =
        sqlx::query_as("SELECT COUNT(*)::bigint FROM projects WHERE project_id = $1::uuid")
            .bind(project_id.to_string())
            .fetch_one(&state.workspaces_pg_pool)
            .await
            .expect("count project");
    n.0 > 0
}

async fn agent_exists(state: &AppState, agent_id: &str) -> bool {
    let n: (i64,) = sqlx::query_as("SELECT COUNT(*)::bigint FROM agents WHERE agent_id = $1")
        .bind(agent_id)
        .fetch_one(&state.workspaces_pg_pool)
        .await
        .expect("count agent");
    n.0 > 0
}

async fn grant_exists(state: &AppState, grant_id: Uuid) -> bool {
    let n: (i64,) =
        sqlx::query_as("SELECT COUNT(*)::bigint FROM role_grants WHERE grant_id = $1::uuid")
            .bind(grant_id.to_string())
            .fetch_one(&state.workspaces_pg_pool)
            .await
            .expect("count grant");
    n.0 > 0
}

// ─── Purge-sweeper tests ─────────────────────────────────────────────────────────

/// #1 — an expired soft-deleted workspace (no projects/agents) is hard-deleted.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn expired_workspace_is_purged() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let (_tenant, ws) = seed_tenant_workspace(&state).await;
    soft_delete_workspace_expired(&state, ws).await;

    purge_soft_deleted_scopes(&state)
        .await
        .expect("purge tick succeeds");

    assert!(
        !workspace_exists(&state, ws).await,
        "expired soft-deleted workspace must be hard-deleted"
    );
}

/// #2 — a soft-deleted workspace still inside its grace window is untouched.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn in_grace_workspace_is_untouched() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let (_tenant, ws) = seed_tenant_workspace(&state).await;
    soft_delete_workspace_in_grace(&state, ws).await;

    purge_soft_deleted_scopes(&state)
        .await
        .expect("purge tick succeeds");

    assert!(
        workspace_exists(&state, ws).await,
        "in-grace workspace must remain until its purge deadline elapses"
    );
}

/// #3 — workspace-cascade path: an expired workspace with a (non-soft-deleted)
/// project P that still has agent A. The workspace DELETE must SUCCEED, which
/// proves Step 1 removed A before the Step-3 cascade hit the `agents.project_id`
/// FK. P and A are both gone afterwards.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn workspace_cascade_purge_deletes_agent_first() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let (tenant, ws) = seed_tenant_workspace(&state).await;
    // Project is NOT itself soft-deleted — it only disappears via the workspace
    // cascade, so its agent is reachable solely through the UNION's ws branch.
    let project = seed_project(&state, &tenant, ws).await;
    let agent = seed_agent_on_project(&state, &tenant, project).await;
    soft_delete_workspace_expired(&state, ws).await;

    // If Step 1 missed the cascaded project's agent, the workspace DELETE would
    // abort on the agents.project_id FK and this call would Err.
    purge_soft_deleted_scopes(&state)
        .await
        .expect("workspace-cascade purge must succeed (agent deleted first)");

    assert!(!workspace_exists(&state, ws).await, "workspace gone");
    assert!(
        !project_exists(&state, project).await,
        "cascaded project gone"
    );
    assert!(
        !agent_exists(&state, &agent).await,
        "agent deleted in Step 1"
    );
}

/// #4 — quota slot released. `count_agents` drops by exactly 1 after purging a
/// counted agent's project (ADR-0018: slot released only at hard purge).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn purge_releases_quota_slot() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let (tenant, ws) = seed_tenant_workspace(&state).await;
    let project = seed_project(&state, &tenant, ws).await;
    let _agent = seed_agent_on_project(&state, &tenant, project).await;

    let before = agentum_api::routes::quota::count_agents(&state, &tenant)
        .await
        .expect("count_agents before");
    assert_eq!(before, 1, "seeded exactly one counted agent");

    soft_delete_project_expired(&state, project).await;
    purge_soft_deleted_scopes(&state)
        .await
        .expect("purge tick succeeds");

    let after = agentum_api::routes::quota::count_agents(&state, &tenant)
        .await
        .expect("count_agents after");
    assert_eq!(
        after,
        before - 1,
        "purging a counted agent's project must release exactly one quota slot"
    );
}

/// #5 — agent child rows cascade-delete. A purged agent's `credentials` and
/// `sessions` rows are gone via the mig-025 ON DELETE CASCADE FKs.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn agent_children_cascade_deleted() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let (tenant, ws) = seed_tenant_workspace(&state).await;
    let project = seed_project(&state, &tenant, ws).await;
    let agent = seed_agent_on_project(&state, &tenant, project).await;
    seed_agent_children(&state, &agent).await;

    soft_delete_project_expired(&state, project).await;
    purge_soft_deleted_scopes(&state)
        .await
        .expect("purge tick succeeds");

    let creds: (i64,) =
        sqlx::query_as("SELECT COUNT(*)::bigint FROM credentials WHERE agent_id = $1")
            .bind(&agent)
            .fetch_one(&state.workspaces_pg_pool)
            .await
            .expect("count credentials");
    let sessions: (i64,) =
        sqlx::query_as("SELECT COUNT(*)::bigint FROM sessions WHERE agent_id = $1")
            .bind(&agent)
            .fetch_one(&state.workspaces_pg_pool)
            .await
            .expect("count sessions");
    assert_eq!(creds.0, 0, "credentials must cascade-delete with the agent");
    assert_eq!(sessions.0, 0, "sessions must cascade-delete with the agent");
}

/// #6 — directly-expired project (no expired parent workspace). P gone, A gone,
/// quota slot released. Exercises the UNION's first (direct-project) branch.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn directly_expired_project_is_purged() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let (tenant, ws) = seed_tenant_workspace(&state).await;
    // Workspace stays alive; only the project is soft-deleted + expired.
    let project = seed_project(&state, &tenant, ws).await;
    let agent = seed_agent_on_project(&state, &tenant, project).await;

    let before = agentum_api::routes::quota::count_agents(&state, &tenant)
        .await
        .expect("count_agents before");

    soft_delete_project_expired(&state, project).await;
    purge_soft_deleted_scopes(&state)
        .await
        .expect("purge tick succeeds");

    assert!(
        workspace_exists(&state, ws).await,
        "parent workspace survives"
    );
    assert!(
        !project_exists(&state, project).await,
        "expired project gone"
    );
    assert!(!agent_exists(&state, &agent).await, "agent gone");
    let after = agentum_api::routes::quota::count_agents(&state, &tenant)
        .await
        .expect("count_agents after");
    assert_eq!(after, before - 1, "slot released for direct-project purge");
}

/// Bonus — orphaned project/workspace-scoped role_grants are swept in Step 4.
/// `role_grants.scope_id` is TEXT with no FK, so a scope-scoped grant survives
/// the parent delete unless Step 4 removes it.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn orphaned_scope_grants_are_purged() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let (tenant, ws) = seed_tenant_workspace(&state).await;
    let project = seed_project(&state, &tenant, ws).await;
    // A grant scoped to the project that is about to be purged (no expiry — it
    // is orphaned by deletion, not by expiry).
    let orphan_grant = seed_grant(
        &state,
        &tenant,
        "project",
        &project.to_string(),
        "owner@ws18.example",
        "NULL",
    )
    .await;
    // A grant scoped to the surviving workspace — must NOT be touched.
    let live_grant = seed_grant(
        &state,
        &tenant,
        "workspace",
        &ws.to_string(),
        "owner@ws18.example",
        "NULL",
    )
    .await;

    soft_delete_project_expired(&state, project).await;
    purge_soft_deleted_scopes(&state)
        .await
        .expect("purge tick succeeds");

    assert!(!project_exists(&state, project).await, "project purged");
    assert!(
        !grant_exists(&state, orphan_grant).await,
        "orphaned project-scoped grant must be swept in Step 4"
    );
    assert!(
        grant_exists(&state, live_grant).await,
        "grant scoped to a surviving workspace must remain"
    );
}

/// Bonus — a `tenant`-scoped role_grant must SURVIVE a purge. This guards the
/// Step-4 predicate's `scope_kind IN ('project','workspace')` exclusion of
/// tenant grants. A tenant grant stores the **tenant_id** in `scope_id` (NOT a
/// project/workspace UUID — see `scope_access.rs:728`), so if Step 4 did not
/// exclude `scope_kind='tenant'`, the `scope_id NOT IN (project_ids)` arm would
/// match every tenant grant and wipe all tenant-wide RBAC.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn tenant_scoped_grant_survives_purge() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let (tenant, ws) = seed_tenant_workspace(&state).await;
    // Trigger the Step-4 orphan DELETE by giving it a project to purge.
    let project = seed_project(&state, &tenant, ws).await;
    // Tenant-scoped grant: scope_id is the tenant_id itself, never a UUID.
    let tenant_grant = seed_grant(
        &state,
        &tenant,
        "tenant",
        &tenant,
        "owner@ws18.example",
        "NULL",
    )
    .await;

    soft_delete_project_expired(&state, project).await;
    purge_soft_deleted_scopes(&state)
        .await
        .expect("purge tick succeeds");

    assert!(!project_exists(&state, project).await, "project purged");
    assert!(
        grant_exists(&state, tenant_grant).await,
        "tenant-scoped grant must survive Step 4 (excluded by scope_kind != 'tenant')"
    );
}

// ─── Role-grant expiry-sweeper tests ─────────────────────────────────────────────

/// #7 — an expired grant is deleted and the sweeper reports 1 row affected.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn expired_grant_is_deleted() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let (tenant, ws) = seed_tenant_workspace(&state).await;
    let grant = seed_grant(
        &state,
        &tenant,
        "workspace",
        &ws.to_string(),
        "owner@ws18.example",
        "NOW() - INTERVAL '1 day'",
    )
    .await;

    let affected = expire_role_grants(&state)
        .await
        .expect("expiry tick succeeds");

    assert!(
        affected >= 1,
        "expiry sweeper must report the deleted grant"
    );
    assert!(
        !grant_exists(&state, grant).await,
        "expired grant must be hard-deleted"
    );
}

/// #8 — grants still in their window or with NULL expiry are untouched; the
/// sweeper reports 0 (no notify fires).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn in_grace_and_permanent_grants_untouched() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let (tenant, ws) = seed_tenant_workspace(&state).await;
    let future = seed_grant(
        &state,
        &tenant,
        "workspace",
        &ws.to_string(),
        "owner@ws18.example",
        "NOW() + INTERVAL '1 day'",
    )
    .await;
    let permanent = seed_grant(
        &state,
        &tenant,
        "workspace",
        &ws.to_string(),
        "owner2@ws18.example",
        "NULL",
    )
    .await;

    let affected = expire_role_grants(&state)
        .await
        .expect("expiry tick succeeds");

    assert_eq!(
        affected, 0,
        "no expired grants → zero rows removed, no notify"
    );
    assert!(
        grant_exists(&state, future).await,
        "future-expiry grant remains"
    );
    assert!(
        grant_exists(&state, permanent).await,
        "permanent grant remains"
    );
}

/// #9 — a break-glass grant (`granted_by_email='system_break_glass'`) past its
/// expiry is swept by the same sweeper.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn break_glass_grant_is_swept() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let (tenant, ws) = seed_tenant_workspace(&state).await;
    let bg = seed_grant(
        &state,
        &tenant,
        "workspace",
        &ws.to_string(),
        "system_break_glass",
        "NOW() - INTERVAL '1 hour'",
    )
    .await;

    let affected = expire_role_grants(&state)
        .await
        .expect("expiry tick succeeds");

    assert!(
        affected >= 1,
        "expired break-glass grant counted in the sweep"
    );
    assert!(
        !grant_exists(&state, bg).await,
        "break-glass grant is swept like any other expired grant"
    );
}
