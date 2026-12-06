//! Task C — `GET /workspaces/:ws/projects/:p/endpoint/observed-commands` is
//! gated by `require_action(Action::ProjectEndpointAuditRead)`. The full HTTP
//! flow (401 / 403 / 200 / 422) lives in `src/lib.rs` tests (`observed_commands_*`,
//! which need Postgres + ClickHouse + Scylla). Here we pin the resolver seam
//! the gate consults over a real migrated `role_grants` table (Postgres only):
//! ProjectViewer → allowed; no grant on this project → denied; WorkspaceAdmin
//! cascade → allowed; ProjectViewer on a SIBLING project → denied.
//!
//! Gating: `TEST_DATABASE_URL` unset → prints a skip line and returns.

use std::env;

use sqlx::any::AnyPoolOptions;
use uuid::Uuid;

use agentum_api::middleware::scope_access::{effective_actions, Action, ResourceRef};

/// Bootstrap an isolated Postgres schema with just the `role_grants` migration
/// the resolver reads. Returns `None` when `TEST_DATABASE_URL` is unset.
async fn bootstrap_pool(label: &str) -> Option<sqlx::AnyPool> {
    let db_url = match env::var("TEST_DATABASE_URL") {
        Ok(v) => v,
        Err(_) => {
            eprintln!("{label} skipped — set TEST_DATABASE_URL to run");
            return None;
        }
    };

    sqlx::any::install_default_drivers();

    let schema = format!("test_taskc_{}", Uuid::new_v4().simple());

    let bootstrap = match AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{label} skipped — could not connect to TEST_DATABASE_URL: {e}");
            return None;
        }
    };
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&bootstrap)
        .await
        .expect("create test schema");
    bootstrap.close().await;

    let url_with_schema = if db_url.contains('?') {
        format!("{db_url}&options=-csearch_path%3D{schema}")
    } else {
        format!("{db_url}?options=-csearch_path%3D{schema}")
    };
    let pool = AnyPoolOptions::new()
        .max_connections(4)
        .connect(&url_with_schema)
        .await
        .expect("connect with search_path");

    sqlx::query("CREATE EXTENSION IF NOT EXISTS pgcrypto")
        .execute(&pool)
        .await
        .ok();

    // The resolver's `fetch_grants` UNION also references `group_memberships`
    // for the group-grant arm; create a minimal stand-in so the query plans.
    // The B3-P1 cases only use direct operator grants.
    // `raw_sql`: the migration file holds several statements (a prepared
    // `query` rejects that on Postgres).
    sqlx::raw_sql(include_str!("../../../migrations/110_role_grants.sql"))
        .execute(&pool)
        .await
        .expect("apply migration 110 (role_grants)");
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS group_memberships (\
            group_id        UUID NOT NULL,\
            operator_email  TEXT NOT NULL\
         )",
    )
    .execute(&pool)
    .await
    .expect("create group_memberships stand-in");

    Some(pool)
}

/// Insert a direct operator grant at the given scope.
async fn insert_grant(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    email: &str,
    role: &str,
    scope_kind: &str,
    scope_id: &str,
) {
    let now = chrono::Utc::now().to_rfc3339();
    let sql = format!(
        "INSERT INTO role_grants \
         (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, \
          granted_by_email, granted_at) \
         VALUES ($1, 'operator', $2, $3, '{scope_kind}', $4, $5, $6::timestamptz) \
         ON CONFLICT (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id) DO NOTHING"
    );
    sqlx::query(&sql)
        .bind(tenant_id)
        .bind(email)
        .bind(role)
        .bind(scope_id)
        .bind("test-actor")
        .bind(&now)
        .execute(pool)
        .await
        .expect("insert grant");
}

async fn actions_for(
    pool: &sqlx::AnyPool,
    tenant: &str,
    email: &str,
    workspace_id: Uuid,
    project_id: Uuid,
) -> std::collections::HashSet<Action> {
    let resource = ResourceRef::Project {
        tenant_id: tenant.to_string(),
        workspace_id,
        project_id,
        cascade_tenant_admins: false,
    };
    effective_actions(pool, email, tenant, &resource)
        .await
        .expect("resolve effective actions")
}

#[tokio::test]
async fn project_viewer_can_read_observed_commands() {
    let Some(pool) = bootstrap_pool("project_viewer_can_read_observed_commands").await else {
        return;
    };
    let (tenant, email) = ("tenant-taskc-viewer", "viewer@example.com");
    let (workspace_id, project_id) = (Uuid::new_v4(), Uuid::new_v4());
    insert_grant(
        &pool,
        tenant,
        email,
        "ProjectViewer",
        "project",
        &project_id.to_string(),
    )
    .await;
    let actions = actions_for(&pool, tenant, email, workspace_id, project_id).await;
    assert!(actions.contains(&Action::ProjectEndpointAuditRead));
    pool.close().await;
}

#[tokio::test]
async fn ungranted_or_sibling_project_operator_is_denied() {
    let Some(pool) = bootstrap_pool("ungranted_or_sibling_project_operator_is_denied").await else {
        return;
    };
    let (tenant, email) = ("tenant-taskc-denied", "nobody@example.com");
    let (workspace_id, project_id, sibling) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    assert!(!actions_for(&pool, tenant, email, workspace_id, project_id)
        .await
        .contains(&Action::ProjectEndpointAuditRead));
    insert_grant(
        &pool,
        tenant,
        email,
        "ProjectViewer",
        "project",
        &sibling.to_string(),
    )
    .await;
    assert!(
        !actions_for(&pool, tenant, email, workspace_id, project_id)
            .await
            .contains(&Action::ProjectEndpointAuditRead),
        "a grant on a sibling project must not leak to this one"
    );
    // Same grant, other tenant: must not leak either.
    insert_grant(
        &pool,
        "tenant-other",
        email,
        "ProjectViewer",
        "project",
        &project_id.to_string(),
    )
    .await;
    assert!(!actions_for(&pool, tenant, email, workspace_id, project_id)
        .await
        .contains(&Action::ProjectEndpointAuditRead));
    pool.close().await;
}

#[tokio::test]
async fn workspace_admin_cascades_to_observed_commands() {
    let Some(pool) = bootstrap_pool("workspace_admin_cascades_to_observed_commands").await else {
        return;
    };
    let (tenant, email) = ("tenant-taskc-wsadmin", "wsadmin@example.com");
    let (workspace_id, project_id) = (Uuid::new_v4(), Uuid::new_v4());
    insert_grant(
        &pool,
        tenant,
        email,
        "WorkspaceAdmin",
        "workspace",
        &workspace_id.to_string(),
    )
    .await;
    assert!(actions_for(&pool, tenant, email, workspace_id, project_id)
        .await
        .contains(&Action::ProjectEndpointAuditRead));
    pool.close().await;
}
