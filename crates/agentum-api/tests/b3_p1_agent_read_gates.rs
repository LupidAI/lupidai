//! B3-P1 — the cross-tenant agent-read handlers (identity-model GET, schema
//! reads/config, audit-for-agent) now gate on the action-scoped resolver
//! (`scope_access::require_project_action_for_agent`) instead of being ungated
//! or `require_role`-only.
//!
//! `require_project_action_for_agent` is crate-private and needs a full
//! `AppState` (ClickHouse + agent resolver), so the full HTTP flow lives in the
//! `agentum-integration-tests` harness. Here we exercise the load-bearing seam
//! the handlers now call into — `scope_access::effective_actions` over a real
//! migrated `role_grants` table — and assert the three contract cases:
//!
//! 1. A `ProjectViewer` grant on the agent's project → the read actions
//!    (`ProjectAgentRead`, `ProjectAuditRead`) are in the effective set (the
//!    handler proceeds → 200).
//! 2. An operator with NO grant at that project → empty effective set → the
//!    action is absent (the handler 403s).
//! 3. A `WorkspaceAdmin` grant on the agent's PARENT workspace (no direct
//!    project grant) cascades the ProjectAdmin action set to the project plane
//!    → the read action is present (the handler proceeds → 200). This is the
//!    resolver-level analogue of the privileged-role bypass; the true
//!    superadmin/platform short-circuit happens in
//!    `require_project_action_for_agent` BEFORE this resolver and is covered by
//!    the `scope_access` unit tests + the integration harness.
//!
//! Gating: `TEST_DATABASE_URL` unset → the test prints a skip line and returns
//! cleanly (mirrors `tests/operator_role_grants.rs`).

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

    let schema = format!("test_b3p1_{}", Uuid::new_v4().simple());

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
    sqlx::query(include_str!("../../../migrations/110_role_grants.sql"))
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

#[tokio::test]
async fn granted_project_viewer_has_agent_read() {
    let pool = match bootstrap_pool("granted_project_viewer_has_agent_read").await {
        Some(p) => p,
        None => return,
    };

    let tenant = "tenant-b3p1-granted";
    let email = "viewer@example.com";
    let project_id = Uuid::new_v4();
    let workspace_id = Uuid::new_v4();

    insert_grant(
        &pool,
        tenant,
        email,
        "ProjectViewer",
        "project",
        &project_id.to_string(),
    )
    .await;

    let resource = ResourceRef::Project {
        tenant_id: tenant.to_string(),
        workspace_id,
        project_id,
        cascade_tenant_admins: false,
    };
    let actions = effective_actions(&pool, email, tenant, &resource)
        .await
        .expect("resolve effective actions");

    assert!(
        actions.contains(&Action::ProjectAgentRead),
        "ProjectViewer must grant ProjectAgentRead (identity-model/schema reads → 200)"
    );
    assert!(
        actions.contains(&Action::ProjectAuditRead),
        "ProjectViewer must grant ProjectAuditRead (audit-for-agent → 200)"
    );

    pool.close().await;
}

#[tokio::test]
async fn ungranted_operator_is_denied_agent_read() {
    let pool = match bootstrap_pool("ungranted_operator_is_denied_agent_read").await {
        Some(p) => p,
        None => return,
    };

    let tenant = "tenant-b3p1-ungranted";
    let email = "noaccess@example.com";
    let project_id = Uuid::new_v4();
    let workspace_id = Uuid::new_v4();

    // Grant exists only on a DIFFERENT project — must not leak to this one.
    insert_grant(
        &pool,
        tenant,
        email,
        "ProjectViewer",
        "project",
        &Uuid::new_v4().to_string(),
    )
    .await;

    let resource = ResourceRef::Project {
        tenant_id: tenant.to_string(),
        workspace_id,
        project_id,
        cascade_tenant_admins: false,
    };
    let actions = effective_actions(&pool, email, tenant, &resource)
        .await
        .expect("resolve effective actions");

    assert!(
        !actions.contains(&Action::ProjectAgentRead),
        "operator without a grant on this project must NOT have ProjectAgentRead (handler → 403)"
    );
    assert!(
        !actions.contains(&Action::ProjectAuditRead),
        "operator without a grant on this project must NOT have ProjectAuditRead (handler → 403)"
    );

    pool.close().await;
}

#[tokio::test]
async fn workspace_admin_cascades_to_agent_read() {
    let pool = match bootstrap_pool("workspace_admin_cascades_to_agent_read").await {
        Some(p) => p,
        None => return,
    };

    let tenant = "tenant-b3p1-wsadmin";
    let email = "wsadmin@example.com";
    let project_id = Uuid::new_v4();
    let workspace_id = Uuid::new_v4();

    // WorkspaceAdmin grant on the PARENT workspace — no direct project grant.
    // Derived rule 1 cascades `project_admin_actions()` (which includes the
    // read actions) to every project under the workspace.
    insert_grant(
        &pool,
        tenant,
        email,
        "WorkspaceAdmin",
        "workspace",
        &workspace_id.to_string(),
    )
    .await;

    let resource = ResourceRef::Project {
        tenant_id: tenant.to_string(),
        workspace_id,
        project_id,
        cascade_tenant_admins: false,
    };
    let actions = effective_actions(&pool, email, tenant, &resource)
        .await
        .expect("resolve effective actions");

    assert!(
        actions.contains(&Action::ProjectAgentRead),
        "WorkspaceAdmin (cascading) must reach ProjectAgentRead without a direct project grant"
    );
    assert!(
        actions.contains(&Action::ProjectAuditRead),
        "WorkspaceAdmin (cascading) must reach ProjectAuditRead without a direct project grant"
    );

    pool.close().await;
}
