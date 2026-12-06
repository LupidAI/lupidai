//! Test-side seeding helpers for workspace + project + role_grant rows.
//!
//! Every operator-plane URL is
//! `/api/v1/workspaces/{ws}/projects/{p}/...`, gated by `require_action()`.
//! Admin-HMAC tests have no `role_grants` rows by default — `effective_actions`
//! returns an empty `HashSet` and the gate 403s.
//!
//! This module seeds the minimum row set every such test needs: a single
//! `TenantOwner` grant at `scope_kind='tenant', scope_id=<tenant_id>` that
//! cascades to every workspace + project per `scope_access.rs::cascade_allowed`
//! + derived rule 1 (`WorkspaceOwner/Admin` → `ProjectAdmin` actions).
//!
//! The seeded workspace sets `cascade_tenant_admins = TRUE` so the
//! tenant-plane grant actually reaches workspace/project scopes (see
//! `scope_access.rs::cascade_allowed` at `:1076-1090`).
//!
//! The helpers are intentionally direct SQL (not HTTP) so they (a) don't
//! depend on the route reorg shipping first, (b) finish in microseconds, and
//! (c) don't bake in a URL shape the reorg is going to change.
//!
//! Every SQL string in this module uses unqualified table names — this is
//! intentional and relies on the caller having `SET search_path` to the
//! per-test schema (see `tests/integration.rs::setup_db` at `:80-83`). A
//! future helper that hard-codes `public.role_grants` would silently bypass
//! per-test isolation.

use std::sync::Arc;

use agentum_api::AppState;
use uuid::Uuid;

/// System tenant UUID — re-exported here so tests don't import from
/// `agentum-core::SYSTEM_TENANT_ID_STR` every time.
pub const SYSTEM_TENANT_ID: &str = "00000000-0000-0000-0000-000000000001";

/// HMAC secret used by every admin-HMAC test. Must match the `TestState`
/// `operator_secret_hex` in `tests/integration.rs:13-14`.
pub const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

/// Default admin email used when callers don't override.
pub const DEFAULT_ADMIN_EMAIL: &str = "test@agentum.dev";

/// Compute a valid `X-Agentum-Operator` header for the given `(email, role,
/// tenant_id)`. Payload format: `<email>|<role>|<tenant_id>|<window>` where
/// `window = unix_secs / 300`, matching `middleware/auth.rs` exactly.
///
/// Generic over `role` so tests can mint `admin` / `viewer` / etc. headers.
pub fn make_operator_header(email: &str, role: &str, tenant_id: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let secret = hex::decode(TEST_OPERATOR_SECRET_HEX).expect("valid hex");
    let window = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 300;
    let payload = format!("{email}|{role}|{tenant_id}|{window}");
    let mut mac = HmacSha256::new_from_slice(&secret).expect("HMAC accepts any key size");
    mac.update(payload.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{payload}.{sig}")
}

/// Convenience: build an admin HMAC header against `SYSTEM_TENANT_ID` for
/// `DEFAULT_ADMIN_EMAIL`. Equivalent to the legacy `make_admin_header()` in
/// `tests/integration.rs:21-37`.
pub fn make_admin_header() -> String {
    make_operator_header(DEFAULT_ADMIN_EMAIL, "admin", SYSTEM_TENANT_ID)
}

/// Seed a workspace + a `TenantOwner` role_grant for the given operator
/// email in one atomic test-setup call.
///
/// Returns `workspace_id` for use in URL paths like
/// `/api/v1/workspaces/{ws}/...`.
///
/// Inserts (all idempotent on unique-constraint conflict — `ON CONFLICT DO
/// NOTHING` so repeated calls in the same test schema are safe):
///   - `workspaces` row (slug auto-generated `ws-<uuid-suffix>`,
///     `cascade_tenant_admins=TRUE` so the tenant-plane grant cascades to
///     workspace + project scopes per `scope_access.rs::cascade_allowed`).
///   - `role_grants` row `(grantee_kind='operator', grantee_id=<email>,
///     role='TenantOwner', scope_kind='tenant', scope_id=<tenant_id>)`.
///
/// The tenant-scoped `TenantOwner` grant gives the operator effective
/// actions at the tenant plane. NOTE: rule 1 in
/// `scope_access.rs:1244-1248` only cascades to workspace + project planes
/// for `WorkspaceOwner` / `WorkspaceAdmin` grants — NOT `TenantOwner`.
/// Callers that need project-plane effective actions should use
/// `seed_workspace_project_for_admin` (which seeds both a `TenantOwner`
/// tenant-scoped grant AND a `WorkspaceOwner` workspace-scoped grant).
///
/// Tests that need a finer-grained role (e.g. `WorkspaceViewer`) should
/// call `seed_workspace_for_admin` for the scaffold then add their own
/// targeted `role_grants` row with the SQL pattern shown at
/// `ws36_endpoint_audit_scope.rs:235-256`.
pub async fn seed_workspace_for_admin(
    // SQL strings here use unqualified table names — relies on caller's
    // `SET search_path` per per-test schema isolation in `setup_db`.
    pool: &sqlx::AnyPool,
    admin_email: &str,
    tenant_id: Option<&str>,
) -> Result<Uuid, sqlx::Error> {
    let tenant_id = tenant_id.unwrap_or(SYSTEM_TENANT_ID);
    let workspace_id = Uuid::new_v4();
    let slug = format!("ws-{}", workspace_id.simple());

    // The workspaces.tenant_id FK requires the tenant row to exist; the system
    // tenant is seeded by migration 005, custom tenants are caller-seeded
    // (mirrors `ws_v2_02::seed_scope_on_tier`).
    //
    // `cascade_tenant_admins = TRUE` is load-bearing: tenant-plane grants
    // only reach workspace/project resources when this flag is set (see
    // `scope_access.rs::cascade_allowed` at `:1076-1090`).
    sqlx::query(
        "INSERT INTO workspaces \
            (workspace_id, tenant_id, name, slug, cascade_tenant_admins, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, TRUE, $5) ON CONFLICT DO NOTHING",
    )
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(&slug)
    .bind(&slug)
    .bind(admin_email)
    .execute(pool)
    .await?;

    // grantee_kind/scope_kind are ENUM types (mig 110); bare string literals
    // auto-coerce. Match the exemplar at `ws_v2_02::seed_workspace_owner_grant`.
    sqlx::query(
        "INSERT INTO role_grants \
            (grant_id, tenant_id, grantee_kind, grantee_id, role, scope_kind, \
             scope_id, granted_by_email) \
         VALUES ($1::uuid, $2, 'operator', $3, 'TenantOwner', 'tenant', $2, $3) \
         ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(admin_email)
    .execute(pool)
    .await?;

    Ok(workspace_id)
}

/// Seed a workspace AND the
/// workspace-scoped `WorkspaceOwner` role_grant required by the atomic
/// `POST /workspaces/{ws}/projects` endpoint (action
/// `WorkspaceProjectCreate`). Returns just the `workspace_id`; the
/// project + agent are then minted via the HTTP atomic-create handler.
///
/// Use this in place of `seed_workspace_project_for_admin` for tests
/// that need to create the project + agent through the API (e.g. to
/// exercise the keypair/encryption path, scoped-key minting, or any
/// other invariant that runs in `create_project`'s transaction).
pub async fn seed_workspace_with_owner_grant(
    pool: &sqlx::AnyPool,
    admin_email: &str,
    tenant_id: Option<&str>,
) -> Result<Uuid, sqlx::Error> {
    let tenant_id = tenant_id.unwrap_or(SYSTEM_TENANT_ID);
    let workspace_id = seed_workspace_for_admin(pool, admin_email, Some(tenant_id)).await?;

    // Workspace-scoped WorkspaceOwner grant — directly grants
    // `WorkspaceProjectCreate` on this workspace (see
    // `scope_access.rs::role_action_map` for the WorkspaceOwner set).
    sqlx::query(
        "INSERT INTO role_grants \
            (grant_id, tenant_id, grantee_kind, grantee_id, role, scope_kind, \
             scope_id, granted_by_email) \
         VALUES ($1::uuid, $2, 'operator', $3, 'WorkspaceOwner', 'workspace', \
                 $4, $3) \
         ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(admin_email)
    .bind(workspace_id.to_string())
    .execute(pool)
    .await?;

    Ok(workspace_id)
}

/// Seed a workspace AND a project (with auto-generated `agent_id` placeholder
/// satisfying `projects.agent_id NOT NULL` per migration 132). Returns
/// `(workspace_id, project_id)`. `agent_id` is a fresh UUID and is NOT
/// associated with any `agents` row — use `seed_workspace_project_agent_for_admin`
/// when the test actually needs an agent row.
///
/// Seeds TWO grants — a tenant-scoped `TenantOwner` and a workspace-scoped
/// `WorkspaceOwner` — so the operator has effective actions at both tenant
/// and project planes via rule 1 cascade (which only fires for
/// `WorkspaceOwner`/`WorkspaceAdmin` grants per `scope_access.rs:1244-1248`,
/// NOT `TenantOwner`).
///
/// Useful for tests that target `/workspaces/{ws}/projects/{p}/...` surfaces
/// where the path doesn't include an `:agent_id` segment (e.g. project
/// metadata, project usage, project access).
pub async fn seed_workspace_project_for_admin(
    pool: &sqlx::AnyPool,
    admin_email: &str,
    tenant_id: Option<&str>,
) -> Result<(Uuid, Uuid), sqlx::Error> {
    let tenant_id = tenant_id.unwrap_or(SYSTEM_TENANT_ID);
    let workspace_id = seed_workspace_for_admin(pool, admin_email, Some(tenant_id)).await?;
    let project_id = Uuid::new_v4();
    let slug = format!("proj-{}", project_id.simple());
    let placeholder_agent_id = Uuid::new_v4().to_string();

    sqlx::query(
        "INSERT INTO projects \
            (project_id, workspace_id, tenant_id, name, slug, archetype, \
             agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, $7) \
         ON CONFLICT DO NOTHING",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(&slug)
    .bind(&slug)
    .bind(&placeholder_agent_id)
    .bind(admin_email)
    .execute(pool)
    .await?;

    // Workspace-scoped WorkspaceOwner grant. Required because rule 1
    // (`scope_access.rs:1244-1248`) only cascades to project-plane actions
    // from `WorkspaceOwner` / `WorkspaceAdmin` grants — `TenantOwner` alone
    // does not reach the project plane.
    sqlx::query(
        "INSERT INTO role_grants \
            (grant_id, tenant_id, grantee_kind, grantee_id, role, scope_kind, \
             scope_id, granted_by_email) \
         VALUES ($1::uuid, $2, 'operator', $3, 'WorkspaceOwner', 'workspace', \
                 $4, $3) \
         ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(admin_email)
    .bind(workspace_id.to_string())
    .execute(pool)
    .await?;

    Ok((workspace_id, project_id))
}

/// Seed workspace + project + an actual `agents` row, all linked
/// (`projects.agent_id == agents.agent_id`). Returns `(workspace_id,
/// project_id, agent_id)`. The agent row carries a placeholder
/// `public_key_pem` and empty `private_key_enc` — DO NOT use this helper if
/// the test needs to verify the EdDSA keypair or AES-GCM-AAD encryption ran
/// (use `POST /workspaces/{ws}/projects` instead — see `ws_v2_02`).
///
/// Seeds TWO grants — a tenant-scoped `TenantOwner` and a workspace-scoped
/// `WorkspaceOwner` — so the operator has effective actions at both tenant
/// and project planes via rule 1 cascade (which only fires for
/// `WorkspaceOwner`/`WorkspaceAdmin` grants per `scope_access.rs:1244-1248`,
/// NOT `TenantOwner`).
pub async fn seed_workspace_project_agent_for_admin(
    pool: &sqlx::AnyPool,
    admin_email: &str,
    tenant_id: Option<&str>,
    agent_name: &str,
) -> Result<(Uuid, Uuid, Uuid), sqlx::Error> {
    let tenant_id = tenant_id.unwrap_or(SYSTEM_TENANT_ID);
    let workspace_id = seed_workspace_for_admin(pool, admin_email, Some(tenant_id)).await?;

    let project_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();
    let proj_slug = format!("proj-{}", project_id.simple());

    sqlx::query(
        "INSERT INTO projects \
            (project_id, workspace_id, tenant_id, name, slug, archetype, \
             agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, $7) \
         ON CONFLICT DO NOTHING",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(&proj_slug)
    .bind(&proj_slug)
    .bind(agent_id.to_string())
    .bind(admin_email)
    .execute(pool)
    .await?;

    sqlx::query(
        "INSERT INTO agents \
            (agent_id, tenant_id, name, owner_email, public_key_pem, \
             private_key_enc, project_id) \
         VALUES ($1, $2, $3, $4, \
                 '-----BEGIN PUBLIC KEY-----\nplaceholder\n-----END PUBLIC KEY-----', \
                 '', $5::uuid) \
         ON CONFLICT DO NOTHING",
    )
    .bind(agent_id.to_string())
    .bind(tenant_id)
    .bind(agent_name)
    .bind(admin_email)
    .bind(project_id.to_string())
    .execute(pool)
    .await?;

    // Workspace-scoped WorkspaceOwner grant. Required because rule 1
    // (`scope_access.rs:1244-1248`) only cascades to project-plane actions
    // from `WorkspaceOwner` / `WorkspaceAdmin` grants — `TenantOwner` alone
    // does not reach the project plane.
    sqlx::query(
        "INSERT INTO role_grants \
            (grant_id, tenant_id, grantee_kind, grantee_id, role, scope_kind, \
             scope_id, granted_by_email) \
         VALUES ($1::uuid, $2, 'operator', $3, 'WorkspaceOwner', 'workspace', \
                 $4, $3) \
         ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(admin_email)
    .bind(workspace_id.to_string())
    .execute(pool)
    .await?;

    Ok((workspace_id, project_id, agent_id))
}

/// Standard test setup: build app state, start a server, seed admin
/// workspace + project, return everything tests need to drive the
/// `/api/v1/workspaces/{ws}/projects/{p}/...` surface.
///
/// The setup function does NOT create an agent — the canonical creation path
/// is `POST /workspaces/{ws}/projects` (which mints the agent atomically per
/// `ws_v2_02_atomic_create_project.rs`). For tests that need a pre-existing
/// agent without going through the HTTP path, call
/// `seed_workspace_project_agent_for_admin` separately.
pub struct AdminSetup {
    pub state: Arc<AppState>,
    pub http: reqwest::Client,
    pub base: String,
    pub admin_email: String,
    pub tenant_id: String,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    /// Held to keep the test server alive. Dropping this sends shutdown.
    pub _shutdown: tokio::sync::oneshot::Sender<()>,
}

/// Build the standard admin setup against the system tenant. Bring-your-own
/// `setup_db`/`build_test_state`/`start_server` is intentional — those
/// helpers stay in `tests/integration.rs` (and per-test files) because the
/// test schema lifecycle is per-test by design.
///
/// Callers pass the three factories as fn pointers so this module has zero
/// dependency on the host test file. Rust integration tests can't import
/// from peer test files, and moving the harness into `src/` is a larger
/// refactor deferred to a follow-up.
pub async fn standard_admin_setup<F1, F2, F3, Fut1, Fut2, Fut3>(
    setup_db: F1,
    build_test_state: F2,
    start_server: F3,
) -> Result<AdminSetup, sqlx::Error>
where
    F1: FnOnce() -> Fut1,
    F2: FnOnce(sqlx::AnyPool) -> Fut2,
    F3: FnOnce(Arc<AppState>) -> Fut3,
    Fut1: std::future::Future<Output = sqlx::AnyPool>,
    Fut2: std::future::Future<Output = Arc<AppState>>,
    Fut3: std::future::Future<Output = (String, tokio::sync::oneshot::Sender<()>)>,
{
    let pool = setup_db().await;
    let state = build_test_state(pool.clone()).await;
    let (workspace_id, project_id) =
        seed_workspace_project_for_admin(&pool, DEFAULT_ADMIN_EMAIL, None).await?;
    let (base, _shutdown) = start_server(state.clone()).await;

    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "X-Agentum-Operator",
        reqwest::header::HeaderValue::from_str(&make_admin_header())
            .expect("header value is ASCII"),
    );
    let http = reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .expect("client builds");

    Ok(AdminSetup {
        state,
        http,
        base,
        admin_email: DEFAULT_ADMIN_EMAIL.to_string(),
        tenant_id: SYSTEM_TENANT_ID.to_string(),
        workspace_id,
        project_id,
        _shutdown,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Smoke: `make_admin_header()` is a thin wrapper over
    /// `make_operator_header(DEFAULT_ADMIN_EMAIL, "admin", SYSTEM_TENANT_ID)`.
    /// Both must produce byte-identical output for the same time window.
    #[test]
    fn make_admin_header_matches_generic_form() {
        let a = make_admin_header();
        let b = make_operator_header(DEFAULT_ADMIN_EMAIL, "admin", SYSTEM_TENANT_ID);
        assert_eq!(a, b);
    }
}
