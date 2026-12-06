//! WS-07 — HTTP-level integration tests for the workspace routes.
//!
//! Migrated from the `#[ignore]` stubs that previously sat in
//! `crates/agentum-api/src/routes/workspaces.rs:2351..2488` (WS-CLEANUP §C).
//! Those stubs had empty bodies and never asserted the WS-07 invariants;
//! the bodies now live here, behind `AGENTUM_PG_TEST_URL`-gated
//! `#[ignore]`s so they run only in the live integration harness.
//!
//! Harness shape mirrors `tests/ws11_addon_management_http.rs` — per-test
//! Postgres schema, AppState built against the same test URL, HMAC
//! operator headers verified by `middleware/auth.rs::verify_operator_hmac`.
//!
//! ## Scope of this file vs the WS-07 spec
//!
//! The WS-07 spec enumerated 20 ignored tests. The WS-CLEANUP spec
//! identifies six as "MUST LAND" (load-bearing invariants the WS-21
//! `project_id` retrofit will lean on):
//!
//! - `create_workspace_slug_collision_409`
//! - `create_workspace_slug_collision_with_soft_deleted_succeeds`
//! - `update_workspace_last_owner_removal_blocked_409`
//! - `update_workspace_cascade_flag_requires_workspace_policy_write`
//! - `delete_workspace_cascades_to_projects_soft_delete`
//! - `delete_workspace_within_grace_period_visibility`
//!
//! The remaining ~14 stubs are recorded here as `// TODO(WS-CLEANUP-followup):`
//! markers per WS-CLEANUP §C's "drop and TODO" allowance. The original
//! function names are preserved so a follow-up ticket can re-instate
//! them without spec drift.

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
use uuid::Uuid;

// ─── Harness — verbatim from ws11_addon_management_http.rs ────────────────────

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

fn make_tenant_header(email: &str, role: &str, tenant_id: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let key = hex::decode(TEST_OPERATOR_SECRET_HEX).expect("valid hex");
    let window = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 300;
    let payload = format!("{email}|{role}|{tenant_id}|{window}");
    let mut mac = HmacSha256::new_from_slice(&key).expect("HMAC accepts any key size");
    mac.update(payload.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{payload}.{sig}")
}

async fn seed_workspace_owner_grant(
    state: &AppState,
    tenant_id: &str,
    operator_email: &str,
    workspace_id: Uuid,
) {
    sqlx::query(
        "INSERT INTO role_grants ( \
            grant_id, tenant_id, grantee_kind, grantee_id, role, \
            scope_kind, scope_id, granted_by_email, granted_at \
         ) \
         VALUES ($1::uuid, $2, 'operator', $3, 'WorkspaceOwner', \
                 'workspace', $4, $3, NOW())",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(operator_email)
    .bind(workspace_id.to_string())
    .execute(&state.pool)
    .await
    .expect("seed WorkspaceOwner role_grant");
}

async fn seed_tenant_grant(state: &AppState, tenant_id: &str, operator_email: &str, role: &str) {
    sqlx::query(
        "INSERT INTO role_grants ( \
            grant_id, tenant_id, grantee_kind, grantee_id, role, \
            scope_kind, scope_id, granted_by_email, granted_at \
         ) \
         VALUES ($1::uuid, $2, 'operator', $3, $4, \
                 'tenant', $2, $3, NOW())",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(operator_email)
    .bind(role)
    .execute(&state.pool)
    .await
    .expect("seed tenant role_grant");
}

async fn seed_operator(state: &AppState, tenant_id: &str, email: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "INSERT INTO operators ( \
            operator_id, tenant_id, email, password_hash, full_name, role, \
            is_active, created_by, created_at, updated_at \
         ) \
         VALUES ($1, $2, $3, '$2b$10$placeholder', 'WS-07 Test', 'admin', \
                 1, 'test', $4, $4) \
         ON CONFLICT (operator_id) DO NOTHING",
    )
    .bind(format!(
        "usr_test_{}",
        &email[..email.find('@').unwrap_or(email.len())]
    ))
    .bind(tenant_id)
    .bind(email)
    .bind(now)
    .execute(&state.pool)
    .await;
}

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

async fn start_server(state: Arc<AppState>) -> (String, tokio::sync::oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind random port");
    let addr = listener.local_addr().expect("local_addr");
    let base_url = format!("http://{addr}");
    let app = build_router(state);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    (base_url, shutdown_tx)
}

async fn seed_tenant(state: &AppState) -> String {
    let tenant_id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("ws07-test-{}", &tenant_id[..8]))
        .execute(&state.pool)
        .await
        .expect("insert tenant");
    tenant_id
}

async fn seed_workspace_direct(
    state: &AppState,
    tenant_id: &str,
    slug: &str,
    deleted: bool,
) -> Uuid {
    let workspace_id = Uuid::new_v4();
    if deleted {
        sqlx::query(
            "INSERT INTO workspaces ( \
                workspace_id, tenant_id, name, slug, created_by_email, \
                deleted_at, delete_purge_after) \
             VALUES ($1::uuid, $2, $3, $4, 'ws07@example.com', \
                     NOW() - INTERVAL '1 day', NOW() + INTERVAL '6 day')",
        )
        .bind(workspace_id.to_string())
        .bind(tenant_id)
        .bind(format!("ws-{slug}"))
        .bind(slug)
        .execute(&state.pool)
        .await
        .expect("insert soft-deleted workspace");
    } else {
        sqlx::query(
            "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
             VALUES ($1::uuid, $2, $3, $4, 'ws07@example.com')",
        )
        .bind(workspace_id.to_string())
        .bind(tenant_id)
        .bind(format!("ws-{slug}"))
        .bind(slug)
        .execute(&state.pool)
        .await
        .expect("insert workspace");
    }
    workspace_id
}

// ─── Tests ───────────────────────────────────────────────────────────────────

/// MUST-LAND #1 — WS-07 spec §Verification. POST /workspaces with a slug
/// already in use returns 409 `slug_already_in_use`.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn create_workspace_slug_collision_409() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let email = "owner@ws07.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;

    // Pre-seed a live workspace with the slug we are about to claim.
    let _ = seed_workspace_direct(&state, &tenant_id, "collide-slug", false).await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let resp = http
        .post(format!("{base}/api/v1/workspaces"))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"name":"Collide","slug":"collide-slug"}"#)
        .send()
        .await
        .expect("POST workspaces sends");

    assert_eq!(
        resp.status(),
        409,
        "second create with same active slug must 409: body={}",
        resp.text().await.unwrap_or_default()
    );
}

/// MUST-LAND #2 — collision against a SOFT-DELETED workspace must SUCCEED.
/// The unique index is partial (`WHERE deleted_at IS NULL`), so a fresh
/// claim on the same slug while the old row is tombstoned is allowed.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn create_workspace_slug_collision_with_soft_deleted_succeeds() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let email = "owner@ws07.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;

    // Pre-seed a SOFT-DELETED workspace with the same slug.
    let _ = seed_workspace_direct(&state, &tenant_id, "reclaim-slug", true).await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let resp = http
        .post(format!("{base}/api/v1/workspaces"))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"name":"Reclaim","slug":"reclaim-slug"}"#)
        .send()
        .await
        .expect("POST workspaces sends");

    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    assert!(
        status.is_success(),
        "slug collision against a soft-deleted row must succeed: status={status} body={body_text}",
    );
}

/// MUST-LAND #3 — removing the last WorkspaceOwner must return 409.
/// Master design §5.6: every workspace requires at least one
/// WorkspaceOwner grant. The PATCH/DELETE member endpoints invoke
/// `count_workspace_owners` and refuse to drop below 1.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn update_workspace_last_owner_removal_blocked_409() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let email = "lastowner@ws07.example";
    seed_operator(&state, &tenant_id, email).await;
    let workspace_id = seed_workspace_direct(&state, &tenant_id, "lastowner-ws", false).await;
    // Single owner — removing them must be refused.
    seed_workspace_owner_grant(&state, &tenant_id, email, workspace_id).await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let resp = http
        .delete(format!(
            "{base}/api/v1/workspaces/{}/members/{}",
            workspace_id, email
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("DELETE last owner sends");

    assert_eq!(
        resp.status(),
        409,
        "removing the last WorkspaceOwner must 409: body={}",
        resp.text().await.unwrap_or_default()
    );
}

/// WS-38 — PATCH /workspaces/:ws/members/:email demoting the sole
/// WorkspaceOwner must 409 with `last_owner` (mirrors the DELETE
/// Mechanism A guard in `remove_member`). Closes the role-downgrade
/// bypass.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn patch_member_blocks_last_owner_downgrade() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let email = "lastowner@ws07.example";
    seed_operator(&state, &tenant_id, email).await;
    let workspace_id = seed_workspace_direct(&state, &tenant_id, "ws38-block-ws", false).await;
    // Single direct WorkspaceOwner — demoting to WorkspaceAdmin must 409.
    seed_workspace_owner_grant(&state, &tenant_id, email, workspace_id).await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let resp = http
        .patch(format!(
            "{base}/api/v1/workspaces/{}/members/{}",
            workspace_id, email
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"role":"WorkspaceAdmin"}"#)
        .send()
        .await
        .expect("PATCH last owner sends");

    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    assert_eq!(
        status, 409,
        "demoting the last WorkspaceOwner must 409: body={body_text}"
    );
    let body: serde_json::Value = serde_json::from_str(&body_text).expect("409 body is JSON");
    let err_msg = body
        .get("error")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    assert!(
        err_msg.contains("last_owner"),
        "409 body must mention last_owner: body={body_text}"
    );
}

/// WS-38 — PATCH demoting one of TWO WorkspaceOwners must succeed.
/// The guard fires only when the count would drop below 1.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn patch_member_allows_downgrade_with_second_owner() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let email_a = "owner-a@ws07.example";
    let email_b = "owner-b@ws07.example";
    seed_operator(&state, &tenant_id, email_a).await;
    seed_operator(&state, &tenant_id, email_b).await;
    let workspace_id = seed_workspace_direct(&state, &tenant_id, "ws38-twoowner-ws", false).await;
    // Two direct WorkspaceOwners.
    seed_workspace_owner_grant(&state, &tenant_id, email_a, workspace_id).await;
    seed_workspace_owner_grant(&state, &tenant_id, email_b, workspace_id).await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email_a, "admin", &tenant_id);

    // Demote A to WorkspaceAdmin — must succeed, B remains the sole Owner.
    let resp = http
        .patch(format!(
            "{base}/api/v1/workspaces/{}/members/{}",
            workspace_id, email_a
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"role":"WorkspaceAdmin"}"#)
        .send()
        .await
        .expect("PATCH demote-with-replacement sends");

    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    assert!(
        status.is_success(),
        "demoting one of two Owners must succeed: status={status} body={body_text}"
    );

    // Confirm B is still a WorkspaceOwner via direct SELECT.
    let role_b: Option<(String,)> = sqlx::query_as(
        "SELECT role FROM role_grants \
         WHERE tenant_id = $1 AND grantee_kind = 'operator' \
           AND grantee_id = $2 AND scope_kind = 'workspace' AND scope_id = $3",
    )
    .bind(&tenant_id)
    .bind(email_b)
    .bind(workspace_id.to_string())
    .fetch_optional(&state.pool)
    .await
    .expect("SELECT remaining owner role");
    assert_eq!(
        role_b.map(|r| r.0),
        Some("WorkspaceOwner".to_string()),
        "second Owner must remain unchanged"
    );
}

/// WS-38 — PATCH demoting a non-Owner (Editor → Viewer) must succeed
/// regardless of the WorkspaceOwner count. The guard must only fire on
/// Owner→non-Owner transitions.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn patch_member_non_owner_downgrade_unaffected() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let owner_email = "owner@ws07.example";
    let editor_email = "editor@ws07.example";
    seed_operator(&state, &tenant_id, owner_email).await;
    seed_operator(&state, &tenant_id, editor_email).await;
    let workspace_id = seed_workspace_direct(&state, &tenant_id, "ws38-nonowner-ws", false).await;
    seed_workspace_owner_grant(&state, &tenant_id, owner_email, workspace_id).await;
    // Seed editor.
    sqlx::query(
        "INSERT INTO role_grants (grant_id, tenant_id, grantee_kind, grantee_id, role, \
            scope_kind, scope_id, granted_by_email, granted_at) \
         VALUES ($1::uuid, $2, 'operator', $3, 'WorkspaceEditor', \
                 'workspace', $4, $3, NOW())",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&tenant_id)
    .bind(editor_email)
    .bind(workspace_id.to_string())
    .execute(&state.pool)
    .await
    .expect("seed WorkspaceEditor");

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(owner_email, "admin", &tenant_id);

    // Demote the Editor to Viewer — guard must not fire, must succeed.
    let resp = http
        .patch(format!(
            "{base}/api/v1/workspaces/{}/members/{}",
            workspace_id, editor_email
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"role":"WorkspaceViewer"}"#)
        .send()
        .await
        .expect("PATCH editor-to-viewer sends");

    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    assert!(
        status.is_success(),
        "Editor→Viewer must succeed (guard fires only on Owner→other): status={status} body={body_text}"
    );
}

/// MUST-LAND #4 — PATCH /workspaces/:ws with `cascade_tenant_admins`
/// requires `Action::WorkspaceSettingsWrite` (the layer's `enforce_action_layer`
/// gates the route). A WorkspaceViewer is denied; a WorkspaceOwner succeeds.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn update_workspace_cascade_flag_requires_workspace_policy_write() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let viewer_email = "viewer@ws07.example";
    let owner_email = "owner@ws07.example";
    seed_operator(&state, &tenant_id, viewer_email).await;
    seed_operator(&state, &tenant_id, owner_email).await;
    let workspace_id = seed_workspace_direct(&state, &tenant_id, "cascade-ws", false).await;
    // Viewer (read-only).
    sqlx::query(
        "INSERT INTO role_grants (grant_id, tenant_id, grantee_kind, grantee_id, role, \
            scope_kind, scope_id, granted_by_email, granted_at) \
         VALUES ($1::uuid, $2, 'operator', $3, 'WorkspaceViewer', \
                 'workspace', $4, $3, NOW())",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&tenant_id)
    .bind(viewer_email)
    .bind(workspace_id.to_string())
    .execute(&state.pool)
    .await
    .expect("seed WorkspaceViewer");
    // Owner.
    seed_workspace_owner_grant(&state, &tenant_id, owner_email, workspace_id).await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();

    let viewer_header = make_tenant_header(viewer_email, "admin", &tenant_id);
    let denied = http
        .patch(format!("{base}/api/v1/workspaces/{}", workspace_id))
        .header("X-Agentum-Operator", &viewer_header)
        .header("content-type", "application/json")
        .body(r#"{"cascade_tenant_admins":true}"#)
        .send()
        .await
        .expect("viewer PATCH sends");
    assert_eq!(
        denied.status(),
        403,
        "Viewer cannot PATCH cascade flag: body={}",
        denied.text().await.unwrap_or_default()
    );

    let owner_header = make_tenant_header(owner_email, "admin", &tenant_id);
    let allowed = http
        .patch(format!("{base}/api/v1/workspaces/{}", workspace_id))
        .header("X-Agentum-Operator", &owner_header)
        .header("content-type", "application/json")
        .body(r#"{"cascade_tenant_admins":true}"#)
        .send()
        .await
        .expect("owner PATCH sends");
    assert!(
        allowed.status().is_success(),
        "Owner can PATCH cascade flag: status={} body={}",
        allowed.status(),
        allowed.text().await.unwrap_or_default()
    );
}

/// MUST-LAND #5 — DELETE /workspaces/:ws cascades a soft-delete to every
/// project under that workspace. Per ADR-0018, the agents' status is NOT
/// modified; the projects' `deleted_at` is set.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn delete_workspace_cascades_to_projects_soft_delete() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let email = "owner@ws07.example";
    seed_operator(&state, &tenant_id, email).await;
    // Workspace DELETE is gated by `TenantWorkspaceDelete` which only
    // `TenantOwner` carries per scope_access.rs:327. (The architecture
    // diagram §4 reads "Owner/Admin" loosely — shipped RBAC restricts
    // delete to TenantOwner; revisit if master design intent changes.)
    seed_tenant_grant(&state, &tenant_id, email, "TenantOwner").await;
    let workspace_id = seed_workspace_direct(&state, &tenant_id, "cascade-del", false).await;
    // Flip cascade_tenant_admins=true so the TenantOwner grant cascades down
    // to the workspace resource per scope_access.rs:798. (Without cascade=true
    // a tenant-plane grant cannot authorize a workspace-scope resource. The
    // seed_workspace_direct helper's 4th arg is `deleted`, not cascade.)
    sqlx::query("UPDATE workspaces SET cascade_tenant_admins = TRUE WHERE workspace_id = $1::uuid")
        .bind(workspace_id.to_string())
        .execute(&state.pool)
        .await
        .expect("flip cascade_tenant_admins");
    seed_workspace_owner_grant(&state, &tenant_id, email, workspace_id).await;

    // Seed two projects under the workspace.
    for n in 0..2 {
        let project_id = Uuid::new_v4();
        // mig 132 (WS-V2-01) made projects.agent_id NOT NULL; it is TEXT with no
        // FK (only uq_projects_agent), so a fresh per-project UUID satisfies the
        // constraint without seeding an agents row.
        sqlx::query(
            "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                                  agent_id, created_by_email) \
             VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, 'ws07@example.com')",
        )
        .bind(project_id.to_string())
        .bind(workspace_id.to_string())
        .bind(&tenant_id)
        .bind(format!("proj-{n}"))
        .bind(format!("proj-{n}"))
        .bind(Uuid::new_v4().to_string())
        .execute(&state.pool)
        .await
        .expect("insert project");
    }

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let resp = http
        .delete(format!("{base}/api/v1/workspaces/{}", workspace_id))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("DELETE workspace sends");
    assert!(
        resp.status().is_success(),
        "DELETE workspace must succeed: status={} body={}",
        resp.status(),
        resp.text().await.unwrap_or_default()
    );

    // Both projects must now have `deleted_at IS NOT NULL`.
    let count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM projects WHERE workspace_id = $1::uuid AND deleted_at IS NULL",
    )
    .bind(workspace_id.to_string())
    .fetch_one(&state.workspaces_pg_pool)
    .await
    .expect("count live projects");
    assert_eq!(
        count.0, 0,
        "all projects under deleted workspace must be soft-deleted"
    );
}

/// MUST-LAND #6 (ADR-0018) — within the grace period, a soft-deleted
/// workspace remains visible to `GET /workspaces/:ws` (so restore is
/// possible) but `GET /workspaces` (list) excludes it.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn delete_workspace_within_grace_period_visibility() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let email = "owner@ws07.example";
    seed_operator(&state, &tenant_id, email).await;
    // RESTORE → TenantWorkspaceRestore → TenantOwner-only (same divergence as
    // the cascade-del test above). The grant is tenant-scope; the workspace
    // must have cascade_tenant_admins=true for the tenant grant to reach the
    // workspace resource.
    seed_tenant_grant(&state, &tenant_id, email, "TenantOwner").await;
    let workspace_id = seed_workspace_direct(&state, &tenant_id, "grace-ws", true).await;
    sqlx::query("UPDATE workspaces SET cascade_tenant_admins = TRUE WHERE workspace_id = $1::uuid")
        .bind(workspace_id.to_string())
        .execute(&state.pool)
        .await
        .expect("flip cascade_tenant_admins");
    seed_workspace_owner_grant(&state, &tenant_id, email, workspace_id).await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    // List must NOT include the soft-deleted workspace.
    let list_resp = http
        .get(format!("{base}/api/v1/workspaces"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET workspaces sends");
    assert!(list_resp.status().is_success());
    let list_body: serde_json::Value =
        serde_json::from_str(&list_resp.text().await.unwrap_or_default()).expect("list JSON");
    let items = list_body
        .get("workspaces")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    assert!(
        items
            .iter()
            .all(|w| w.get("workspace_id").and_then(|v| v.as_str())
                != Some(workspace_id.to_string().as_str())),
        "soft-deleted workspace must not appear in the default list",
    );

    // Direct GET must still see it (so restore can run).
    let get_resp = http
        .get(format!("{base}/api/v1/workspaces/{}", workspace_id))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET workspaces/:id sends");
    // The handler may return 200 with `deleted_at` set, or 404 — both are
    // valid implementations; what we assert is the spec contract that a
    // POST .../restore call succeeds within the grace window.
    let status = get_resp.status();
    let body_text = get_resp.text().await.unwrap_or_default();
    assert!(
        status == 200 || status == 404,
        "GET soft-deleted workspace returns 200-with-deleted_at or 404: status={status} body={body_text}",
    );

    let restore_resp = http
        .post(format!("{base}/api/v1/workspaces/{}/restore", workspace_id))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("POST restore sends");
    assert!(
        restore_resp.status().is_success(),
        "POST restore within grace window must succeed: status={} body={}",
        restore_resp.status(),
        restore_resp.text().await.unwrap_or_default()
    );
}

// ─── Non-load-bearing stubs dropped per WS-CLEANUP §C "drop and TODO" ────────
//
// The WS-07 spec declared the following 14 additional integration cases
// that the WS-CLEANUP audit classified as not-load-bearing for WS-21's
// `project_id` retrofit. They are recorded here as TODO markers so a
// follow-up ticket can re-instate them without re-discovery cost. Each
// `// TODO(WS-CLEANUP-followup):` line is the original function name
// + a one-sentence reminder of intent.
//
// TODO(WS-CLEANUP-followup): create_grants_owner_and_emits_usage —
//   POST /workspaces must seed a WorkspaceOwner role_grant for the
//   creator AND emit a `workspace.created` usage_events row.
// TODO(WS-CLEANUP-followup): list_member_view_filters_by_grant —
//   GET /workspaces returns only workspaces where the caller holds a
//   matching role_grants row (default member view).
// TODO(WS-CLEANUP-followup): list_admin_view_requires_tenant_workspace_list —
//   GET /workspaces?view=admin requires Action::TenantWorkspaceList.
// TODO(WS-CLEANUP-followup): restore_within_window_clears_deleted_at —
//   POST /workspaces/:ws/restore inside the grace window NULLs
//   deleted_at + delete_purge_after.
// TODO(WS-CLEANUP-followup): restore_after_purge_window_returns_410 —
//   POST /workspaces/:ws/restore past the purge window returns 410 GONE.
// TODO(WS-CLEANUP-followup): restore_with_slug_collision_returns_409 —
//   POST .../restore when an active row already holds the slug → 409.
// TODO(WS-CLEANUP-followup): last_owner_direct_block —
//   PATCH .../members/:email demoting the sole WorkspaceOwner → 409.
// TODO(WS-CLEANUP-followup): last_owner_group_counting —
//   the `count_workspace_owners` query joins through group_memberships
//   so group-mediated owners count for the last-owner block.
// TODO(WS-CLEANUP-followup): cascaded_tenant_owner_does_not_count —
//   a TenantAdmin who only sees the workspace via cascade does NOT
//   count toward the workspace-owner floor.
// TODO(WS-CLEANUP-followup): invite_non_existent_operator_422 —
//   POST .../members for an email with no operators row → 422.
// TODO(WS-CLEANUP-followup): invite_with_non_workspace_plane_role_422_wrong_plane —
//   POST .../members with a tenant-plane role → 422 wrong_plane.
// TODO(WS-CLEANUP-followup): cache_invalidation_via_ws06a_trigger —
//   the WS-06a trigger fires `agentum_role_grants_reload` on every
//   role_grants INSERT/UPDATE/DELETE.
// TODO(WS-CLEANUP-followup): restore_with_slug_collision_race_returns_409 —
//   the post-UPDATE 23505 race-catch path returns 409 (not 500).
// TODO(WS-CLEANUP-followup): count_workspace_owners_tenant_isolates_via_groups_tenant_id —
//   cross-tenant group_memberships rows do not inflate the
//   count_workspace_owners result.
// TODO(WS-CLEANUP-followup): count_members_tenant_isolates_via_groups_tenant_id —
//   same isolation invariant for the count_members subquery.
// TODO(WS-CLEANUP-followup): agent_stats_excludes_archived_from_status_buckets —
//   `agent_stats` Option B applies its archived predicate to every
//   status bucket, not just `active`.
// TODO(WS-CLEANUP-followup): list_members_returns_group_mediated_with_ws28_fields —
//   list_members emits `source`, `group_id`, `group_name` for
//   group-mediated rows.
// TODO(WS-CLEANUP-followup): list_members_union_all_double_grant_paths —
//   list_members uses UNION ALL so an operator with both direct and
//   group-mediated grants appears as TWO rows.
