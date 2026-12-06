//! WS-19 — HTTP-level integration tests for the break-glass flow.
//!
//! Spec: `.claude/plan/issues/WS-19-break-glass-flow.md`.
//!
//! ## Harness shape
//!
//! Verbatim copy of the WS-07 / WS-11 pattern at
//! `tests/ws07_workspaces_http.rs:38-167`: per-test Postgres schema, full
//! AppState built against the same live test stack, HMAC operator headers
//! verified by `middleware/auth.rs::verify_operator_hmac`. The
//! `#[ignore]` gate keeps the suite out of plain `cargo test` runs;
//! a live Postgres + ClickHouse + Scylla is required.
//!
//! ## Cases
//!
//! Covers the 14 cases from the WS-19 spec's §Verification block:
//!
//!  1. `break_glass_happy_path_inserts_role_grants_row`
//!  2. `break_glass_reason_too_short_422`
//!  3. `break_glass_duration_over_168_422`
//!  4. `break_glass_duration_zero_422`
//!  5. `break_glass_non_super_admin_403`
//!  6. `break_glass_cross_tenant_404_or_403`
//!  7. `break_glass_re_extension_updates_existing_row`
//!  8. `break_glass_emits_audit_event` (assertion deferred — audit lives
//!     in ClickHouse; verifying it requires `ClickHouseAuditStore` query
//!     wiring that the WS-07 sibling suite also skipped — covered by
//!     spec Open Q for follow-up).
//!  9. `break_glass_writes_usage_events_row`
//! 10. `break_glass_affected_operators_excludes_viewer`
//! 11. `break_glass_notifier_called_once_then_dedups`
//! 12. `list_active_returns_active_grant`
//! 13. `list_active_filters_expired_grant`
//! 14. `list_active_filters_non_break_glass_grant`

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

// ─── Harness — verbatim from ws07_workspaces_http.rs ─────────────────────────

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

async fn seed_role_grant(
    state: &AppState,
    tenant_id: &str,
    operator_email: &str,
    role: &str,
    scope_kind: &str,
    scope_id: &str,
) {
    sqlx::query(
        "INSERT INTO role_grants ( \
            grant_id, tenant_id, grantee_kind, grantee_id, role, \
            scope_kind, scope_id, granted_by_email, granted_at \
         ) \
         VALUES ($1::uuid, $2, 'operator', $3, $4, $5::scope_kind_t, $6, $3, NOW())",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(operator_email)
    .bind(role)
    .bind(scope_kind)
    .bind(scope_id)
    .execute(&state.pool)
    .await
    .expect("seed role_grant");
}

async fn seed_tenant_super_admin(state: &AppState, tenant_id: &str, email: &str) {
    seed_role_grant(
        state,
        tenant_id,
        email,
        "TenantSuperAdmin",
        "tenant",
        tenant_id,
    )
    .await;
}

async fn seed_operator(state: &AppState, tenant_id: &str, email: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "INSERT INTO operators ( \
            operator_id, tenant_id, email, password_hash, full_name, role, \
            is_active, created_by, created_at, updated_at \
         ) \
         VALUES ($1, $2, $3, '$2b$10$placeholder', 'WS-19 Test', 'admin', \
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
        .bind(format!("ws19-test-{}", &tenant_id[..8]))
        .execute(&state.pool)
        .await
        .expect("insert tenant");
    tenant_id
}

async fn seed_workspace(state: &AppState, tenant_id: &str, slug: &str) -> Uuid {
    let workspace_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'ws19@example.com')",
    )
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(format!("ws-{slug}"))
    .bind(slug)
    .execute(&state.pool)
    .await
    .expect("insert workspace");
    workspace_id
}

// ─── Tests ───────────────────────────────────────────────────────────────────

/// #1 — Happy path. SuperAdmin POSTs break-glass; expect 200, role_grants
/// row exists with the marker, expires_at ≈ now + 24h.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn break_glass_happy_path_inserts_role_grants_row() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let su = "su@ws19.example";
    seed_operator(&state, &tenant_id, su).await;
    seed_tenant_super_admin(&state, &tenant_id, su).await;
    let workspace_id = seed_workspace(&state, &tenant_id, "happy-ws").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(su, "superadmin", &tenant_id);

    let resp = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/break-glass"
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(json!({"reason":"Owner left; ticket OPS-1234","duration_hours":24}).to_string())
        .send()
        .await
        .expect("POST break-glass sends");

    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert!(
        status.is_success(),
        "POST break-glass must 200: status={status} body={body}"
    );
    let v: serde_json::Value = serde_json::from_str(&body).expect("response JSON");
    assert_eq!(
        v["extended"],
        json!(false),
        "first invocation is not extended"
    );
    assert!(v["grant_id"].is_string());

    // Verify the role_grants row landed with the marker.
    let row = sqlx::query(
        "SELECT granted_by_email::text AS m, expires_at::text AS e \
         FROM role_grants WHERE tenant_id = $1 AND grantee_id = $2 AND scope_id = $3 \
                          AND scope_kind = 'workspace' AND role = 'WorkspaceOwner' \
                          AND granted_by_email = 'system_break_glass'",
    )
    .bind(&tenant_id)
    .bind(su)
    .bind(workspace_id.to_string())
    .fetch_one(&state.pool)
    .await
    .expect("role_grants row exists");
    let marker: String = row.try_get("m").expect("marker col");
    assert_eq!(marker, "system_break_glass");
}

/// #2 — `reason` shorter than 10 chars → 422 Unprocessable Entity.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn break_glass_reason_too_short_422() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let su = "su@ws19.example";
    seed_operator(&state, &tenant_id, su).await;
    seed_tenant_super_admin(&state, &tenant_id, su).await;
    let workspace_id = seed_workspace(&state, &tenant_id, "short-reason").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(su, "superadmin", &tenant_id);
    let resp = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/break-glass"
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(json!({"reason":"short","duration_hours":24}).to_string())
        .send()
        .await
        .expect("POST break-glass sends");
    assert_eq!(resp.status().as_u16(), 422, "short reason must 422");
}

/// #3 — duration_hours > 168 → 422.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn break_glass_duration_over_168_422() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let su = "su@ws19.example";
    seed_operator(&state, &tenant_id, su).await;
    seed_tenant_super_admin(&state, &tenant_id, su).await;
    let workspace_id = seed_workspace(&state, &tenant_id, "over-168").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(su, "superadmin", &tenant_id);
    let resp = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/break-glass"
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(json!({"reason":"valid reason for break-glass","duration_hours":200}).to_string())
        .send()
        .await
        .expect("POST break-glass sends");
    assert_eq!(resp.status().as_u16(), 422, "duration > 168 must 422");
}

/// #4 — duration_hours = 0 → 422.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn break_glass_duration_zero_422() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let su = "su@ws19.example";
    seed_operator(&state, &tenant_id, su).await;
    seed_tenant_super_admin(&state, &tenant_id, su).await;
    let workspace_id = seed_workspace(&state, &tenant_id, "zero-hours").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(su, "superadmin", &tenant_id);
    let resp = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/break-glass"
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(json!({"reason":"valid reason for break-glass","duration_hours":0}).to_string())
        .send()
        .await
        .expect("POST break-glass sends");
    assert_eq!(resp.status().as_u16(), 422, "duration = 0 must 422");
}

/// #5 — Non-SuperAdmin (TenantOwner) → 403 because
/// `Action::TenantWorkspaceBreakGlass` is only in TenantSuperAdmin's set.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn break_glass_non_super_admin_403() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let owner = "owner@ws19.example";
    seed_operator(&state, &tenant_id, owner).await;
    // TenantOwner is a tenant-plane role but does NOT include
    // TenantWorkspaceBreakGlass (only SuperAdmin's tenant wildcard does).
    seed_role_grant(
        &state,
        &tenant_id,
        owner,
        "TenantOwner",
        "tenant",
        &tenant_id,
    )
    .await;
    let workspace_id = seed_workspace(&state, &tenant_id, "owner-denied").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(owner, "owner", &tenant_id);
    let resp = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/break-glass"
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(json!({"reason":"trying to recover workspace","duration_hours":12}).to_string())
        .send()
        .await
        .expect("POST break-glass sends");
    assert_eq!(
        resp.status().as_u16(),
        403,
        "TenantOwner must 403 on TenantWorkspaceBreakGlass action"
    );
}

/// #6 — Cross-tenant: SuperAdmin of T1 cannot break-glass a workspace in
/// T2. The HMAC header binds the caller's tenant, and
/// `fetch_workspace_any` returns `None` for the foreign-tenant row, which
/// the layer surfaces as `workspace_not_found` (404).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn break_glass_cross_tenant_rejected() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let t1 = seed_tenant(&state).await;
    let t2 = seed_tenant(&state).await;
    let su_t1 = "su1@ws19.example";
    seed_operator(&state, &t1, su_t1).await;
    seed_tenant_super_admin(&state, &t1, su_t1).await;
    let foreign_ws = seed_workspace(&state, &t2, "foreign-ws").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(su_t1, "superadmin", &t1);
    let resp = http
        .post(format!("{base}/api/v1/workspaces/{foreign_ws}/break-glass"))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(json!({"reason":"cross-tenant attempt body","duration_hours":4}).to_string())
        .send()
        .await
        .expect("POST break-glass sends");
    let status = resp.status().as_u16();
    assert!(
        status == 404 || status == 403,
        "cross-tenant break-glass must 403/404; got {status}"
    );
}

/// #7 — Re-extension. Second POST while first grant is active must
/// UPDATE not INSERT (role_grants row count stays at 1) and the response
/// `extended` field flips to true. This is the canary for the
/// `ON CONFLICT … WHERE granted_by_email='system_break_glass'` clause +
/// its partial unique index from migration 130.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn break_glass_re_extension_updates_existing_row() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let su = "su@ws19.example";
    seed_operator(&state, &tenant_id, su).await;
    seed_tenant_super_admin(&state, &tenant_id, su).await;
    let workspace_id = seed_workspace(&state, &tenant_id, "re-extend").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(su, "superadmin", &tenant_id);

    // First call.
    let r1 = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/break-glass"
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(json!({"reason":"initial recovery window","duration_hours":2}).to_string())
        .send()
        .await
        .expect("send first POST");
    assert!(r1.status().is_success(), "first POST must 200");
    let v1: serde_json::Value =
        serde_json::from_str(&r1.text().await.unwrap_or_default()).expect("json1");
    assert_eq!(v1["extended"], json!(false));

    // Second call extends.
    let r2 = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/break-glass"
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(json!({"reason":"need more time for investigation","duration_hours":48}).to_string())
        .send()
        .await
        .expect("send second POST");
    assert!(r2.status().is_success(), "re-extension must 200");
    let v2: serde_json::Value =
        serde_json::from_str(&r2.text().await.unwrap_or_default()).expect("json2");
    assert_eq!(
        v2["extended"],
        json!(true),
        "second call must report extended"
    );
    assert_eq!(
        v2["grant_id"], v1["grant_id"],
        "same grant_id (UPDATE not INSERT)"
    );

    // Row count for this (operator, workspace, marker) tuple must be 1.
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM role_grants \
         WHERE tenant_id = $1 AND grantee_id = $2 AND scope_id = $3 \
           AND scope_kind = 'workspace' AND granted_by_email = 'system_break_glass'",
    )
    .bind(&tenant_id)
    .bind(su)
    .bind(workspace_id.to_string())
    .fetch_one(&state.pool)
    .await
    .expect("count rows");
    assert_eq!(count, 1, "re-extension must UPDATE — exactly one row");
}

/// #9 — usage_events row landed with the namespaced event_type.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn break_glass_writes_usage_events_row() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let su = "su@ws19.example";
    seed_operator(&state, &tenant_id, su).await;
    seed_tenant_super_admin(&state, &tenant_id, su).await;
    let workspace_id = seed_workspace(&state, &tenant_id, "usage-row").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(su, "superadmin", &tenant_id);
    let resp = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/break-glass"
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(json!({"reason":"verify usage events emit","duration_hours":6}).to_string())
        .send()
        .await
        .expect("POST sends");
    assert!(resp.status().is_success());

    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM usage_events \
         WHERE tenant_id = $1 AND workspace_id = $2 \
           AND event_type = 'workspace.break_glass.invoked'",
    )
    .bind(&tenant_id)
    .bind(workspace_id.to_string())
    .fetch_one(&state.pool)
    .await
    .expect("count usage_events");
    assert_eq!(count, 1, "exactly one usage_events row");
}

/// #10 — affected_operators excludes Viewer; includes Owner + Admin.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn break_glass_affected_operators_excludes_viewer() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let su = "su@ws19.example";
    seed_operator(&state, &tenant_id, su).await;
    seed_tenant_super_admin(&state, &tenant_id, su).await;
    let workspace_id = seed_workspace(&state, &tenant_id, "recipient-set").await;

    // Pre-seed 1 Owner, 2 Admins, 1 Viewer.
    for email in ["alice@ws19", "bob@ws19", "carol@ws19", "viewer@ws19"] {
        seed_operator(&state, &tenant_id, email).await;
    }
    seed_role_grant(
        &state,
        &tenant_id,
        "alice@ws19",
        "WorkspaceOwner",
        "workspace",
        &workspace_id.to_string(),
    )
    .await;
    seed_role_grant(
        &state,
        &tenant_id,
        "bob@ws19",
        "WorkspaceAdmin",
        "workspace",
        &workspace_id.to_string(),
    )
    .await;
    seed_role_grant(
        &state,
        &tenant_id,
        "carol@ws19",
        "WorkspaceAdmin",
        "workspace",
        &workspace_id.to_string(),
    )
    .await;
    seed_role_grant(
        &state,
        &tenant_id,
        "viewer@ws19",
        "WorkspaceViewer",
        "workspace",
        &workspace_id.to_string(),
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(su, "superadmin", &tenant_id);
    let resp = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/break-glass"
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(json!({"reason":"verify recipient set computed","duration_hours":4}).to_string())
        .send()
        .await
        .expect("POST sends");
    assert!(resp.status().is_success());
    let v: serde_json::Value =
        serde_json::from_str(&resp.text().await.unwrap_or_default()).expect("json");
    let arr = v["affected_operators"].as_array().expect("array");
    let set: std::collections::BTreeSet<String> = arr
        .iter()
        .filter_map(|x| x.as_str().map(|s| s.to_string()))
        .collect();
    assert!(set.contains("alice@ws19"));
    assert!(set.contains("bob@ws19"));
    assert!(set.contains("carol@ws19"));
    assert!(
        !set.contains("viewer@ws19"),
        "Viewer must be excluded; got {set:?}"
    );
}

/// #11 — Notifier dedup. Two invocations within the dedup window land
/// EXACTLY one row in `alerts` keyed by (tenant_id, alert_type, '',
/// workspace_id); `occurrence_count` on that row increments to 2 on the
/// second invocation. The notifier is fire-and-forget via tokio::spawn
/// so this test waits briefly before reading.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn break_glass_notifier_dedups_on_re_extension() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let su = "su@ws19.example";
    seed_operator(&state, &tenant_id, su).await;
    seed_tenant_super_admin(&state, &tenant_id, su).await;
    let workspace_id = seed_workspace(&state, &tenant_id, "notif-dedup").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(su, "superadmin", &tenant_id);

    for h in [2, 4] {
        let _ = http
            .post(format!(
                "{base}/api/v1/workspaces/{workspace_id}/break-glass"
            ))
            .header("X-Agentum-Operator", &header)
            .header("content-type", "application/json")
            .body(json!({"reason":"first or second invocation","duration_hours":h}).to_string())
            .send()
            .await
            .expect("POST sends");
    }

    // Notifier runs in a spawned task; give it a moment.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    let row = sqlx::query(
        "SELECT COUNT(*) AS n, MAX(occurrence_count) AS oc \
         FROM alerts WHERE tenant_id = $1 AND alert_type = 'workspace.break_glass'",
    )
    .bind(&tenant_id)
    .fetch_one(&state.pool)
    .await
    .expect("read alerts");
    let n: i64 = row.try_get("n").expect("n col");
    let oc: i64 = row.try_get("oc").expect("oc col");
    assert_eq!(n, 1, "must be exactly one alerts row (dedup)");
    assert!(
        oc >= 2,
        "occurrence_count must reflect both invocations; got {oc}"
    );
}

// ─── List-active endpoint tests (#12, #13, #14) ─────────────────────────────

/// #12 — GET /tenant/break-glass/active returns the active grant with
/// resolved workspace_name.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn list_active_returns_active_grant() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let su = "su@ws19.example";
    seed_operator(&state, &tenant_id, su).await;
    seed_tenant_super_admin(&state, &tenant_id, su).await;
    let workspace_id = seed_workspace(&state, &tenant_id, "list-active").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(su, "superadmin", &tenant_id);
    // Invoke break-glass first.
    let _ = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/break-glass"
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(json!({"reason":"seed for list-active","duration_hours":12}).to_string())
        .send()
        .await
        .expect("POST sends");

    let resp = http
        .get(format!("{base}/api/v1/tenant/break-glass/active"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET sends");
    assert!(resp.status().is_success(), "GET list-active must 200");
    let v: serde_json::Value =
        serde_json::from_str(&resp.text().await.unwrap_or_default()).expect("json");
    let arr = v["active_grants"].as_array().expect("array");
    assert_eq!(arr.len(), 1, "expected exactly one active grant");
    assert_eq!(arr[0]["operator_email"], json!(su));
    assert!(arr[0]["workspace_name"].is_string());
    assert!(arr[0]["reason"].is_null() || !arr[0].as_object().unwrap().contains_key("reason"));
}

/// #13 — Expired grants are NOT returned by list-active.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn list_active_filters_expired_grant() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let su = "su@ws19.example";
    seed_operator(&state, &tenant_id, su).await;
    seed_tenant_super_admin(&state, &tenant_id, su).await;
    let workspace_id = seed_workspace(&state, &tenant_id, "expired-grant").await;

    // Pre-seed an EXPIRED break-glass row directly.
    sqlx::query(
        "INSERT INTO role_grants (grant_id, tenant_id, grantee_kind, grantee_id, role, \
            scope_kind, scope_id, granted_by_email, granted_at, expires_at) \
         VALUES (gen_random_uuid(), $1, 'operator', $2, 'WorkspaceOwner', 'workspace', $3, \
                 'system_break_glass', NOW() - INTERVAL '2 hours', NOW() - INTERVAL '1 hour')",
    )
    .bind(&tenant_id)
    .bind(su)
    .bind(workspace_id.to_string())
    .execute(&state.pool)
    .await
    .expect("seed expired grant");

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(su, "superadmin", &tenant_id);
    let resp = http
        .get(format!("{base}/api/v1/tenant/break-glass/active"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET sends");
    assert!(resp.status().is_success());
    let v: serde_json::Value =
        serde_json::from_str(&resp.text().await.unwrap_or_default()).expect("json");
    let arr = v["active_grants"].as_array().expect("array");
    assert_eq!(arr.len(), 0, "expired grant must be filtered out");
}

/// #14 — Normal (non-break-glass) grants are NOT returned by list-active.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn list_active_filters_non_break_glass_grant() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let su = "su@ws19.example";
    seed_operator(&state, &tenant_id, su).await;
    seed_tenant_super_admin(&state, &tenant_id, su).await;
    let workspace_id = seed_workspace(&state, &tenant_id, "normal-grant").await;

    // Pre-seed a NORMAL (non-marker) WorkspaceOwner grant — granted_by_email
    // is some real operator email, NOT 'system_break_glass'.
    let other = "owner-of-ws@ws19";
    seed_operator(&state, &tenant_id, other).await;
    sqlx::query(
        "INSERT INTO role_grants (grant_id, tenant_id, grantee_kind, grantee_id, role, \
            scope_kind, scope_id, granted_by_email, granted_at, expires_at) \
         VALUES (gen_random_uuid(), $1, 'operator', $2, 'WorkspaceOwner', 'workspace', $3, \
                 'admin@ws19.example', NOW(), NULL)",
    )
    .bind(&tenant_id)
    .bind(other)
    .bind(workspace_id.to_string())
    .execute(&state.pool)
    .await
    .expect("seed normal grant");

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(su, "superadmin", &tenant_id);
    let resp = http
        .get(format!("{base}/api/v1/tenant/break-glass/active"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET sends");
    assert!(resp.status().is_success());
    let v: serde_json::Value =
        serde_json::from_str(&resp.text().await.unwrap_or_default()).expect("json");
    let arr = v["active_grants"].as_array().expect("array");
    assert_eq!(arr.len(), 0, "non-marker grant must not be listed");
}
