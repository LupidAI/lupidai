//! WS-FE-BACKEND-PREREQS Section A — meta API integration tests.
//!
//! Three surgical HTTP tests, one per route:
//! - `meta_actions_returns_52_descriptors` — `GET /_meta/actions` shape.
//! - `me_effective_actions_for_tenant_scope` — resolver round-trip via the
//!   meta endpoint mirrors what `require_action` middleware would compute.
//! - `me_home_owner_lands_on_tenant_root` — role-aware landing.
//!
//! Harness pattern verbatim from `ws11_addon_management_http.rs`. All three
//! tests require live Postgres + ClickHouse + Scylla (per the
//! integration-test convention) and are `#[ignore]` so the workspace suite
//! doesn't fail on dev machines without the stack.

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
use uuid::Uuid;

// ─── Harness — verbatim from tests/ws11_addon_management_http.rs ─────────────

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

async fn seed_operator(state: &AppState, tenant_id: &str, email: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "INSERT INTO operators ( \
            operator_id, tenant_id, email, password_hash, full_name, role, \
            is_active, created_by, created_at, updated_at \
         ) \
         VALUES ($1, $2, $3, '$2b$10$placeholder', 'WS-FE Meta Test', 'admin', \
                 1, 'test', $4, $4) \
         ON CONFLICT (operator_id) DO NOTHING",
    )
    .bind(format!(
        "usr_meta_{}",
        &email[..email.find('@').unwrap_or(email.len())]
    ))
    .bind(tenant_id)
    .bind(email)
    .bind(now)
    .execute(&state.pool)
    .await;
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

    let url_with_schema = ctx.database_url.clone();

    let cfg = AgentumConfig {
        encryption_key_hex: enc_hex,
        capability_secret_hex: cap_hex[..64].to_string(),
        operator_secret_hex: TEST_OPERATOR_SECRET_HEX.to_string(),
        hitl_timeout_seconds: 5,
        access_review_days: 90,
        clickhouse_url: Some("http://agentum:agentum_secret@localhost:8123".to_string()),
        scylla_nodes: vec!["127.0.0.1:9042".to_string()],
        database_url: url_with_schema,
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

struct SeededScope {
    tenant_id: String,
    workspace_id: Uuid,
}

async fn seed_scope(state: &AppState) -> SeededScope {
    let tenant_id = Uuid::new_v4().to_string();
    let workspace_id = Uuid::new_v4();

    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("ws-fe-meta-{}", &tenant_id[..8]))
        .execute(&state.pool)
        .await
        .expect("insert tenant");

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'meta@example.com')",
    )
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("ws-{}", &tenant_id[..8]))
    .bind(format!("ws-{}", &tenant_id[..8]))
    .execute(&state.pool)
    .await
    .expect("insert workspace");

    SeededScope {
        tenant_id,
        workspace_id,
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

/// A.1 — `GET /api/v1/_meta/actions` returns a 52-element list with the
/// canonical (action, plane) shape. No auth beyond the operator middleware.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn meta_actions_returns_52_descriptors() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@meta.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "owner", &scope.tenant_id);
    let resp = http
        .get(format!("{base}/api/v1/_meta/actions"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET /_meta/actions");
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.expect("json body");
    let arr = body.as_array().expect("array");
    assert_eq!(
        arr.len(),
        52,
        "expected 52 action descriptors, got {}",
        arr.len()
    );

    // Spot-check shape.
    let project_read = arr
        .iter()
        .find(|e| e.get("action").and_then(|v| v.as_str()) == Some("ProjectRead"))
        .expect("ProjectRead descriptor present");
    assert_eq!(
        project_read.get("plane").and_then(|v| v.as_str()),
        Some("project")
    );
}

/// A.2 — `GET /me/effective-actions?scope_kind=workspace&scope_id=...`
/// returns the resolver-computed action set. With a seeded WorkspaceOwner
/// grant, the response should include the WorkspaceOwner action set.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn me_effective_actions_for_workspace_scope() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@meta.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;
    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    let resp = http
        .get(format!(
            "{base}/api/v1/me/effective-actions?scope_kind=workspace&scope_id={}",
            scope.workspace_id
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET /me/effective-actions");
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(body["scope_kind"], "workspace");
    assert_eq!(body["scope_id"], scope.workspace_id.to_string());
    let actions = body["actions"].as_array().expect("actions array");
    let has_ws_read = actions.iter().any(|a| a.as_str() == Some("WorkspaceRead"));
    assert!(
        has_ws_read,
        "expected WorkspaceRead in actions: {actions:?}"
    );

    // Negative — an unrelated workspace returns empty (no leak).
    let other_ws = Uuid::new_v4();
    let resp_empty = http
        .get(format!(
            "{base}/api/v1/me/effective-actions?scope_kind=workspace&scope_id={other_ws}"
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET /me/effective-actions for unrelated ws");
    assert_eq!(
        resp_empty.status(),
        200,
        "must NOT 403/404 (no resource-existence leak)"
    );
    let body_empty: serde_json::Value = resp_empty.json().await.expect("json");
    let empty_actions = body_empty["actions"].as_array().expect("array");
    assert!(
        empty_actions.is_empty(),
        "expected empty actions for unrelated workspace"
    );
}

/// A.3 — `GET /me/home` for an `owner` role lands on tenant root.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn me_home_owner_lands_on_tenant_root() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@meta.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "owner", &scope.tenant_id);
    let resp = http
        .get(format!("{base}/api/v1/me/home"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET /me/home");
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(body["landing"]["kind"], "tenant");
    assert_eq!(body["landing"]["path"], "/");
    assert_eq!(body["fallback_path"], "/workspaces");

    // Open Q1: `force_refresh=true` is accepted but has no observable
    // effect (re-resolution happens every call). Smoke that the param is
    // parsed and the same shape returns.
    let resp2 = http
        .get(format!("{base}/api/v1/me/home?force_refresh=true"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET /me/home?force_refresh=true");
    assert_eq!(resp2.status(), 200);
    let body2: serde_json::Value = resp2.json().await.expect("json");
    assert_eq!(body2["landing"]["kind"], "tenant");
}
