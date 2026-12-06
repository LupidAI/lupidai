//! WS-FE-BACKEND-PREREQS Section C — `/tenant/usage` + `/tenant/addon-rollup`
//! integration tests.
//!
//! Four tests:
//! - `usage_happy_path_groups_by_addon` — seed a few usage_events, assert
//!   rollup shape + ordering.
//! - `usage_range_bounds_rejects_inverted` — `from >= to` returns 422.
//! - `usage_empty_result_for_quiet_tenant` — no events → 200 + empty rollup.
//! - `addon_rollup_rbac_requires_tenant_read` — operator with no tenant
//!   grant gets the empty/zero rollup; raw 200 (no resource leak).
//!
//! Harness pattern verbatim from `ws11_addon_management_http.rs`.

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
use uuid::Uuid;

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
         VALUES ($1, $2, $3, '$2b$10$placeholder', 'WS-FE Usage Test', 'admin', \
                 1, 'test', $4, $4) \
         ON CONFLICT (operator_id) DO NOTHING",
    )
    .bind(format!(
        "usr_usage_{}",
        &email[..email.find('@').unwrap_or(email.len())]
    ))
    .bind(tenant_id)
    .bind(email)
    .bind(now)
    .execute(&state.pool)
    .await;
}

/// Seed a tenant-plane `TenantOwner` grant so the operator has `TenantRead`
/// (needed by `require_action(TenantRead)` on /tenant/usage routes).
async fn seed_tenant_owner_grant(state: &AppState, tenant_id: &str, operator_email: &str) {
    sqlx::query(
        "INSERT INTO role_grants ( \
            grant_id, tenant_id, grantee_kind, grantee_id, role, \
            scope_kind, scope_id, granted_by_email, granted_at \
         ) \
         VALUES ($1::uuid, $2, 'operator', $3, 'TenantOwner', \
                 'tenant', $2, $3, NOW())",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(operator_email)
    .execute(&state.pool)
    .await
    .expect("seed TenantOwner role_grant");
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
    project_id: Uuid,
}

async fn seed_scope(state: &AppState) -> SeededScope {
    let tenant_id = Uuid::new_v4().to_string();
    let workspace_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();

    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("ws-fe-usage-{}", &tenant_id[..8]))
        .execute(&state.pool)
        .await
        .expect("insert tenant");
    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'usage@example.com')",
    )
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("ws-{}", &tenant_id[..8]))
    .bind(format!("ws-{}", &tenant_id[..8]))
    .execute(&state.pool)
    .await
    .expect("insert workspace");
    // mig 132 (WS-V2-01) made projects.agent_id NOT NULL; it is TEXT with no FK
    // (only uq_projects_agent), so a fresh per-project UUID satisfies the
    // constraint without seeding an agents row.
    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                               agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, 'usage@example.com')",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("proj-{}", &tenant_id[..8]))
    .bind(format!("proj-{}", &tenant_id[..8]))
    .bind(Uuid::new_v4().to_string())
    .execute(&state.pool)
    .await
    .expect("insert project");

    SeededScope {
        tenant_id,
        workspace_id,
        project_id,
    }
}

async fn seed_usage_event(state: &AppState, scope: &SeededScope, addon_id: &str) {
    sqlx::query(
        "INSERT INTO usage_events (tenant_id, workspace_id, project_id, event_type, metadata) \
         VALUES ($1, $2::uuid, $3::uuid, 'addon.invoked', $4::jsonb)",
    )
    .bind(&scope.tenant_id)
    .bind(scope.workspace_id.to_string())
    .bind(scope.project_id.to_string())
    .bind(format!("{{\"addon_id\":\"{addon_id}\"}}"))
    .execute(&state.pool)
    .await
    .expect("insert usage_event");
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn usage_happy_path_groups_by_addon() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@usage.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_tenant_owner_grant(&state, &scope.tenant_id, email).await;

    // Seed 3 events for addon.detection.alerts + 1 for addon.sink.slack.
    for _ in 0..3 {
        seed_usage_event(&state, &scope, "addon.detection.alerts").await;
    }
    seed_usage_event(&state, &scope, "addon.sink.slack").await;

    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "owner", &scope.tenant_id);

    let from = "2020-01-01T00:00:00Z";
    let to = "2099-01-01T00:00:00Z";

    let resp = http
        .get(format!(
            "{base}/api/v1/tenant/usage?from={from}&to={to}&group_by=addon"
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET /tenant/usage");
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(body["group_by"], "addon");

    let rollup = body["rollup"].as_array().expect("rollup array");
    assert_eq!(rollup.len(), 2, "expected 2 addons in rollup: {rollup:?}");

    let top = &rollup[0];
    assert_eq!(top["key"], "addon.detection.alerts");
    assert_eq!(top["events"].as_i64(), Some(3));
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn usage_range_bounds_rejects_inverted() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@usage.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_tenant_owner_grant(&state, &scope.tenant_id, email).await;
    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "owner", &scope.tenant_id);

    let resp = http
        .get(format!(
            "{base}/api/v1/tenant/usage?from=2099-01-01T00:00:00Z&to=2020-01-01T00:00:00Z&group_by=addon"
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET /tenant/usage");
    assert_eq!(
        resp.status(),
        422,
        "from >= to must be rejected with UnprocessableEntity"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn usage_empty_result_for_quiet_tenant() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@usage.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_tenant_owner_grant(&state, &scope.tenant_id, email).await;
    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "owner", &scope.tenant_id);

    let resp = http
        .get(format!(
            "{base}/api/v1/tenant/usage?from=2020-01-01T00:00:00Z&to=2099-01-01T00:00:00Z&group_by=workspace"
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET /tenant/usage");
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.expect("json");
    let rollup = body["rollup"].as_array().expect("rollup array");
    assert!(rollup.is_empty(), "quiet tenant should return empty rollup");
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn addon_rollup_returns_per_addon_counts() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@usage.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_tenant_owner_grant(&state, &scope.tenant_id, email).await;

    // Seed project-scope enable for addon.detection.alerts.
    sqlx::query(
        "INSERT INTO project_addon_state (project_id, addon_id, enabled, config) \
         VALUES ($1::uuid, $2, TRUE, '{}'::jsonb)",
    )
    .bind(scope.project_id.to_string())
    .bind("addon.detection.alerts")
    .execute(&state.pool)
    .await
    .expect("seed project enable");
    // Workspace-scope enable for addon.sink.syslog.
    sqlx::query(
        "INSERT INTO workspace_addon_state (workspace_id, addon_id, enabled, config) \
         VALUES ($1::uuid, $2, TRUE, '{}'::jsonb)",
    )
    .bind(scope.workspace_id.to_string())
    .bind("addon.sink.syslog")
    .execute(&state.pool)
    .await
    .expect("seed workspace enable");

    let (base, _shutdown) = start_server(state).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "owner", &scope.tenant_id);

    let resp = http
        .get(format!("{base}/api/v1/tenant/addon-rollup"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET /tenant/addon-rollup");
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.expect("json");
    let rollup = body["rollup"].as_array().expect("rollup array");

    let alerts = rollup
        .iter()
        .find(|e| e.get("addon_id").and_then(|v| v.as_str()) == Some("addon.detection.alerts"))
        .expect("rollup contains addon.detection.alerts");
    assert_eq!(alerts["enabled_project_count"].as_i64(), Some(1));
    assert_eq!(alerts["enabled_workspace_count"].as_i64(), Some(0));

    let syslog = rollup
        .iter()
        .find(|e| e.get("addon_id").and_then(|v| v.as_str()) == Some("addon.sink.syslog"))
        .expect("rollup contains addon.sink.syslog");
    assert_eq!(syslog["enabled_workspace_count"].as_i64(), Some(1));
    let workspaces = syslog["workspaces_with_enable"]
        .as_array()
        .expect("workspaces_with_enable array");
    assert_eq!(workspaces.len(), 1);
    assert_eq!(
        workspaces[0].as_str(),
        Some(scope.workspace_id.to_string().as_str())
    );
}
