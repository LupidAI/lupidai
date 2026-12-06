//! WS-FE-BACKEND-PREREQS Section E — recommendation dismissal integration tests.
//!
//! Four tests:
//! - `dismiss_sets_flag_in_effective_response` — POST → effective GET
//!   reports `dismissed_recommendation: true`.
//! - `un_dismiss_clears_flag` — DELETE → effective GET reports
//!   `dismissed_recommendation: false`.
//! - `dismiss_is_scoped_per_project` — dismissing in project A does not
//!   affect project B (different project_id in the same tenant).
//! - `dismiss_post_idempotent_returns_200_second_time` — re-POST returns
//!   200 (idempotent), first POST returns 201.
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
         VALUES ($1, $2, $3, '$2b$10$placeholder', 'WS-FE Rec Test', 'admin', \
                 1, 'test', $4, $4) \
         ON CONFLICT (operator_id) DO NOTHING",
    )
    .bind(format!(
        "usr_rec_{}",
        &email[..email.find('@').unwrap_or(email.len())]
    ))
    .bind(tenant_id)
    .bind(email)
    .bind(now)
    .execute(&state.pool)
    .await;
}

async fn seed_project_admin_grant(
    state: &AppState,
    tenant_id: &str,
    operator_email: &str,
    project_id: Uuid,
) {
    sqlx::query(
        "INSERT INTO role_grants ( \
            grant_id, tenant_id, grantee_kind, grantee_id, role, \
            scope_kind, scope_id, granted_by_email, granted_at \
         ) \
         VALUES ($1::uuid, $2, 'operator', $3, 'ProjectAdmin', \
                 'project', $4, $3, NOW())",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(operator_email)
    .bind(project_id.to_string())
    .execute(&state.pool)
    .await
    .expect("seed ProjectAdmin role_grant");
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
        .bind(format!("ws-fe-rec-{}", &tenant_id[..8]))
        .execute(&state.pool)
        .await
        .expect("insert tenant");
    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'rec@example.com')",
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
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'internal_copilot', $6, 'rec@example.com')",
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

// ─── Tests ────────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn dismiss_sets_flag_in_effective_response() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "admin@rec.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_project_admin_grant(&state, &scope.tenant_id, email, scope.project_id).await;

    let (base, _shutdown) = start_server(state).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    let addon_id = "addon.detection.alerts";

    // Dismiss.
    let resp = http
        .post(format!(
            "{base}/api/v1/workspaces/{}/projects/{}/addons/{}/dismiss-recommendation",
            scope.workspace_id, scope.project_id, addon_id
        ))
        .header("X-Agentum-Operator", &header)
        .json(&serde_json::json!({"reason": "not relevant for our agents"}))
        .send()
        .await
        .expect("POST dismiss");
    assert_eq!(resp.status(), 201);

    // Effective state — flag must be true for the dismissed addon, false
    // for others.
    let eff = http
        .get(format!(
            "{base}/api/v1/workspaces/{}/projects/{}/addons",
            scope.workspace_id, scope.project_id
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET effective");
    assert_eq!(eff.status(), 200);
    let body: serde_json::Value = eff.json().await.expect("json");
    let entry = &body["addons"][addon_id];
    assert_eq!(
        entry["dismissed_recommendation"].as_bool(),
        Some(true),
        "expected dismissed_recommendation=true for {addon_id}: {entry:?}"
    );
    // Spot another addon — flag must be false (consistent shape per Open Q4).
    let other = &body["addons"]["addon.policy.hitl"];
    assert_eq!(
        other["dismissed_recommendation"].as_bool(),
        Some(false),
        "other addon must have dismissed=false: {other:?}"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn un_dismiss_clears_flag() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "admin@rec.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_project_admin_grant(&state, &scope.tenant_id, email, scope.project_id).await;

    let (base, _shutdown) = start_server(state).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    let addon_id = "addon.detection.alerts";

    let _ = http
        .post(format!(
            "{base}/api/v1/workspaces/{}/projects/{}/addons/{}/dismiss-recommendation",
            scope.workspace_id, scope.project_id, addon_id
        ))
        .header("X-Agentum-Operator", &header)
        .json(&serde_json::json!({}))
        .send()
        .await;

    let undismiss = http
        .delete(format!(
            "{base}/api/v1/workspaces/{}/projects/{}/addons/{}/dismiss-recommendation",
            scope.workspace_id, scope.project_id, addon_id
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("DELETE dismiss");
    assert_eq!(undismiss.status(), 204);

    let eff = http
        .get(format!(
            "{base}/api/v1/workspaces/{}/projects/{}/addons",
            scope.workspace_id, scope.project_id
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET effective");
    let body: serde_json::Value = eff.json().await.expect("json");
    let entry = &body["addons"][addon_id];
    assert_eq!(entry["dismissed_recommendation"].as_bool(), Some(false));

    // DELETE is idempotent — second call also 204.
    let undismiss2 = http
        .delete(format!(
            "{base}/api/v1/workspaces/{}/projects/{}/addons/{}/dismiss-recommendation",
            scope.workspace_id, scope.project_id, addon_id
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("DELETE dismiss again");
    assert_eq!(undismiss2.status(), 204);
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn dismiss_is_scoped_per_project() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    // Add a second project under the same workspace.
    let project_b = Uuid::new_v4();
    // mig 132 (WS-V2-01) made projects.agent_id NOT NULL; it is TEXT with no FK
    // (only uq_projects_agent), so a fresh per-project UUID satisfies the
    // constraint without seeding an agents row.
    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                               agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'internal_copilot', $6, 'rec@example.com')",
    )
    .bind(project_b.to_string())
    .bind(scope.workspace_id.to_string())
    .bind(&scope.tenant_id)
    .bind("proj-b")
    .bind("proj-b")
    .bind(Uuid::new_v4().to_string())
    .execute(&state.pool)
    .await
    .expect("insert second project");

    let email = "admin@rec.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_project_admin_grant(&state, &scope.tenant_id, email, scope.project_id).await;
    seed_project_admin_grant(&state, &scope.tenant_id, email, project_b).await;

    let (base, _shutdown) = start_server(state).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);
    let addon_id = "addon.detection.alerts";

    // Dismiss in project A only.
    let _ = http
        .post(format!(
            "{base}/api/v1/workspaces/{}/projects/{}/addons/{}/dismiss-recommendation",
            scope.workspace_id, scope.project_id, addon_id
        ))
        .header("X-Agentum-Operator", &header)
        .json(&serde_json::json!({}))
        .send()
        .await;

    // Project A reports dismissed=true.
    let eff_a: serde_json::Value = http
        .get(format!(
            "{base}/api/v1/workspaces/{}/projects/{}/addons",
            scope.workspace_id, scope.project_id
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET effective A")
        .json()
        .await
        .expect("json");
    assert_eq!(
        eff_a["addons"][addon_id]["dismissed_recommendation"].as_bool(),
        Some(true)
    );

    // Project B reports dismissed=false (cross-project isolation).
    let eff_b: serde_json::Value = http
        .get(format!(
            "{base}/api/v1/workspaces/{}/projects/{}/addons",
            scope.workspace_id, project_b
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET effective B")
        .json()
        .await
        .expect("json");
    assert_eq!(
        eff_b["addons"][addon_id]["dismissed_recommendation"].as_bool(),
        Some(false),
        "project B must NOT see project A's dismissal"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn dismiss_post_idempotent_returns_200_second_time() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "admin@rec.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_project_admin_grant(&state, &scope.tenant_id, email, scope.project_id).await;

    let (base, _shutdown) = start_server(state).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);
    let addon_id = "addon.detection.alerts";

    let first = http
        .post(format!(
            "{base}/api/v1/workspaces/{}/projects/{}/addons/{}/dismiss-recommendation",
            scope.workspace_id, scope.project_id, addon_id
        ))
        .header("X-Agentum-Operator", &header)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("first POST");
    assert_eq!(first.status(), 201);

    let second = http
        .post(format!(
            "{base}/api/v1/workspaces/{}/projects/{}/addons/{}/dismiss-recommendation",
            scope.workspace_id, scope.project_id, addon_id
        ))
        .header("X-Agentum-Operator", &header)
        .json(&serde_json::json!({"reason": "updated reason"}))
        .send()
        .await
        .expect("second POST");
    assert_eq!(second.status(), 200, "second POST must be idempotent → 200");
}
