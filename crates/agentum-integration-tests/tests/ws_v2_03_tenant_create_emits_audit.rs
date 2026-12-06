//! WS-V2-03 (Fix 2) — POST /api/v1/tenants emits a `tenant.created`
//! StateTransition audit event after the tx commits.
//!
//! Before this fix the create-tenant handler committed the tenant +
//! Default Workspace + bootstrap WorkspaceOwner grant with NO audit emit,
//! so the very first grant for every tenant was invisible in the audit
//! log. This test creates a tenant via the SuperAdmin HTTP path, forces a
//! FlightRecorder flush, then asserts the `tenant.created` row landed in
//! ClickHouse scoped to the tenant's new Default Workspace.
//!
//! Harness shape mirrors `tests/ws_q59_default_workspace_on_create_tenant.rs`.
//! Gated on a live Postgres + ClickHouse (+ Scylla) tier; `#[ignore]` so it
//! runs only under `make test-integration` / `cargo test -- --ignored`.

#![cfg(test)]

use std::sync::Arc;
use std::time::Duration;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
use uuid::Uuid;

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

fn make_operator_header(email: &str, role: &str, tenant_id: &str) -> String {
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
    let schema = format!("test_wsv203c_{}", Uuid::new_v4().simple());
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
    let ch_url = std::env::var("TEST_CLICKHOUSE_URL")
        .or_else(|_| std::env::var("CLICKHOUSE_URL"))
        .unwrap_or_else(|_| "http://agentum:agentum_secret@localhost:8123".to_string());
    let cfg = AgentumConfig {
        encryption_key_hex: enc_hex,
        capability_secret_hex: cap_hex[..64].to_string(),
        operator_secret_hex: TEST_OPERATOR_SECRET_HEX.to_string(),
        hitl_timeout_seconds: 5,
        access_review_days: 90,
        clickhouse_url: Some(ch_url),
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
    tokio::time::sleep(Duration::from_millis(10)).await;
    (base_url, shutdown_tx)
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn ws_v2_03_tenant_create_emits_audit() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;

    let superadmin_email = "wsv203c-sa@lupid.local";
    let sa_header_tenant = agentum_core::SYSTEM_TENANT_ID_STR;
    let header = make_operator_header(superadmin_email, "superadmin", sa_header_tenant);

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();

    let tenant_name = format!("WSV203C-{}", Uuid::new_v4().simple());
    let resp = http
        .post(format!("{base}/api/v1/tenants"))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(format!(r#"{{"name":"{tenant_name}","tier":"free"}}"#))
        .send()
        .await
        .expect("POST /tenants sends");
    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    assert_eq!(
        status, 201,
        "POST /tenants must return 201: status={status} body={body_text}"
    );
    let body: serde_json::Value = serde_json::from_str(&body_text).expect("response body is JSON");
    let new_tenant_id = body
        .get("tenant_id")
        .and_then(|v| v.as_str())
        .expect("response has tenant_id")
        .to_string();
    let default_ws_id = body
        .get("default_workspace_id")
        .and_then(|v| v.as_str())
        .expect("response has default_workspace_id")
        .to_string();

    // Force the FlightRecorder to drain to ClickHouse.
    state.recorder.flush().await;

    let from = chrono::Utc::now() - chrono::Duration::hours(1);
    let to = chrono::Utc::now() + chrono::Duration::hours(1);

    let mut matched: Option<agentum_core::models::audit::AuditEvent> = None;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let rows = state
            .audit_store
            .query(
                Some(&new_tenant_id),
                None,
                Some("state_transition"),
                &[],
                Some(from),
                Some(to),
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &std::collections::HashMap::new(),
                200,
                0,
                true,
                None, // decision_source
                None, // turn_id
                None, // agent_user_id
                None, // session_id
                None, // mcp_server_id
                None, // user_tier
            )
            .await
            .expect("query audit_events");
        if let Some(ev) = rows.into_iter().find(|e| e.tool == "tenant.created") {
            matched = Some(ev);
            break;
        }
    }

    let ev = matched
        .expect("the tenant.created StateTransition row must land in ClickHouse within the window");
    assert_eq!(
        ev.tenant_id, new_tenant_id,
        "tenant.created must be attributed to the new tenant"
    );
    assert_eq!(
        ev.workspace_id.as_deref(),
        Some(default_ws_id.as_str()),
        "tenant.created must carry the new Default Workspace id (empty agent_id → route scope \
         passes through); got {:?}",
        ev.workspace_id
    );
}
