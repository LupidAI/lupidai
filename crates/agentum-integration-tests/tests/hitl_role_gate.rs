//! 2026-06-03 alert-firing-and-audit-hierarchy plan — Task 2.4.
//!
//! Integration coverage for the new HITL approve/deny endpoint at
//! `POST /workspaces/:ws/projects/:p/firings/:alert_id/hitl`.
//!
//! The endpoint is the Admin-min role gate that the Phase 3 firing-detail
//! page wires to. Phase 3 will thread the decision into the HITL
//! pipeline; for now we only need to prove:
//!
//!   1. Operator role → 403 (role gate fires before any DB work).
//!   2. Admin role → 200, body `{"ok": true}` (decision stamped into
//!      `alerts.detail->hitl_decision` best-effort).
//!
//! Harness mirrors `audit_redaction.rs` (commit `a41c05f2`): per-run
//! Postgres schema via `setup_db()`, real `AppState`, real Axum router,
//! real reqwest client, real HMAC operator header.
//!
//! All tests are `#[ignore]`-gated so `make test-unit` stays green
//! without a live data tier — run with the integration matrix.

use std::sync::Arc;

use agentum_api::AppState;
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
use uuid::Uuid;

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
const PG_DEFAULT: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";
const CH_8123: &str = "http://agentum:agentum_secret@localhost:8123";

fn make_header_for(email: &str, role: &str, tenant_id: &str) -> String {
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
    let hmac_hex = hex::encode(mac.finalize().into_bytes());
    format!("{payload}.{hmac_hex}")
}

async fn setup_db() -> (sqlx::AnyPool, String) {
    sqlx::any::install_default_drivers();
    let base_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| PG_DEFAULT.to_string());

    let schema = format!("test_hitlgate_{}", Uuid::new_v4().simple());
    {
        let admin = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&base_url)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "hitl_role_gate integration test requires Postgres at \
                     TEST_DATABASE_URL ({base_url}); connect failed: {e}. Start the \
                     agentum data tier (PG on host 5432)."
                )
            });
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&admin)
            .await
            .unwrap_or_else(|e| panic!("create schema {schema}: {e}"));
        admin.close().await;
    }

    let url_with_schema = if base_url.contains('?') {
        format!("{base_url}&options=-csearch_path%3D{schema}%2Cpublic")
    } else {
        format!("{base_url}?options=-csearch_path%3D{schema}%2Cpublic")
    };
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(4)
        .connect(&url_with_schema)
        .await
        .expect("connect with per-run search_path");
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("run workspace migrations against hitl_role_gate schema");
    (pool, url_with_schema)
}

async fn build_state(pool: sqlx::AnyPool, schema_url: String) -> Arc<AppState> {
    let (_, enc_hex) = CredentialEncryptor::generate();
    let (_, cap_hex) = CredentialEncryptor::generate();

    let cfg = AgentumConfig {
        encryption_key_hex: enc_hex,
        capability_secret_hex: cap_hex[..64].to_string(),
        operator_secret_hex: TEST_OPERATOR_SECRET_HEX.to_string(),
        hitl_timeout_seconds: 5,
        access_review_days: 90,
        database_url: schema_url.clone(),
        postgres_url: Some(schema_url),
        clickhouse_url: Some(CH_8123.to_string()),
        scylla_nodes: vec!["127.0.0.1:9042".to_string()],
        ..AgentumConfig::default()
    };

    Arc::new(
        AppState::from_config(&cfg, pool)
            .await
            .expect("hitl_role_gate integration test requires reachable ClickHouse + Scylla"),
    )
}

async fn start_server(state: Arc<AppState>) -> (String, tokio::sync::oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let app = agentum_api::build_router(state);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (base_url, shutdown_tx)
}

/// Seed a tenant + workspace + project + agent + alert row. Returns
/// `(tenant_id, workspace_id, project_id, alert_id)`.
async fn seed_chain(pool: &sqlx::AnyPool) -> (String, Uuid, Uuid, String) {
    let tenant_id = Uuid::new_v4().to_string();
    let workspace_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    let agent_id = format!("agt_hitl_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let alert_id = format!("alt_hitl_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let dedup_key = format!("v1:hitl-gate:{}", Uuid::new_v4().simple());
    let now = chrono::Utc::now().to_rfc3339();

    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("hitl-{}", &tenant_id[..8]))
        .execute(pool)
        .await
        .expect("insert tenant");

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'hitl@example.com')",
    )
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("ws-{}", &tenant_id[..8]))
    .bind(format!("ws-{}", &tenant_id[..8]))
    .execute(pool)
    .await
    .expect("insert workspace");

    sqlx::query(
        "INSERT INTO agents (agent_id, tenant_id, name, owner_email, purpose, framework, \
                             status, public_key_pem, private_key_enc, created_at, updated_at) \
         VALUES ($1, $2, $3, 'hitl@example.com', 'hitl-test', 'custom', \
                 'active', '-----BEGIN PUBLIC KEY-----\nhitl-test\n-----END PUBLIC KEY-----', \
                 '', $4, $4)",
    )
    .bind(&agent_id)
    .bind(&tenant_id)
    .bind(format!("agent-hitl-{}", &tenant_id[..8]))
    .bind(&now)
    .execute(pool)
    .await
    .expect("insert agent");

    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                               agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, 'hitl@example.com')",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("proj-hitl-{}", &tenant_id[..8]))
    .bind(format!("proj-hitl-{}", &tenant_id[..8]))
    .bind(&agent_id)
    .execute(pool)
    .await
    .expect("insert project");

    let first_seen = chrono::Utc::now() - chrono::Duration::minutes(5);
    let last_seen = chrono::Utc::now();
    sqlx::query(
        "INSERT INTO alerts \
         (alert_id, tenant_id, agent_id, alert_type, severity, title, detail, status, \
          first_seen_at, last_seen_at, occurrence_count, dedup_key, \
          workspace_id, project_id) \
         VALUES ($1, $2, $3, 'hitl_test', 'warning', 'hitl seed', '{}', 'open', \
                 $4, $5, 1, $6, $7::uuid, $8::uuid)",
    )
    .bind(&alert_id)
    .bind(&tenant_id)
    .bind(&agent_id)
    .bind(first_seen.to_rfc3339())
    .bind(last_seen.to_rfc3339())
    .bind(&dedup_key)
    .bind(workspace_id.to_string())
    .bind(project_id.to_string())
    .execute(pool)
    .await
    .expect("insert alert");

    (tenant_id, workspace_id, project_id, alert_id)
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn operator_hitl_decision_is_rejected_403() {
    let (pool, schema_url) = setup_db().await;
    let state = build_state(pool.clone(), schema_url).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let (tenant_id, workspace_id, project_id, alert_id) = seed_chain(&pool).await;

    let url = format!(
        "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/firings/{alert_id}/hitl"
    );
    let resp = reqwest::Client::new()
        .post(&url)
        .header(
            "X-Agentum-Operator",
            make_header_for("op-hitl@example.com", "operator", &tenant_id),
        )
        .json(&serde_json::json!({"decision": "approve", "reason": "looks fine"}))
        .send()
        .await
        .expect("send POST");

    assert_eq!(
        resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "Operator must be rejected with 403"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn admin_hitl_decision_is_accepted_200() {
    let (pool, schema_url) = setup_db().await;
    let state = build_state(pool.clone(), schema_url).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let (tenant_id, workspace_id, project_id, alert_id) = seed_chain(&pool).await;

    let url = format!(
        "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/firings/{alert_id}/hitl"
    );
    let resp = reqwest::Client::new()
        .post(&url)
        .header(
            "X-Agentum-Operator",
            make_header_for("admin-hitl@example.com", "admin", &tenant_id),
        )
        .json(&serde_json::json!({"decision": "approve", "reason": "ok"}))
        .send()
        .await
        .expect("send POST");

    let status = resp.status();
    let body: serde_json::Value = resp.json().await.expect("response is JSON");
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "Admin must be accepted with 200, body: {body:?}"
    );
    assert_eq!(body, serde_json::json!({"ok": true}));
}
