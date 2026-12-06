//! 2026-06-03 alert-firing-and-audit-hierarchy plan — Task 3.1.
//!
//! Integration coverage for the firing-detail header endpoint
//! `GET /workspaces/:workspace_id/firings/:alert_id`.
//!
//! Shape-only assertion (per the task plan): we seed an `alerts` row
//! with `rule_id = NULL` so the `compute_scope_and_sparkline` helper
//! short-circuits to defaults (scope all zeros, empty sparkline) and
//! avoids the need to wire a real compiled rule + populate ClickHouse.
//! That keeps the wire-contract pinned (the four scope counters are
//! numbers, the sparkline is an array of length ≤ 60) without making
//! this test depend on ClickHouse fixture work that's outside Task 3.1's
//! scope.
//!
//! Harness mirrors `hitl_role_gate.rs` (commit `28c68911`): per-run
//! Postgres schema via `setup_db()`, real `AppState`, real Axum router,
//! real reqwest client, real HMAC operator header.
//!
//! `#[ignore]`-gated so `make test-unit` stays green without a live
//! data tier — run via the integration matrix.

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
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("error")),
        )
        .with_test_writer()
        .try_init();
    sqlx::any::install_default_drivers();
    let base_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| PG_DEFAULT.to_string());

    let schema = format!("test_firinghdr_{}", Uuid::new_v4().simple());
    {
        let admin = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&base_url)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "firing_detail_header integration test requires Postgres at \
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
        .expect("run workspace migrations against firing_detail_header schema");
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
            .expect("firing_detail_header test requires reachable ClickHouse + Scylla"),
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

/// Grant the operator a workspace-scoped role so the `WorkspaceAuditRead`
/// Cedar gate on the new firing-detail header endpoint resolves. Mirrors
/// `ev_be_workspace_posture.rs::grant_workspace_role`.
async fn grant_workspace_role(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    workspace_id: Uuid,
    operator_email: &str,
    role: &str,
) {
    sqlx::query(
        "INSERT INTO role_grants \
         (grant_id, tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, granted_by_email) \
         VALUES ($1::uuid, $2, 'operator', $3, $4, 'workspace', $5, 'fhdr@example.com')",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(operator_email)
    .bind(role)
    .bind(workspace_id.to_string())
    .execute(pool)
    .await
    .expect("insert role_grants");
}

/// Seed tenant + workspace + project + agent + alert row (rule_id NULL,
/// project_id NULL) so the handler's scope/sparkline path short-circuits
/// to defaults. Returns `(tenant_id, workspace_id, alert_id)`.
async fn seed_chain(pool: &sqlx::AnyPool) -> (String, Uuid, String) {
    let tenant_id = Uuid::new_v4().to_string();
    let workspace_id = Uuid::new_v4();
    let agent_id = format!("agt_fhdr_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let alert_id = format!("alt_fhdr_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let dedup_key = format!("v1:firing-detail-hdr:{}", Uuid::new_v4().simple());
    let now = chrono::Utc::now().to_rfc3339();

    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("fhdr-{}", &tenant_id[..8]))
        .execute(pool)
        .await
        .expect("insert tenant");

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'fhdr@example.com')",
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
         VALUES ($1, $2, $3, 'fhdr@example.com', 'fhdr-test', 'custom', \
                 'active', '-----BEGIN PUBLIC KEY-----\nfhdr-test\n-----END PUBLIC KEY-----', \
                 '', $4, $4)",
    )
    .bind(&agent_id)
    .bind(&tenant_id)
    .bind(format!("agent-fhdr-{}", &tenant_id[..8]))
    .bind(&now)
    .execute(pool)
    .await
    .expect("insert agent");

    let first_seen = chrono::Utc::now() - chrono::Duration::minutes(60);
    let last_seen = chrono::Utc::now();
    sqlx::query(
        "INSERT INTO alerts \
         (alert_id, tenant_id, agent_id, alert_type, severity, title, detail, status, \
          first_seen_at, last_seen_at, occurrence_count, dedup_key, \
          workspace_id, project_id, rule_id) \
         VALUES ($1, $2, $3, 'firing_hdr_test', 'warning', 'firing header seed', '{}', 'open', \
                 $4, $5, 1, $6, $7::uuid, NULL, NULL)",
    )
    .bind(&alert_id)
    .bind(&tenant_id)
    .bind(&agent_id)
    .bind(first_seen.to_rfc3339())
    .bind(last_seen.to_rfc3339())
    .bind(&dedup_key)
    .bind(workspace_id.to_string())
    .execute(pool)
    .await
    .expect("insert alert");

    (tenant_id, workspace_id, alert_id)
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn firing_detail_header_returns_well_formed_response() {
    let (pool, schema_url) = setup_db().await;
    let state = build_state(pool.clone(), schema_url).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let (tenant_id, workspace_id, alert_id) = seed_chain(&pool).await;
    grant_workspace_role(
        &pool,
        &tenant_id,
        workspace_id,
        "admin-fhdr@example.com",
        "WorkspaceViewer",
    )
    .await;

    let url = format!("{base}/api/v1/workspaces/{workspace_id}/firings/{alert_id}");
    let resp = reqwest::Client::new()
        .get(&url)
        .header(
            "X-Agentum-Operator",
            make_header_for("admin-fhdr@example.com", "admin", &tenant_id),
        )
        .send()
        .await
        .expect("send GET");

    let status = resp.status();
    let body: serde_json::Value = resp.json().await.expect("response is JSON");
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "expected 200, body: {body:?}"
    );

    // Shape: top-level fields exist.
    assert_eq!(body["alert_id"].as_str(), Some(alert_id.as_str()));
    assert!(body["dedup_key"].is_string(), "dedup_key must be a string");
    assert!(body["severity"].is_string(), "severity must be a string");
    assert!(body["status"].is_string(), "status must be a string");
    assert!(
        body["first_seen_at"].is_string(),
        "first_seen_at must be a string"
    );
    assert!(
        body["last_seen_at"].is_string(),
        "last_seen_at must be a string"
    );
    assert!(
        body["occurrence_count"].is_number(),
        "occurrence_count must be a number"
    );

    // Shape: scope object with four numeric counters.
    let scope = &body["scope"];
    assert!(scope.is_object(), "scope must be an object, got {scope:?}");
    for key in ["projects", "fleets", "endpoints", "agents"] {
        assert!(
            scope[key].is_number(),
            "scope.{key} must be a number, got {scope:?}"
        );
    }

    // Shape: sparkline is an array of length ≤ 60.
    let sparkline = body["sparkline"]
        .as_array()
        .expect("sparkline must be an array");
    assert!(
        sparkline.len() <= 60,
        "sparkline must have ≤60 buckets, got {}",
        sparkline.len()
    );
    // Each bucket (when present) is `{ts, count}` shape.
    for bucket in sparkline {
        assert!(bucket["ts"].is_string(), "bucket.ts must be a string");
        assert!(bucket["count"].is_number(), "bucket.count must be a number");
    }
}
