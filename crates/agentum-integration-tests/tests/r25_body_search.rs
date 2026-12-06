//! R25 Phase 4 — live integration test for ClickHouse body content
//! search on the endpoint per-event read surface (`GET /logs/events`).
//!
//! Boots the full API in-process against the **real** agentum data tier
//! (Postgres on host **5432**, ClickHouse on **8123**), inserts three
//! `endpoint_audit_events` rows for the system tenant with distinct
//! `body_redacted` content through the live durable store (which also
//! materializes the `bf_body_token` / `bf_body_ngram` skip indexes via
//! `ensure_endpoint_audit_schema`, called by `AppState::from_config`),
//! then queries `GET /logs/events?q=<token>` through the admin API and
//! asserts that ONLY the matching, tenant-scoped row is returned.
//!
//! Per `.claude/rules/tests.md` this surfaces missing infra (panics with
//! a clear message) rather than skipping silently — it MUST pass for
//! real against the live ClickHouse on :8123.

use std::sync::Arc;

use agentum_api::{spawn_background_tasks, AppState};
use agentum_audit::EndpointAuditRow;
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
/// `tenants` PK is `tenant_id TEXT`; pre-seeded by migration 020 so the
/// admin HMAC payload resolves a real tenant. This is a valid UUID
/// string, so the route's `coerce_uuid` parses it directly — the seeded
/// rows use the same parsed UUID for tenant scoping.
const SYSTEM_TENANT_ID: &str = "00000000-0000-0000-0000-000000000001";

const PG_DEFAULT: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";
const CH_8123: &str = "http://agentum:agentum_secret@localhost:8123";

static SETUP_GUARD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn make_admin_header() -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let secret = hex::decode(TEST_OPERATOR_SECRET_HEX).expect("valid hex");
    let window = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 300;
    // role=admin (NOT superadmin) so `list_events` pins the tenant to
    // this payload's tenant_id — exercising the authed-identity tenant
    // scoping path, never a query param.
    let payload = format!("test@agentum.dev|admin|{}|{window}", SYSTEM_TENANT_ID);
    let mut mac = HmacSha256::new_from_slice(&secret).expect("HMAC accepts any key size");
    mac.update(payload.as_bytes());
    let hmac_hex = hex::encode(mac.finalize().into_bytes());
    format!("{payload}.{hmac_hex}")
}

fn admin_client() -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "X-Agentum-Operator",
        reqwest::header::HeaderValue::from_str(&make_admin_header())
            .expect("header value is ASCII"),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .expect("client builds")
}

async fn setup_db() -> sqlx::AnyPool {
    sqlx::any::install_default_drivers();
    let base_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| PG_DEFAULT.to_string());

    let schema = format!("test_r25bs_{}", uuid::Uuid::new_v4().simple());
    {
        let admin = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&base_url)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "R25 body-search test requires Postgres at TEST_DATABASE_URL \
                     ({base_url}); connect failed: {e}. Start the agentum data tier \
                     (PG on host 5432)."
                )
            });
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&admin)
            .await
            .unwrap();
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
        .expect("run workspace migrations against the R25 body-search test schema");
    std::env::set_var("R25_BS_SCHEMA_DB_URL", &url_with_schema);
    pool
}

async fn build_state(pool: sqlx::AnyPool) -> Arc<AppState> {
    let (_, enc_hex) = CredentialEncryptor::generate();
    let (_, cap_hex) = CredentialEncryptor::generate();
    let schema_url =
        std::env::var("R25_BS_SCHEMA_DB_URL").unwrap_or_else(|_| PG_DEFAULT.to_string());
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
            .expect("R25 body-search test requires a reachable ClickHouse + Scylla"),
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

fn seed_row(
    tenant: uuid::Uuid,
    device: uuid::Uuid,
    kind: &str,
    body: &str,
    occurred_at: chrono::DateTime<chrono::Utc>,
) -> EndpointAuditRow {
    EndpointAuditRow {
        tenant_id: tenant,
        workspace_id: None,
        project_id: None,
        fleet_id: None,
        device_id: device,
        agent_id: uuid::Uuid::new_v4(),
        event_id: uuid::Uuid::new_v4(),
        occurred_at,
        received_at: occurred_at,
        kind: kind.to_string(),
        severity: "info".to_string(),
        payload: serde_json::json!({ "type": kind, "body": body }).to_string(),
        body_redacted: Some(body.to_string()),
        pii_kinds: vec![],
        segment_id: uuid::Uuid::new_v4(),
        tenant_tier: "paid".to_string(),
        severity_band: String::new(),
        health_state: String::new(),
        anomaly_kind: String::new(),
    }
}

#[tokio::test]
async fn r25_body_search_returns_only_matching_tenant_scoped_rows() {
    let _setup = SETUP_GUARD.lock().await;
    let pool = setup_db().await;
    let state = build_state(pool.clone()).await;
    let schema_url =
        std::env::var("R25_BS_SCHEMA_DB_URL").unwrap_or_else(|_| PG_DEFAULT.to_string());
    spawn_background_tasks(schema_url, state.clone());
    let (base, shutdown) = start_server(state.clone()).await;
    let http = admin_client();

    // The admin HMAC pins reads to this UUID (parsed from SYSTEM_TENANT_ID).
    let tenant = uuid::Uuid::parse_str(SYSTEM_TENANT_ID).expect("valid system tenant uuid");
    let other_tenant = uuid::Uuid::new_v4();
    let device = uuid::Uuid::new_v4();
    let now = chrono::Utc::now();

    // Unique marker token per run so a shared CH table can't leak rows
    // from a previous run into the assertion.
    let marker = format!("zzmarker{}", uuid::Uuid::new_v4().simple());

    // 3 rows for THIS tenant: only one contains the marker token.
    // + 1 row for ANOTHER tenant that DOES contain the marker — must be
    //   excluded by the authed-identity tenant scoping.
    let rows = vec![
        seed_row(
            tenant,
            device,
            "prompt_captured",
            &format!("user asked about the {marker} secret plan"),
            now - chrono::Duration::seconds(30),
        ),
        seed_row(
            tenant,
            device,
            "prompt_captured",
            "totally unrelated benign prompt content",
            now - chrono::Duration::seconds(20),
        ),
        seed_row(
            tenant,
            device,
            "decision_emitted",
            "another row with no interesting tokens here",
            now - chrono::Duration::seconds(10),
        ),
        seed_row(
            other_tenant,
            device,
            "prompt_captured",
            &format!("cross tenant {marker} must not leak"),
            now - chrono::Duration::seconds(5),
        ),
    ];
    state
        .endpoint_durable
        .insert_endpoint_batch(&rows)
        .await
        .expect("seed endpoint_audit_events in ClickHouse");

    let from = (now - chrono::Duration::hours(1)).to_rfc3339();
    let to = (now + chrono::Duration::hours(1)).to_rfc3339();

    // Poll for the async-insert buffer to flush, then assert the token
    // search returns EXACTLY the one matching, tenant-scoped row.
    let mut matched: Option<serde_json::Value> = None;
    for _ in 0..30 {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let resp = http
            .get(format!("{base}/api/v1/logs/events"))
            .query(&[
                ("q", marker.as_str()),
                ("from", from.as_str()),
                ("to", to.as_str()),
                ("limit", "100"),
            ])
            .send()
            .await
            .expect("GET /logs/events?q=");
        assert_eq!(
            resp.status(),
            200,
            "logs/events failed: {:?}",
            resp.text().await
        );
        let body: serde_json::Value = resp.json().await.expect("events json");
        let events = body["events"].as_array().expect("events array").clone();
        if !events.is_empty() {
            matched = Some(serde_json::Value::Array(events));
            break;
        }
    }
    let events = matched
        .expect("token search should return the one matching row once CH flushed")
        .as_array()
        .expect("array")
        .clone();

    // Exactly one row, it is the marker row, and it is tenant-scoped.
    assert_eq!(
        events.len(),
        1,
        "token search must return ONLY the single matching row, got {events:?}"
    );
    let ev = &events[0];
    assert_eq!(
        ev["tenant_id"].as_str(),
        Some(SYSTEM_TENANT_ID),
        "returned row must be scoped to the authed tenant: {ev:?}"
    );
    assert_eq!(
        ev["kind"].as_str(),
        Some("prompt_captured"),
        "the marker row is the prompt_captured one: {ev:?}"
    );
    let payload_body = ev["payload"]["body"].as_str().unwrap_or("");
    assert!(
        payload_body.contains(&marker),
        "the returned row must be the one whose body contains the marker token: {ev:?}"
    );

    // Substring search via ?qsub= must also return only the tenant-scoped
    // marker row (and never the cross-tenant one).
    let sub_resp = http
        .get(format!("{base}/api/v1/logs/events"))
        .query(&[
            ("qsub", marker.as_str()),
            ("from", from.as_str()),
            ("to", to.as_str()),
            ("limit", "100"),
        ])
        .send()
        .await
        .expect("GET /logs/events?qsub=");
    assert_eq!(sub_resp.status(), 200);
    let sub_body: serde_json::Value = sub_resp.json().await.expect("qsub json");
    let sub_events = sub_body["events"].as_array().expect("array");
    assert_eq!(
        sub_events.len(),
        1,
        "substring search is also tenant-scoped to one row: {sub_events:?}"
    );
    assert_eq!(
        sub_events[0]["tenant_id"].as_str(),
        Some(SYSTEM_TENANT_ID),
        "no cross-tenant leak via qsub"
    );

    // Sanity: a token that exists in NO row returns nothing.
    let none_resp = http
        .get(format!("{base}/api/v1/logs/events"))
        .query(&[
            ("q", "definitelynosuchtoken99"),
            ("from", from.as_str()),
            ("to", to.as_str()),
        ])
        .send()
        .await
        .expect("GET /logs/events?q=<none>");
    assert_eq!(none_resp.status(), 200);
    let none_body: serde_json::Value = none_resp.json().await.expect("none json");
    assert_eq!(
        none_body["events"].as_array().map(|a| a.len()),
        Some(0),
        "non-existent token must return zero rows: {none_body:?}"
    );

    let _ = shutdown.send(());
}
