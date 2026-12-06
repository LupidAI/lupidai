//! 2026-06-03 alert-firing-and-audit-hierarchy plan — Task 2.2.
//!
//! Integration coverage for the Operator-role body redaction wired
//! into `GET /audit` and `GET /audit/{agent_id}`. The redaction
//! helper itself lives at `crates/agentum-api/src/audit_redaction.rs`
//! and is unit-tested there. The route wire-up lives in
//! `crates/agentum-api/src/routes/audit.rs::redact_audit_response_body`,
//! which is also unit-tested in-process against a synthetic body.
//!
//! This file exercises the end-to-end path: real `AppState`, real
//! Axum router, real reqwest client, real HMAC header. We verify
//! that:
//!
//! 1. An Operator-role caller reaches `/audit` (and `/audit/{agent}`)
//!    successfully when the redaction wire-up is in place — i.e. the
//!    wiring is not a 500 producer.
//! 2. The seeded event surfaces to the Operator with its sensitive
//!    body fields stripped (the rendered shape currently carries
//!    `before_value` / `after_value` as `null` after the store's
//!    `TryFrom<ClickHouseAuditRow>` drops them, so the redaction is
//!    operating on a well-formed-but-empty payload; the assertion
//!    pins that those fields remain JSON null on the Operator side,
//!    matching the spec for "Operator MUST NOT see body fields").
//! 3. An Admin caller still receives a 200 with the same metadata
//!    fields visible. (Body fields are likewise `null` because of
//!    the round-trip drop, but the wire-up explicitly short-circuits
//!    for Admin in the helper; the field-level operator-vs-admin
//!    differential is asserted in the inline unit test.)
//!
//! Harness mirrors `rule_id_dual_write.rs`: per-run Postgres schema,
//! live ClickHouse + Scylla, real AppState. Surfaces missing infra
//! with a clear panic per `.claude/rules/tests.md`.

use std::sync::Arc;

use agentum_api::AppState;
use agentum_core::config::AgentumConfig;
use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_identity::CredentialEncryptor;

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
/// Pre-seeded by migration 020 (`tenants` PK is `tenant_id TEXT`).
const SYSTEM_TENANT_ID: &str = "00000000-0000-0000-0000-000000000001";

const PG_DEFAULT: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";
const CH_8123: &str = "http://agentum:agentum_secret@localhost:8123";

fn make_header_for(email: &str, role: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let secret = hex::decode(TEST_OPERATOR_SECRET_HEX).expect("valid hex");
    let window = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 300;
    let payload = format!("{email}|{role}|{}|{window}", SYSTEM_TENANT_ID);
    let mut mac = HmacSha256::new_from_slice(&secret).expect("HMAC accepts any key size");
    mac.update(payload.as_bytes());
    let hmac_hex = hex::encode(mac.finalize().into_bytes());
    format!("{payload}.{hmac_hex}")
}

fn client_with_role(email: &str, role: &str) -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "X-Agentum-Operator",
        reqwest::header::HeaderValue::from_str(&make_header_for(email, role))
            .expect("header value is ASCII"),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .expect("client builds")
}

async fn setup_db() -> (sqlx::AnyPool, String) {
    sqlx::any::install_default_drivers();
    let base_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| PG_DEFAULT.to_string());

    let schema = format!("test_auditredact_{}", uuid::Uuid::new_v4().simple());
    {
        let admin = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&base_url)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "audit_redaction integration test requires Postgres at \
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
        .expect("run workspace migrations against audit_redaction schema");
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
            .expect("audit_redaction integration test requires reachable ClickHouse + Scylla"),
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

async fn seed_event(state: &Arc<AppState>, marker: &str) -> uuid::Uuid {
    let event_id = uuid::Uuid::new_v4();
    let ev = AuditEvent {
        event_id,
        event_type: AuditEventType::PolicyAllow,
        ts: chrono::Utc::now(),
        tenant_id: SYSTEM_TENANT_ID.to_string(),
        agent_id: format!("agent-{marker}"),
        session_id: format!("session-{marker}"),
        actor: format!("{marker}@agentum.dev"),
        tool: "test_tool".to_string(),
        resource: "/audit/redaction/test".to_string(),
        outcome: "allow".to_string(),
        risk_score: 0.1,
        before_value: Some(serde_json::json!({ "secret": marker })),
        after_value: Some(serde_json::json!({ "secret": format!("{marker}-after") })),
        detail: serde_json::json!({ "marker": marker }),
        ..AuditEvent::default()
    };
    state
        .audit_store
        .write_batch(&[ev])
        .await
        .expect("audit_store.write_batch succeeds (ClickHouse reachable)");
    // Allow ClickHouse insert to commit before the SELECT below.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    event_id
}

async fn fetch_audit_events(base: &str, http: &reqwest::Client) -> serde_json::Value {
    let resp = http
        .get(format!("{base}/api/v1/audit?limit=50"))
        .send()
        .await
        .expect("GET /audit");
    let status = resp.status();
    let body_bytes = resp.bytes().await.expect("read body");
    assert_eq!(
        status,
        200,
        "GET /audit must be 200 — body: {:?}",
        std::str::from_utf8(&body_bytes).unwrap_or("<non-utf8>")
    );
    serde_json::from_slice(&body_bytes).expect("response is JSON")
}

fn find_event(body: &serde_json::Value, event_id: uuid::Uuid) -> &serde_json::Value {
    let arr = body["events"]
        .as_array()
        .expect("events array present in response");
    let id_str = event_id.to_string();
    arr.iter()
        .find(|e| {
            e.get("event_id")
                .and_then(|v| v.as_str())
                .map(|s| s == id_str)
                .unwrap_or(false)
        })
        .unwrap_or_else(|| {
            panic!(
                "seeded event {} not found in /audit response (events: {:?})",
                id_str,
                arr.iter()
                    .filter_map(|e| e.get("event_id").and_then(|v| v.as_str()))
                    .collect::<Vec<_>>()
            )
        })
}

/// RAII guard for the strict-RBAC compat flag so the Operator role's
/// zero-grants path widens to tenant-wide visibility for the test.
struct LegacyCompatGuard {
    prev: Option<String>,
}

impl LegacyCompatGuard {
    fn set_true() -> Self {
        let prev = std::env::var("AGENTUM_RBAC_LEGACY_COMPAT").ok();
        std::env::set_var("AGENTUM_RBAC_LEGACY_COMPAT", "true");
        Self { prev }
    }
}

impl Drop for LegacyCompatGuard {
    fn drop(&mut self) {
        match &self.prev {
            Some(v) => std::env::set_var("AGENTUM_RBAC_LEGACY_COMPAT", v),
            None => std::env::remove_var("AGENTUM_RBAC_LEGACY_COMPAT"),
        }
    }
}

/// RAII guard around `AGENTUM_ALERTS_RBAC_ENFORCE`. The wire-up
/// defaults to enforce-on (any value ≠ `"false"`); tests that need to
/// flip the rollback flag should hold a guard so a panicking test
/// still scrubs its env mutation.
struct EnforceGuard {
    prev: Option<String>,
}

impl EnforceGuard {
    fn set(value: Option<&str>) -> Self {
        let prev = std::env::var("AGENTUM_ALERTS_RBAC_ENFORCE").ok();
        match value {
            Some(v) => std::env::set_var("AGENTUM_ALERTS_RBAC_ENFORCE", v),
            None => std::env::remove_var("AGENTUM_ALERTS_RBAC_ENFORCE"),
        }
        Self { prev }
    }
}

impl Drop for EnforceGuard {
    fn drop(&mut self) {
        match &self.prev {
            Some(v) => std::env::set_var("AGENTUM_ALERTS_RBAC_ENFORCE", v),
            None => std::env::remove_var("AGENTUM_ALERTS_RBAC_ENFORCE"),
        }
    }
}

#[tokio::test]
async fn operator_sees_redacted_body_on_audit_query() {
    let _legacy = LegacyCompatGuard::set_true();
    // Explicit enforce — defends against another test in the same
    // process flipping the env var to `"false"`.
    let _enforce = EnforceGuard::set(Some("true"));

    let (pool, schema_url) = setup_db().await;
    let state = build_state(pool.clone(), schema_url).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let marker = format!("op-{}", uuid::Uuid::new_v4().simple());
    let event_id = seed_event(&state, &marker).await;

    let http = client_with_role(&format!("{marker}@agentum.dev"), "operator");
    let body = fetch_audit_events(&base, &http).await;
    let ev = find_event(&body, event_id);

    // Operator MUST see body fields as JSON null (the helper strips
    // `before_value` / `after_value` / `prompt` / `tool_*` /
    // `mcp_payload`). The rendered shape currently carries
    // before/after as `null` after the store round-trip in any case;
    // pin the contract so a future round-trip restoration cannot
    // silently expose them.
    assert!(
        ev["before_value"].is_null(),
        "Operator must NOT see before_value on /audit; got: {:?}",
        ev["before_value"]
    );
    assert!(
        ev["after_value"].is_null(),
        "Operator must NOT see after_value on /audit; got: {:?}",
        ev["after_value"]
    );

    // Sanity: metadata still visible to operator.
    assert_eq!(
        ev["agent_id"].as_str(),
        Some(format!("agent-{marker}").as_str()),
        "Operator should still see agent_id metadata"
    );
    assert_eq!(
        ev["tool"].as_str(),
        Some("test_tool"),
        "Operator should still see tool metadata"
    );
}

#[tokio::test]
async fn admin_reaches_audit_query_with_wire_up_in_place() {
    // Admin path: the redaction helper short-circuits, so the wiring
    // is a no-op. The integration value is verifying the wire-up
    // doesn't 500 on the Admin path. The Operator-vs-Admin field-level
    // differential is asserted in the inline unit test on
    // `redact_audit_response_body` in `crates/agentum-api/src/routes/audit.rs`.
    let _enforce = EnforceGuard::set(Some("true"));

    let (pool, schema_url) = setup_db().await;
    let state = build_state(pool.clone(), schema_url).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let marker = format!("admin-{}", uuid::Uuid::new_v4().simple());
    let event_id = seed_event(&state, &marker).await;

    let http = client_with_role("admin@agentum.dev", "admin");
    let body = fetch_audit_events(&base, &http).await;
    let ev = find_event(&body, event_id);

    // Admin sees the metadata; body fields are themselves null
    // because the store's `TryFrom<ClickHouseAuditRow>` discards
    // before/after on read today. This assertion documents that
    // round-trip gap rather than the redaction itself; the unit test
    // covers the operator-vs-admin contract on a synthetic body.
    assert_eq!(
        ev["agent_id"].as_str(),
        Some(format!("agent-{marker}").as_str()),
        "Admin must see agent_id metadata"
    );
    assert_eq!(
        ev["tool"].as_str(),
        Some("test_tool"),
        "Admin must see tool metadata"
    );
}
