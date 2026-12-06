//! WS-20c — HTTP integration tests for the SQL-pushed
//! `workspace_id` / `project_id` narrowing on
//! `GET /api/v1/tenant/audit/events`.
//!
//! Spec: `.claude/plan/issues/WS-20c-tenant-audit-server-side-filter.md`.
//!
//! These tests assert the WS-20b client-side shim is retired: the
//! response `total` reflects the narrowed set (no longer the tenant-
//! wide count), the `events` array contains only matching rows, and
//! no `Warning: 299` header is emitted.
//!
//! Auth + seed scaffolding mirrors `ws20_tenant_audit_http.rs`
//! verbatim — the only difference is the URL query string and the
//! assertions.
//!
//! All tests are `#[ignore]`-gated; CI runs them via
//! `make test-integration` with live Postgres + ClickHouse + Scylla.

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
use uuid::Uuid;

// ─── Harness — verbatim from ws20_tenant_audit_http.rs ──────────────────────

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

async fn seed_operator(state: &AppState, tenant_id: &str, email: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "INSERT INTO operators ( \
            operator_id, tenant_id, email, password_hash, full_name, role, \
            is_active, created_by, created_at, updated_at \
         ) \
         VALUES ($1, $2, $3, '$2b$10$placeholder', 'WS-20c Test', 'admin', \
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
        .bind(format!("ws20c-test-{}", &tenant_id[..8]))
        .execute(&state.pool)
        .await
        .expect("insert tenant");
    tenant_id
}

async fn seed_workspace(state: &AppState, tenant_id: &str, slug: &str) -> Uuid {
    let workspace_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'ws20c@example.com')",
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

/// Insert a synthetic audit event into the Postgres `audit_events`
/// table (the dev backend the test harness uses).
async fn seed_audit_event(
    state: &AppState,
    tenant_id: &str,
    workspace_id: Option<&str>,
    project_id: Option<&str>,
    agent_id: &str,
    ts: chrono::DateTime<chrono::Utc>,
    event_type: &str,
) -> Uuid {
    let event_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO audit_events ( \
            event_id, event_type, ts, tenant_id, workspace_id, project_id, \
            agent_id, session_id, actor, tool, resource, outcome, risk_score, detail \
         ) VALUES ($1::uuid, $2, $3::timestamptz, $4, $5, $6, $7, '', 'tester', \
                   'test.tool', 'res', 'permit', 0.1, '{}')",
    )
    .bind(event_id.to_string())
    .bind(event_type)
    .bind(ts.to_rfc3339())
    .bind(tenant_id)
    .bind(workspace_id)
    .bind(project_id)
    .bind(agent_id)
    .execute(&state.pool)
    .await
    .expect("seed audit_event");
    event_id
}

// ─── Tests ───────────────────────────────────────────────────────────────────

/// §F #1 — `?workspace_id=W1` narrows results to events with
/// `workspace_id = W1`.
///
/// Seed 3 events in W1 and 1 event in W2. The narrowed request must
/// return exactly 2 events AND `total == 2` (proving the SQL push-
/// down reached `count` too, not just `query`) AND no `Warning`
/// header (proving the WS-20 shim is gone).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn workspace_id_filter_narrows_results() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let auditor = "ws20c-1@example.com";
    seed_operator(&state, &tenant_id, auditor).await;
    seed_role_grant(
        &state,
        &tenant_id,
        auditor,
        "TenantAuditor",
        "tenant",
        &tenant_id,
    )
    .await;

    let ws_1 = seed_workspace(&state, &tenant_id, "alpha").await;
    let ws_2 = seed_workspace(&state, &tenant_id, "beta").await;
    let now = chrono::Utc::now();
    for i in 0..2 {
        seed_audit_event(
            &state,
            &tenant_id,
            Some(&ws_1.to_string()),
            None,
            &Uuid::new_v4().to_string(),
            now - chrono::Duration::minutes(i),
            "policy_allow",
        )
        .await;
    }
    seed_audit_event(
        &state,
        &tenant_id,
        Some(&ws_2.to_string()),
        None,
        &Uuid::new_v4().to_string(),
        now - chrono::Duration::minutes(10),
        "policy_allow",
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(auditor, "viewer", &tenant_id);

    let resp = http
        .get(format!(
            "{base}/api/v1/tenant/audit/events?workspace_id={ws_1}"
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET tenant/audit/events?workspace_id=...");
    assert_eq!(resp.status().as_u16(), 200, "narrowed query must 200");

    // WS-20c — the `Warning: 299` shim must be gone. Pre-WS-20c the
    // response advertised "narrowing not enforced server-side".
    assert!(
        resp.headers().get("Warning").is_none(),
        "WS-20c must drop the WS-20 Warning-header shim"
    );

    let v: serde_json::Value = resp.json().await.expect("json");
    let events = v["events"].as_array().expect("events array");

    // Narrowed page must contain exactly 2 events (the W1 seeds).
    assert_eq!(
        events.len(),
        2,
        "expected exactly 2 events for ws_1; got {} (events: {events:?})",
        events.len(),
    );

    // The handler computes `total` via `audit_store.count` with the
    // same WHERE clause as `query`. Post-WS-20c that must equal the
    // filtered count, not the tenant-wide (3-row) count. This is the
    // pagination-math fix the spec calls out as the primary motive.
    assert_eq!(
        v["total"].as_i64().unwrap_or(-1),
        2,
        "WS-20c — total must reflect the SQL-narrowed set, not the tenant-wide count"
    );
    assert_eq!(
        v["page_count"].as_i64().unwrap_or(-1),
        2,
        "page_count must match events.len()"
    );
}

/// §F #2 — `?project_id=P1` narrows results to events with
/// `project_id = P1`. Mirrors `workspace_id_filter_narrows_results`
/// shape; project_id is structurally identical at the SQL level.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn project_id_filter_narrows_results() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let auditor = "ws20c-2@example.com";
    seed_operator(&state, &tenant_id, auditor).await;
    seed_role_grant(
        &state,
        &tenant_id,
        auditor,
        "TenantAuditor",
        "tenant",
        &tenant_id,
    )
    .await;

    let ws = seed_workspace(&state, &tenant_id, "prj-test").await;
    // Two synthetic project ids — we don't need real `projects` rows
    // since the audit-row column is independent storage.
    let project_a = Uuid::new_v4();
    let project_b = Uuid::new_v4();
    let now = chrono::Utc::now();
    for i in 0..3 {
        seed_audit_event(
            &state,
            &tenant_id,
            Some(&ws.to_string()),
            Some(&project_a.to_string()),
            &Uuid::new_v4().to_string(),
            now - chrono::Duration::minutes(i),
            "policy_allow",
        )
        .await;
    }
    seed_audit_event(
        &state,
        &tenant_id,
        Some(&ws.to_string()),
        Some(&project_b.to_string()),
        &Uuid::new_v4().to_string(),
        now - chrono::Duration::minutes(10),
        "policy_allow",
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(auditor, "viewer", &tenant_id);

    let resp = http
        .get(format!(
            "{base}/api/v1/tenant/audit/events?project_id={project_a}"
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET tenant/audit/events?project_id=...");
    assert_eq!(resp.status().as_u16(), 200);
    assert!(
        resp.headers().get("Warning").is_none(),
        "WS-20c must drop the WS-20 Warning-header shim"
    );

    let v: serde_json::Value = resp.json().await.expect("json");
    let events = v["events"].as_array().expect("events array");
    assert_eq!(events.len(), 3, "expected exactly 3 events for project_a");
    assert_eq!(
        v["total"].as_i64().unwrap_or(-1),
        3,
        "WS-20c — total must reflect the project_id narrowing"
    );
}

/// §F #3 — `?workspace_id=W1&project_id=P1` AND-composes. A row
/// must match BOTH the workspace and the project to land in the
/// response.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn workspace_and_project_filter_compose() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let auditor = "ws20c-3@example.com";
    seed_operator(&state, &tenant_id, auditor).await;
    seed_role_grant(
        &state,
        &tenant_id,
        auditor,
        "TenantAuditor",
        "tenant",
        &tenant_id,
    )
    .await;

    let ws_1 = seed_workspace(&state, &tenant_id, "ws-compose-1").await;
    let ws_2 = seed_workspace(&state, &tenant_id, "ws-compose-2").await;
    let project_a = Uuid::new_v4();
    let project_b = Uuid::new_v4();
    let now = chrono::Utc::now();

    // Matching row: ws_1 + project_a (the only one that should
    // survive both predicates).
    seed_audit_event(
        &state,
        &tenant_id,
        Some(&ws_1.to_string()),
        Some(&project_a.to_string()),
        &Uuid::new_v4().to_string(),
        now,
        "policy_allow",
    )
    .await;
    // Wrong workspace, right project.
    seed_audit_event(
        &state,
        &tenant_id,
        Some(&ws_2.to_string()),
        Some(&project_a.to_string()),
        &Uuid::new_v4().to_string(),
        now - chrono::Duration::minutes(1),
        "policy_allow",
    )
    .await;
    // Right workspace, wrong project.
    seed_audit_event(
        &state,
        &tenant_id,
        Some(&ws_1.to_string()),
        Some(&project_b.to_string()),
        &Uuid::new_v4().to_string(),
        now - chrono::Duration::minutes(2),
        "policy_allow",
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(auditor, "viewer", &tenant_id);

    let resp = http
        .get(format!(
            "{base}/api/v1/tenant/audit/events?workspace_id={ws_1}&project_id={project_a}"
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET tenant/audit/events?workspace_id=&project_id=");
    assert_eq!(resp.status().as_u16(), 200);
    assert!(
        resp.headers().get("Warning").is_none(),
        "WS-20c must drop the WS-20 Warning-header shim"
    );

    let v: serde_json::Value = resp.json().await.expect("json");
    let events = v["events"].as_array().expect("events array");
    assert_eq!(
        events.len(),
        1,
        "AND-composed filter must surface exactly one matching row"
    );
    assert_eq!(
        v["total"].as_i64().unwrap_or(-1),
        1,
        "total must reflect the AND-composed narrowing"
    );
}
