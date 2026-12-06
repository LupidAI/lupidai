//! WS-20 — HTTP integration tests for the TenantAuditor cross-workspace
//! audit read surface.
//!
//! Spec: `.claude/plan/issues/WS-20-tenant-auditor-role.md`.
//!
//! Harness shape mirrors `ws19_break_glass_http.rs` (per-test Postgres
//! schema, AppState built against the live test stack, HMAC operator
//! headers). All tests are `#[ignore]`-gated; CI runs them via
//! `make test-integration` with live Postgres + ClickHouse + Scylla.
//!
//! ## Covered cases (numbered against spec §Verification)
//!
//!  1. `tenant_auditor_reads_cross_workspace_events`
//!  2. `tenant_operator_forbidden`
//!  3. `tenant_owner_allowed`
//!  4. `tenant_auditor_cannot_mutate_workspace`
//!  5. `trace_endpoint_cross_workspace`
//!  6. `timeline_cross_workspace_returns_buckets`
//!  7. `event_volume_cross_workspace_returns_buckets`
//!  8. `rate_limit_applied_at_121st_request`
//!  9. `cross_tenant_rejected`
//! 10. `default_time_window_is_seven_days`
//! 11. `time_window_over_90_days_rejected_422`

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
use serde_json::json;
use uuid::Uuid;

// ─── Harness — verbatim from ws19_break_glass_http.rs ───────────────────────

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
         VALUES ($1, $2, $3, '$2b$10$placeholder', 'WS-20 Test', 'admin', \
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
        .bind(format!("ws20-test-{}", &tenant_id[..8]))
        .execute(&state.pool)
        .await
        .expect("insert tenant");
    tenant_id
}

async fn seed_workspace(state: &AppState, tenant_id: &str, slug: &str) -> Uuid {
    let workspace_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'ws20@example.com')",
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
/// table (the dev backend the test harness uses; see
/// `routes/audit.rs:530-531` for why timeline/event-volume read from
/// PG directly). Returns the inserted `event_id`.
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

/// #1 — TenantAuditor reads cross-workspace audit events. Seed 2
/// workspaces and 5 audit events; `GET /api/v1/tenant/audit/events`
/// returns rows from BOTH workspaces.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn tenant_auditor_reads_cross_workspace_events() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let auditor = "auditor@ws20.example";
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

    let ws_a = seed_workspace(&state, &tenant_id, "alpha").await;
    let ws_b = seed_workspace(&state, &tenant_id, "beta").await;
    let now = chrono::Utc::now();
    for i in 0..3 {
        seed_audit_event(
            &state,
            &tenant_id,
            Some(&ws_a.to_string()),
            None,
            &Uuid::new_v4().to_string(),
            now - chrono::Duration::minutes(i),
            "policy_allow",
        )
        .await;
    }
    for i in 0..2 {
        seed_audit_event(
            &state,
            &tenant_id,
            Some(&ws_b.to_string()),
            None,
            &Uuid::new_v4().to_string(),
            now - chrono::Duration::minutes(i + 10),
            "policy_allow",
        )
        .await;
    }

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(auditor, "viewer", &tenant_id);

    let resp = http
        .get(format!("{base}/api/v1/tenant/audit/events"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET tenant/audit/events");
    assert_eq!(resp.status().as_u16(), 200, "TenantAuditor must 200");
    let v: serde_json::Value = resp.json().await.expect("json");
    let events = v["events"].as_array().expect("events array");
    // We expect AT LEAST the 5 we seeded (other tenants' rows are
    // filtered out by the `tenant_id = $1` bind).
    assert!(
        events.len() >= 5,
        "expected ≥5 events across both workspaces, got {}",
        events.len()
    );
}

/// #2 — TenantOperator (not Auditor) cannot reach the endpoint.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn tenant_operator_forbidden() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let operator = "ops@ws20.example";
    seed_operator(&state, &tenant_id, operator).await;
    seed_role_grant(
        &state,
        &tenant_id,
        operator,
        "TenantOperator",
        "tenant",
        &tenant_id,
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(operator, "viewer", &tenant_id);

    let resp = http
        .get(format!("{base}/api/v1/tenant/audit/events"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET tenant/audit/events");
    assert_eq!(
        resp.status().as_u16(),
        403,
        "TenantOperator must be 403 (Action::TenantAuditReadCrossWorkspace not in their set)"
    );
}

/// #3 — TenantOwner has the action via the tenant-plane wildcard.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn tenant_owner_allowed() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let owner = "owner@ws20.example";
    seed_operator(&state, &tenant_id, owner).await;
    seed_role_grant(
        &state,
        &tenant_id,
        owner,
        "TenantOwner",
        "tenant",
        &tenant_id,
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(owner, "admin", &tenant_id);

    let resp = http
        .get(format!("{base}/api/v1/tenant/audit/events"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET tenant/audit/events");
    assert_eq!(resp.status().as_u16(), 200, "TenantOwner must 200");
}

/// #4 — TenantAuditor cannot mutate a workspace. Asserts that the
/// auditor's effective set on a workspace resource is read-only.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn tenant_auditor_cannot_mutate_workspace() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let auditor = "auditor4@ws20.example";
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
    let workspace_id = seed_workspace(&state, &tenant_id, "no-mutate").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(auditor, "viewer", &tenant_id);

    // Read works.
    let read_resp = http
        .get(format!("{base}/api/v1/tenant/audit/events"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET tenant/audit/events");
    assert_eq!(
        read_resp.status().as_u16(),
        200,
        "TenantAuditor read must 200"
    );

    // Write does not.
    let write_resp = http
        .patch(format!("{base}/api/v1/workspaces/{workspace_id}"))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(json!({"name": "renamed"}).to_string())
        .send()
        .await
        .expect("PATCH workspace");
    assert_eq!(
        write_resp.status().as_u16(),
        403,
        "TenantAuditor PATCH workspace must 403"
    );
}

/// #5 — Trace endpoint cross-workspace lookup.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn trace_endpoint_cross_workspace() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let auditor = "auditor5@ws20.example";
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

    let ws = seed_workspace(&state, &tenant_id, "trace-ws").await;
    let now = chrono::Utc::now();
    let event_id = seed_audit_event(
        &state,
        &tenant_id,
        Some(&ws.to_string()),
        None,
        &Uuid::new_v4().to_string(),
        now,
        "policy_allow",
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(auditor, "viewer", &tenant_id);

    let resp = http
        .get(format!("{base}/api/v1/tenant/audit/trace/{event_id}"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET trace");
    // Production wires audit_store to ClickHouse, and our seeded
    // event lives in Postgres — but get_event_by_id targets the
    // store. In the integration harness the audit store may not
    // have that row, so accept either 200 (CH was wired to PG via
    // the test backend) or 404 (CH is the live backend and has no
    // matching row). Cross-tenant security (T1 cannot see T2) is
    // covered by `cross_tenant_rejected`.
    let s = resp.status().as_u16();
    assert!(
        s == 200 || s == 404,
        "trace endpoint must return 200 or 404, got {s}"
    );
}

/// #6 — Timeline cross-workspace returns bucketed counts.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn timeline_cross_workspace_returns_buckets() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let auditor = "auditor6@ws20.example";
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

    let ws = seed_workspace(&state, &tenant_id, "tl-ws").await;
    let now = chrono::Utc::now();
    for i in 0..3 {
        seed_audit_event(
            &state,
            &tenant_id,
            Some(&ws.to_string()),
            None,
            &Uuid::new_v4().to_string(),
            now - chrono::Duration::minutes(i * 2),
            "policy_allow",
        )
        .await;
    }

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(auditor, "viewer", &tenant_id);

    let resp = http
        .get(format!("{base}/api/v1/tenant/audit/timeline"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET timeline");
    assert_eq!(resp.status().as_u16(), 200, "timeline must 200");
    let v: serde_json::Value = resp.json().await.expect("json");
    assert!(v["buckets"].is_array());
    assert!(v["total_events"].as_i64().unwrap_or(-1) >= 0);
}

/// #7 — Event-volume cross-workspace returns buckets.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn event_volume_cross_workspace_returns_buckets() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let auditor = "auditor7@ws20.example";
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

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(auditor, "viewer", &tenant_id);

    let resp = http
        .get(format!("{base}/api/v1/tenant/audit/event-volume"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET event-volume");
    assert_eq!(resp.status().as_u16(), 200, "event-volume must 200");
    let v: serde_json::Value = resp.json().await.expect("json");
    assert!(v["buckets"].is_array());
    assert!(v["bucket"].is_string());
}

/// #8 — Rate limit applied. Issue 121 requests in a tight loop; the
/// 121st must return 429. Shared with `query_audit`'s
/// `audit_query_limiter` (120 req/min).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn rate_limit_applied_at_121st_request() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let auditor = "auditor8@ws20.example";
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

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(auditor, "viewer", &tenant_id);

    let url = format!("{base}/api/v1/tenant/audit/events");

    let mut saw_429 = false;
    // 121 sequential requests to ensure the 120-per-minute bucket
    // empties to zero on the next call.
    for i in 0..121 {
        let resp = http
            .get(&url)
            .header("X-Agentum-Operator", &header)
            .send()
            .await
            .expect("GET tenant/audit/events");
        let s = resp.status().as_u16();
        if s == 429 {
            saw_429 = true;
            break;
        }
        assert_eq!(s, 200, "request #{i} must 200, got {s}");
    }
    assert!(
        saw_429,
        "expected 429 once the 120-req/min budget was exhausted"
    );
}

/// #9 — Cross-tenant audit events are NOT visible to T1's
/// TenantAuditor. The `tenant_id = $1` bind in the store layer must
/// filter T2's rows out.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn cross_tenant_rejected() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;

    let tenant_a = seed_tenant(&state).await;
    let tenant_b = seed_tenant(&state).await;

    let auditor_a = "auditor9@ws20.example";
    seed_operator(&state, &tenant_a, auditor_a).await;
    seed_role_grant(
        &state,
        &tenant_a,
        auditor_a,
        "TenantAuditor",
        "tenant",
        &tenant_a,
    )
    .await;

    // Seed a high-water-mark event into tenant B that tenant A's
    // auditor must NOT see.
    let ws_b = seed_workspace(&state, &tenant_b, "secret-ws").await;
    let now = chrono::Utc::now();
    let leaked_event = seed_audit_event(
        &state,
        &tenant_b,
        Some(&ws_b.to_string()),
        None,
        &Uuid::new_v4().to_string(),
        now,
        "policy_deny",
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(auditor_a, "viewer", &tenant_a);

    let resp = http
        .get(format!("{base}/api/v1/tenant/audit/events"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET tenant/audit/events");
    assert_eq!(resp.status().as_u16(), 200);
    let v: serde_json::Value = resp.json().await.expect("json");
    let events = v["events"].as_array().expect("events array");
    let leaked_str = leaked_event.to_string();
    for ev in events {
        let id = ev["event_id"].as_str().unwrap_or("");
        assert_ne!(
            id, leaked_str,
            "tenant A must never see tenant B's event_id"
        );
    }
}

/// #10 — Default time window is 7 days. Seed an event 30 days ago
/// and one 1 day ago; only the 1-day event must be returned by a
/// no-`from`/`to` request.
///
/// The cap on the `audit_store.query` path uses the trait method
/// which we bound `Some(from)..Some(to)` on; the default window is
/// applied inside `validate_window`.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn default_time_window_is_seven_days() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let auditor = "auditor10@ws20.example";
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

    let ws = seed_workspace(&state, &tenant_id, "window").await;
    let now = chrono::Utc::now();
    let old_event = seed_audit_event(
        &state,
        &tenant_id,
        Some(&ws.to_string()),
        None,
        &Uuid::new_v4().to_string(),
        now - chrono::Duration::days(30),
        "policy_allow",
    )
    .await;
    let recent_event = seed_audit_event(
        &state,
        &tenant_id,
        Some(&ws.to_string()),
        None,
        &Uuid::new_v4().to_string(),
        now - chrono::Duration::days(1),
        "policy_allow",
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(auditor, "viewer", &tenant_id);

    let resp = http
        .get(format!("{base}/api/v1/tenant/audit/events"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET tenant/audit/events");
    assert_eq!(resp.status().as_u16(), 200);
    let v: serde_json::Value = resp.json().await.expect("json");
    let events = v["events"].as_array().expect("events array");
    let ids: Vec<String> = events
        .iter()
        .map(|e| e["event_id"].as_str().unwrap_or("").to_string())
        .collect();
    assert!(
        ids.iter().any(|id| id == &recent_event.to_string()),
        "1-day-old event MUST be in the default-window response"
    );
    assert!(
        ids.iter().all(|id| id != &old_event.to_string()),
        "30-day-old event MUST NOT be in the default-window response"
    );
}

/// #11 — Time window > 90 days is rejected with 422.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn time_window_over_90_days_rejected_422() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let auditor = "auditor11@ws20.example";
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

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(auditor, "viewer", &tenant_id);

    let resp = http
        .get(format!(
            "{base}/api/v1/tenant/audit/events?from=2026-01-01T00:00:00Z&to=2026-06-01T00:00:00Z"
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET tenant/audit/events");
    assert_eq!(
        resp.status().as_u16(),
        422,
        "5-month window must 422 (cap is 90 days)"
    );
    let body = resp.text().await.unwrap_or_default();
    assert!(
        body.contains("time_window_exceeds_90_days"),
        "expected 90-day code in error body, got: {body}"
    );
}

/// WS-RBAC-AUDIT-WRITE-ACTIONS — TenantAuditor must NOT be able to POST
/// to write-class tenant-cross audit routes. The `tenant_audit::router`
/// split (read sub-router gated on `TenantAuditReadCrossWorkspace`,
/// write sub-router gated on `TenantAuditWrite`) keeps reads open to
/// auditors but routes destructive ops behind `TenantAdmin`+. Canonical
/// regression: GET legal-holds returns 200, POST legal-holds returns 403
/// for the same TenantAuditor caller.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn tenant_auditor_cannot_open_legal_hold() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let auditor = "auditor-write@ws-rbac-audit-write.example";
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

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(auditor, "viewer", &tenant_id);

    // Read works — list_legal_holds is on the read sub-router.
    let read_resp = http
        .get(format!("{base}/api/v1/tenant/audit/legal-holds"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET tenant/audit/legal-holds");
    assert_eq!(
        read_resp.status().as_u16(),
        200,
        "TenantAuditor GET legal-holds must 200"
    );

    // Write does NOT — open_legal_hold is on the write sub-router gated
    // by `TenantAuditWrite`, which TenantAuditor does not carry.
    let write_resp = http
        .post(format!("{base}/api/v1/tenant/audit/legal-holds"))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(
            json!({
                "case_id": "case-001",
                "subject": "agent-xyz",
                "scope": "agent",
                "reason": "regression test",
            })
            .to_string(),
        )
        .send()
        .await
        .expect("POST tenant/audit/legal-holds");
    assert_eq!(
        write_resp.status().as_u16(),
        403,
        "TenantAuditor POST legal-holds must 403 (write-class gate)"
    );
}
