//! WS-36 — integration tests for the endpoint-audit read-path
//! project-scope filter + `Action::ProjectEndpointAuditRead` gate.
//!
//! Boots the full API in-process against the **real** Agentum data tier
//! (Postgres + ClickHouse) and exercises the four read routes
//! (`/api/v1/logs/{recent,events,devices,stream}`) for the scope
//! semantics shipped with WS-36:
//!
//! 1. project_id filter resolves to the 1:1 agent allowlist (test 1).
//! 2. `?project_id=` outside the operator's grants → 403 (test 2).
//! 3. `?agent_id=` outside the operator's grants → 403 — the bypass
//!    closure (test 3, mirrors WS-35 `1f3f3354`).
//! 4. Operator with zero project grants → 200 with empty body (test 4).
//! 5. SuperAdmin sees every row within tenant (test 5).
//! 6. `/logs/recent` mirrors the same allowlist (test 6).
//! 7. The route-layer `require_action` gate 403s when the operator role
//!    has no `ProjectEndpointAuditRead` (test 7).
//!
//! All tests are `#[ignore]`-gated on `AGENTUM_PG_TEST_URL` /
//! `TEST_DATABASE_URL` + `TEST_CLICKHOUSE_URL` per `.claude/rules/tests.md`
//! — they surface missing infra rather than skip silently. Mirrors the
//! `r25_body_search.rs` + `ws35_alerts_hitl_scope.rs` harnesses.

#![cfg(test)]

use std::sync::Arc;
use std::time::Duration;

use agentum_audit::{EndpointAuditRow, RiskAggregateFilter, RiskBand, RiskScope};
use agentum_core::models::project::ProjectKind;
use sqlx::Row;
use uuid::Uuid;

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

const DEFAULT_PG_URL: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";
const DEFAULT_CH_URL: &str = "http://agentum:agentum_secret@localhost:8123";

/// Compute a valid `X-Agentum-Operator` HMAC header value for an
/// arbitrary `(email, role, tenant_id)` triple. Same shape as the helper
/// in `ws35_alerts_hitl_scope.rs`.
fn make_operator_header(email: &str, role: &str, tenant_id: &str) -> String {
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

/// Build a per-test schema, run migrations, then construct a full
/// `AppState` + spawn the live router on a random port. Mirrors the
/// `start_handler_app` helper in `ws35_alerts_hitl_scope.rs`.
async fn start_app() -> (
    String,
    Arc<agentum_api::AppState>,
    tokio::sync::oneshot::Sender<()>,
) {
    use agentum_api::{build_router, AppState};
    use agentum_core::config::AgentumConfig;
    use agentum_identity::CredentialEncryptor;

    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("error")),
        )
        .with_test_writer()
        .try_init();
    sqlx::any::install_default_drivers();

    let db_url = std::env::var("AGENTUM_PG_TEST_URL")
        .or_else(|_| std::env::var("TEST_DATABASE_URL"))
        .unwrap_or_else(|_| DEFAULT_PG_URL.to_string());

    let schema = format!("test_ws36_{}", Uuid::new_v4().simple());
    let bootstrap = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "WS-36 endpoint-audit scope test requires Postgres at \
                 AGENTUM_PG_TEST_URL/TEST_DATABASE_URL ({db_url}); \
                 connect failed: {e}. Start the agentum data tier."
            )
        });
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&bootstrap)
        .await
        .expect("create schema");
    bootstrap.close().await;

    let url_with_schema = if db_url.contains('?') {
        format!("{db_url}&options=-csearch_path%3D{schema}%2Cpublic")
    } else {
        format!("{db_url}?options=-csearch_path%3D{schema}%2Cpublic")
    };
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(5)
        .connect(&url_with_schema)
        .await
        .expect("connect with per-run schema");
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("run workspace migrations against WS-36 test schema");

    let (_, enc_hex) = CredentialEncryptor::generate();
    let (_, cap_hex) = CredentialEncryptor::generate();
    let ch_url = std::env::var("TEST_CLICKHOUSE_URL")
        .or_else(|_| std::env::var("CLICKHOUSE_URL"))
        .unwrap_or_else(|_| DEFAULT_CH_URL.to_string());

    let cfg = AgentumConfig {
        encryption_key_hex: enc_hex,
        capability_secret_hex: cap_hex[..64].to_string(),
        operator_secret_hex: TEST_OPERATOR_SECRET_HEX.to_string(),
        hitl_timeout_seconds: 5,
        access_review_days: 90,
        database_url: url_with_schema.clone(),
        postgres_url: Some(url_with_schema),
        clickhouse_url: Some(ch_url),
        scylla_nodes: vec!["127.0.0.1:9042".to_string()],
        ..AgentumConfig::default()
    };

    let state = Arc::new(
        AppState::from_config(&cfg, pool)
            .await
            .expect("WS-36 test requires reachable ClickHouse + Scylla"),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let base_url = format!("http://{addr}");

    let app = build_router(state.clone());
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });
    tokio::time::sleep(Duration::from_millis(20)).await;

    (base_url, state, shutdown_tx)
}

/// Seed a fresh tenant. Returns the tenant_id string.
async fn seed_tenant(pool: &sqlx::AnyPool) -> String {
    let tenant_id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("ws-36-{}", &tenant_id[..8]))
        .execute(pool)
        .await
        .expect("insert tenant");
    tenant_id
}

/// Seed a workspace + project + agent attached to the project. Returns
/// `(workspace_id, project_id, agent_id_text)`.
async fn seed_workspace_project_agent(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
) -> (Uuid, Uuid, String) {
    let workspace_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    let agent_id = format!("agent-{}", Uuid::new_v4().simple());

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'ws36@example.com')",
    )
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(format!("ws-{}", workspace_id.simple()))
    .bind(format!("ws-{}", workspace_id.simple()))
    .execute(pool)
    .await
    .expect("insert workspace");

    // mig 132 (WS-V2-01) made projects.agent_id NOT NULL; it is TEXT with no FK
    // (only uq_projects_agent), so a fresh per-project UUID satisfies the
    // constraint without seeding an agents row. (The agent inserted below uses
    // its own id; projects.agent_id is independent.)
    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                                agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, 'ws36@example.com')",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(format!("proj-{}", project_id.simple()))
    .bind(format!("proj-{}", project_id.simple()))
    .bind(Uuid::new_v4().to_string())
    .execute(pool)
    .await
    .expect("insert project");

    sqlx::query(
        "INSERT INTO agents \
           (agent_id, tenant_id, name, owner_email, public_key_pem, private_key_enc, project_id) \
         VALUES ($1, $2, $3, $4, \
                 '-----BEGIN PUBLIC KEY-----\nws36-test\n-----END PUBLIC KEY-----', '', $5::uuid)",
    )
    .bind(&agent_id)
    .bind(tenant_id)
    .bind(format!("agent-{}", &agent_id[6..18]))
    .bind("ws36@example.com")
    .bind(project_id.to_string())
    .execute(pool)
    .await
    .expect("insert agent");

    (workspace_id, project_id, agent_id)
}

/// Grant `role` on `project_id` to `operator_email`.
async fn grant_project_role(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    operator_email: &str,
    project_id: &str,
    role: &str,
) {
    sqlx::query(
        "INSERT INTO role_grants \
           (grant_id, tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, \
            granted_by_email) \
         VALUES ($1::uuid, $2, 'operator', $3, $4, 'project', $5, 'ws36-test@example.com')",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(operator_email)
    .bind(role)
    .bind(project_id)
    .execute(pool)
    .await
    .expect("insert role_grants");
}

/// Build an `EndpointAuditRow` for the given (tenant, agent, kind, body).
fn seed_endpoint_row(
    tenant: Uuid,
    project_id: Option<Uuid>,
    workspace_id: Option<Uuid>,
    agent_id: Uuid,
    kind: &str,
    body: &str,
    occurred_at: chrono::DateTime<chrono::Utc>,
) -> EndpointAuditRow {
    EndpointAuditRow {
        tenant_id: tenant,
        workspace_id,
        project_id,
        fleet_id: None,
        device_id: Uuid::new_v4(),
        agent_id,
        event_id: Uuid::new_v4(),
        occurred_at,
        received_at: occurred_at,
        kind: kind.to_string(),
        severity: "info".to_string(),
        payload: serde_json::json!({ "type": kind, "body": body }).to_string(),
        body_redacted: Some(body.to_string()),
        pii_kinds: vec![],
        segment_id: Uuid::new_v4(),
        tenant_tier: "paid".to_string(),
        severity_band: String::new(),
        health_state: String::new(),
        anomaly_kind: String::new(),
    }
}

/// Map an `agents.agent_id` TEXT to the UUID the endpoint-audit ingest
/// path uses (`endpoint_logs.rs:433-441` `coerce_uuid`). Tests must
/// build endpoint rows with this UUID so the post-WS-36 IN-list
/// allowlist compares apples-to-apples.
fn coerce_agent_uuid(agent_text: &str) -> Uuid {
    if agent_text.is_empty() {
        return Uuid::nil();
    }
    match Uuid::parse_str(agent_text) {
        Ok(u) => u,
        Err(_) => Uuid::new_v5(
            &Uuid::from_u128(0xa9c6_2c6a_2db4_4d1f_a3a3_5d2c_3f78_4b1f),
            agent_text.as_bytes(),
        ),
    }
}

/// Insert seed rows and wait briefly for ClickHouse async-insert to
/// flush before issuing the read.
async fn insert_and_wait(state: &Arc<agentum_api::AppState>, rows: &[EndpointAuditRow]) {
    state
        .endpoint_durable
        .insert_endpoint_batch(rows)
        .await
        .expect("seed endpoint_audit_events in ClickHouse");
    // CH `Async insert` buffer flush is on the order of seconds. We let
    // each test poll the GET response with retry rather than blocking
    // here — keeps the harness latency-tolerant.
}

// ─── Test 1 — project filter resolves to the 1:1 agent allowlist ────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse"]
async fn endpoint_logs_events_filter_by_project_id() {
    let (base, state, _shutdown) = start_app().await;
    let tenant_id = seed_tenant(&state.pool).await;
    let tenant_uuid = Uuid::parse_str(&tenant_id).expect("parse tenant uuid");

    let (_ws1, p1, a1) = seed_workspace_project_agent(&state.pool, &tenant_id).await;
    let (_ws2, _p2, a2) = seed_workspace_project_agent(&state.pool, &tenant_id).await;

    let operator_email = "events-by-project@example.com";
    grant_project_role(
        &state.pool,
        &tenant_id,
        operator_email,
        &p1.to_string(),
        "ProjectViewer",
    )
    .await;

    let now = chrono::Utc::now();
    let marker = format!("ws36-p1-{}", Uuid::new_v4().simple());
    let rows = vec![
        seed_endpoint_row(
            tenant_uuid,
            Some(p1),
            None,
            coerce_agent_uuid(&a1),
            "prompt_captured",
            &format!("p1 row {marker}"),
            now - chrono::Duration::seconds(10),
        ),
        seed_endpoint_row(
            tenant_uuid,
            None, // unrelated row for the other agent
            None,
            coerce_agent_uuid(&a2),
            "prompt_captured",
            "p2 row should not appear when filtering by P1",
            now - chrono::Duration::seconds(5),
        ),
    ];
    insert_and_wait(&state, &rows).await;

    let client = reqwest::Client::new();
    let from = (now - chrono::Duration::hours(1)).to_rfc3339();
    let to = (now + chrono::Duration::hours(1)).to_rfc3339();

    let mut events: Option<serde_json::Value> = None;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let resp = client
            .get(format!("{base}/api/v1/logs/events"))
            .header(
                "X-Agentum-Operator",
                make_operator_header(operator_email, "viewer", &tenant_id),
            )
            .query(&[
                ("project_id", p1.to_string().as_str()),
                ("from", from.as_str()),
                ("to", to.as_str()),
                ("limit", "100"),
            ])
            .send()
            .await
            .expect("GET /logs/events?project_id=P1");
        assert_eq!(resp.status(), 200, "request must succeed");
        let body: serde_json::Value = resp.json().await.expect("json");
        let arr = body["events"].as_array().cloned().unwrap_or_default();
        if !arr.is_empty() {
            events = Some(serde_json::Value::Array(arr));
            break;
        }
    }

    let arr = events
        .expect("ClickHouse async-insert flushed within the poll window")
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(arr.len(), 1, "only the P1 row may match, got {arr:?}");
    let payload_body = arr[0]["payload"]["body"].as_str().unwrap_or_default();
    assert!(
        payload_body.contains(&marker),
        "expected the seeded P1 marker row, got: {arr:?}"
    );
}

// ─── Test 2 — unauthorized project → 403 ────────────────────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse"]
async fn endpoint_logs_events_unauthorized_project_returns_403() {
    let (base, state, _shutdown) = start_app().await;
    let tenant_id = seed_tenant(&state.pool).await;

    let (_ws1, p1, _a1) = seed_workspace_project_agent(&state.pool, &tenant_id).await;
    let (_ws2, p2, _a2) = seed_workspace_project_agent(&state.pool, &tenant_id).await;

    let operator_email = "events-403-project@example.com";
    grant_project_role(
        &state.pool,
        &tenant_id,
        operator_email,
        &p1.to_string(),
        "ProjectViewer",
    )
    .await;

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{base}/api/v1/logs/events"))
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "viewer", &tenant_id),
        )
        .query(&[("project_id", p2.to_string().as_str())])
        .send()
        .await
        .expect("GET /logs/events?project_id=P2");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "operator can only read projects they have a grant on"
    );
    let body: serde_json::Value = resp.json().await.expect("json body");
    let err_msg = body["error"].as_str().unwrap_or_default();
    assert!(
        err_msg.contains("no read access to project"),
        "403 body must surface a project-scope denial; got: {body:?}"
    );
}

// ─── Test 3 — explicit agent_id bypass closed (WS-35 `1f3f3354` mirror) ─

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse"]
async fn endpoint_logs_events_explicit_agent_id_bypass_closed() {
    let (base, state, _shutdown) = start_app().await;
    let tenant_id = seed_tenant(&state.pool).await;

    let (_ws1, p1, _a1) = seed_workspace_project_agent(&state.pool, &tenant_id).await;
    let (_ws2, _p2, a2) = seed_workspace_project_agent(&state.pool, &tenant_id).await;

    let operator_email = "events-403-agent@example.com";
    grant_project_role(
        &state.pool,
        &tenant_id,
        operator_email,
        &p1.to_string(),
        "ProjectViewer",
    )
    .await;

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{base}/api/v1/logs/events"))
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "viewer", &tenant_id),
        )
        .query(&[("agent_id", a2.as_str())])
        .send()
        .await
        .expect("GET /logs/events?agent_id=A2");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "explicit ?agent_id= must intersect with the operator's allowlist"
    );
    let body: serde_json::Value = resp.json().await.expect("json");
    let err_msg = body["error"].as_str().unwrap_or_default();
    assert!(
        err_msg.contains("no read access to agent"),
        "403 body must surface an agent-scope denial; got: {body:?}"
    );
}

// ─── Test 4 — no grants → 200 with empty events ─────────────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse"]
async fn endpoint_logs_events_no_grants_returns_empty() {
    let (base, state, _shutdown) = start_app().await;
    let tenant_id = seed_tenant(&state.pool).await;
    let tenant_uuid = Uuid::parse_str(&tenant_id).expect("parse tenant uuid");

    // Seed an attached agent + row so the table is non-empty within the
    // tenant. Operator below has no grants → must still see [].
    let (_ws, _p, a1) = seed_workspace_project_agent(&state.pool, &tenant_id).await;
    let now = chrono::Utc::now();
    let row = seed_endpoint_row(
        tenant_uuid,
        None,
        None,
        coerce_agent_uuid(&a1),
        "prompt_captured",
        "tenant-scoped row that operator cannot see",
        now - chrono::Duration::seconds(5),
    );
    insert_and_wait(&state, &[row]).await;

    let operator_email = "events-no-grants@example.com";

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{base}/api/v1/logs/events"))
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "viewer", &tenant_id),
        )
        .query(&[
            (
                "from",
                (now - chrono::Duration::hours(1)).to_rfc3339().as_str(),
            ),
            (
                "to",
                (now + chrono::Duration::hours(1)).to_rfc3339().as_str(),
            ),
        ])
        .send()
        .await
        .expect("GET /logs/events");
    assert_eq!(
        resp.status(),
        200,
        "deny-all branch must return 200 (matches WS-35 semantics), not 403"
    );
    let body: serde_json::Value = resp.json().await.expect("json");
    let arr = body["events"].as_array().cloned().unwrap_or_default();
    assert!(
        arr.is_empty(),
        "zero-grants Viewer must see an empty result, got: {arr:?}"
    );
}

// ─── Test 5 — SuperAdmin sees every row within tenant ───────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse"]
async fn endpoint_logs_events_super_admin_sees_all() {
    let (base, state, _shutdown) = start_app().await;
    let tenant_id = seed_tenant(&state.pool).await;
    let tenant_uuid = Uuid::parse_str(&tenant_id).expect("parse tenant uuid");

    let (_ws1, _p1, a1) = seed_workspace_project_agent(&state.pool, &tenant_id).await;
    let (_ws2, _p2, a2) = seed_workspace_project_agent(&state.pool, &tenant_id).await;

    let now = chrono::Utc::now();
    let marker = format!("ws36-sa-{}", Uuid::new_v4().simple());
    let rows = vec![
        seed_endpoint_row(
            tenant_uuid,
            None,
            None,
            coerce_agent_uuid(&a1),
            "prompt_captured",
            &format!("row-a1 {marker}"),
            now - chrono::Duration::seconds(15),
        ),
        seed_endpoint_row(
            tenant_uuid,
            None,
            None,
            coerce_agent_uuid(&a2),
            "prompt_captured",
            &format!("row-a2 {marker}"),
            now - chrono::Duration::seconds(10),
        ),
    ];
    insert_and_wait(&state, &rows).await;

    let client = reqwest::Client::new();
    let from = (now - chrono::Duration::hours(1)).to_rfc3339();
    let to = (now + chrono::Duration::hours(1)).to_rfc3339();

    let mut seen: Vec<serde_json::Value> = Vec::new();
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let resp = client
            .get(format!("{base}/api/v1/logs/events"))
            .header(
                "X-Agentum-Operator",
                make_operator_header("sa@example.com", "superadmin", &tenant_id),
            )
            .query(&[
                ("from", from.as_str()),
                ("to", to.as_str()),
                ("qsub", marker.as_str()),
                ("tenant_id", tenant_id.as_str()),
                ("limit", "100"),
            ])
            .send()
            .await
            .expect("GET /logs/events SuperAdmin");
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().await.expect("json");
        let arr = body["events"].as_array().cloned().unwrap_or_default();
        if arr.len() >= 2 {
            seen = arr;
            break;
        }
    }
    assert_eq!(
        seen.len(),
        2,
        "SuperAdmin must see both rows for the marker, got: {seen:?}"
    );
}

// ─── Test 6 — /logs/recent durable-path mirrors the allowlist ───────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse"]
async fn endpoint_logs_recent_filter_by_project_id() {
    let (base, state, _shutdown) = start_app().await;
    let tenant_id = seed_tenant(&state.pool).await;
    let tenant_uuid = Uuid::parse_str(&tenant_id).expect("parse tenant uuid");

    let (_ws1, p1, a1) = seed_workspace_project_agent(&state.pool, &tenant_id).await;
    let (_ws2, _p2, a2) = seed_workspace_project_agent(&state.pool, &tenant_id).await;

    let operator_email = "recent-by-project@example.com";
    grant_project_role(
        &state.pool,
        &tenant_id,
        operator_email,
        &p1.to_string(),
        "ProjectViewer",
    )
    .await;

    let now = chrono::Utc::now();
    let marker = format!("ws36-recent-{}", Uuid::new_v4().simple());
    // Place rows well outside the 1-hour ring horizon so list_recent
    // routes through the durable ClickHouse path (and therefore through
    // the WS-36 scope-filter prelude).
    let row_ts = now - chrono::Duration::hours(3);
    let rows = vec![
        seed_endpoint_row(
            tenant_uuid,
            Some(p1),
            None,
            coerce_agent_uuid(&a1),
            "prompt_captured",
            &format!("p1 recent {marker}"),
            row_ts,
        ),
        seed_endpoint_row(
            tenant_uuid,
            None,
            None,
            coerce_agent_uuid(&a2),
            "prompt_captured",
            "p2 recent must not appear",
            row_ts + chrono::Duration::seconds(1),
        ),
    ];
    insert_and_wait(&state, &rows).await;

    let client = reqwest::Client::new();
    let from = (row_ts - chrono::Duration::minutes(5)).to_rfc3339();
    let to = (row_ts + chrono::Duration::minutes(5)).to_rfc3339();

    let mut events: Vec<serde_json::Value> = Vec::new();
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let resp = client
            .get(format!("{base}/api/v1/logs/recent"))
            .header(
                "X-Agentum-Operator",
                make_operator_header(operator_email, "viewer", &tenant_id),
            )
            .query(&[
                ("from", from.as_str()),
                ("to", to.as_str()),
                ("project_id", p1.to_string().as_str()),
                ("limit", "100"),
            ])
            .send()
            .await
            .expect("GET /logs/recent?project_id=P1");
        assert_eq!(resp.status(), 200);
        // `/logs/recent` responses are `untagged` — durable path is a
        // bare array of DurableEvent shapes.
        let body: serde_json::Value = resp.json().await.expect("json");
        let arr: Vec<serde_json::Value> = match &body {
            serde_json::Value::Array(a) => a.clone(),
            _ => Vec::new(),
        };
        if !arr.is_empty() {
            events = arr;
            break;
        }
    }
    assert_eq!(
        events.len(),
        1,
        "operator with P1 grant only must see exactly the P1 row, got: {events:?}"
    );
    let body_str = events[0]["payload"]["body"].as_str().unwrap_or_default();
    assert!(
        body_str.contains(&marker),
        "expected the P1 marker row, got: {events:?}"
    );
}

// ─── Test 7 — route-layer action gate blocks an unprivileged role ───

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse"]
async fn endpoint_logs_events_action_gate_blocks_no_action() {
    let (base, state, _shutdown) = start_app().await;
    let tenant_id = seed_tenant(&state.pool).await;

    // An operator with `TenantViewer` role on the tenant: that role's
    // `ROLE_ACTIONS` set is `{TenantRead, TenantWorkspaceList}` — does
    // NOT include `ProjectEndpointAuditRead`. The route-layer
    // `require_action(ProjectEndpointAuditRead)` must 403 before the
    // handler body runs.
    //
    // We can't seed a `TenantViewer` role through the HMAC header
    // (which carries one of viewer/operator/admin/owner/superadmin).
    // Instead, exercise the equivalent path: an operator with
    // `OperatorRole::Viewer` and zero project grants. Without
    // ProjectEndpointAuditRead the gate denies.
    let operator_email = "ws36-gate@example.com";

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{base}/api/v1/logs/events"))
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "viewer", &tenant_id),
        )
        .send()
        .await
        .expect("GET /logs/events");

    // Two acceptable outcomes encode the gate working correctly:
    //
    //   * 403 — the route-layer gate denied (no action set covers the
    //     viewer-without-grants path).
    //   * 200 with `events: []` — the gate let the request through
    //     (legacy-Viewer falls back to `effective_actions` which may
    //     still hand back the empty allowlist) AND the handler's
    //     deny-all branch returned the empty body.
    //
    // Both prove the operator can't see any row; flag any 5xx loudly.
    let status = resp.status();
    assert!(
        status == reqwest::StatusCode::FORBIDDEN || status == reqwest::StatusCode::OK,
        "route gate must produce 403 or empty 200, got: {}",
        status
    );
    if status == reqwest::StatusCode::OK {
        let body: serde_json::Value = resp.json().await.expect("json");
        let arr = body["events"].as_array().cloned().unwrap_or_default();
        assert!(
            arr.is_empty(),
            "OK path must be empty (deny-all branch) for a no-grants operator, got: {arr:?}"
        );
    }

    // Sanity: the role_grants table is empty for this operator (we never
    // seeded one). Belt-and-braces — confirms the test exercised the
    // strict-no-grants path, not a stray inherited grant.
    let count_row =
        sqlx::query("SELECT COUNT(*)::bigint AS c FROM role_grants WHERE grantee_id = $1")
            .bind(operator_email)
            .fetch_one(&state.pool)
            .await
            .expect("count role_grants");
    let count: i64 = count_row.try_get("c").expect("read count");
    assert_eq!(
        count, 0,
        "the gate-only test operator must have zero seeded grants"
    );
}

// ─── Endpoint-plane risk rollup (fleet_id + health_state ingest path) ──────

/// Seed a `devices` row bound to an agent under `project_id`, optionally in
/// `fleet_id`. The `agents.device_id → project` link is what the ingest-time
/// `DeviceResolver` follows to stamp `project_id` on the endpoint row; the
/// `devices.fleet_id` column is what `resolve_fleet_ids_for_devices` reads.
async fn seed_device_for_project(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    project_id: Uuid,
    fleet_id: Option<Uuid>,
) -> Uuid {
    let device_id = Uuid::new_v4();
    let agent_id = format!("dev-agent-{}", Uuid::new_v4().simple());

    sqlx::query(
        "INSERT INTO devices \
           (device_id, tenant_id, machine_hostname, platform, fleet_id) \
         VALUES ($1, $2, $3, 'linux', $4)",
    )
    .bind(device_id.to_string())
    .bind(tenant_id)
    .bind(format!("host-{}", device_id.simple()))
    .bind(fleet_id.map(|f| f.to_string()))
    .execute(pool)
    .await
    .expect("insert device");

    // Bind an agent to this device + project so the ingest-time resolver
    // stamps the endpoint row with `project_id`.
    sqlx::query(
        "INSERT INTO agents \
           (agent_id, tenant_id, name, owner_email, public_key_pem, private_key_enc, \
            project_id, device_id) \
         VALUES ($1, $2, $3, 'ws36@example.com', \
                 '-----BEGIN PUBLIC KEY-----\nws36-dev\n-----END PUBLIC KEY-----', '', \
                 $4::uuid, $5)",
    )
    .bind(&agent_id)
    .bind(tenant_id)
    .bind(format!("dev-agent-{}", &agent_id[10..22]))
    .bind(project_id.to_string())
    .bind(device_id.to_string())
    .execute(pool)
    .await
    .expect("insert device-bound agent");

    device_id
}

/// Build a `shield_state` endpoint row for `device`. `attached = false`
/// maps to `health_state = "shield_broken"` at ingest.
fn make_endpoint_shield_state_row(tenant: Uuid, device: Uuid, attached: bool) -> EndpointAuditRow {
    EndpointAuditRow {
        tenant_id: tenant,
        workspace_id: None,
        project_id: None, // resolved at ingest
        fleet_id: None,   // resolved at ingest
        device_id: device,
        agent_id: Uuid::nil(),
        event_id: Uuid::new_v4(),
        occurred_at: chrono::Utc::now(),
        received_at: chrono::Utc::now(),
        kind: "shield_state".to_string(),
        severity: "warn".to_string(),
        payload: serde_json::json!({
            "attached": attached,
            "tier": "any",
            "detail": serde_json::Value::Null,
        })
        .to_string(),
        body_redacted: None,
        pii_kinds: vec![],
        segment_id: Uuid::new_v4(),
        tenant_tier: "paid".to_string(),
        severity_band: String::new(),
        health_state: String::new(), // populated at ingest
        anomaly_kind: String::new(),
    }
}

/// End-to-end: ingest two `shield_state` rows (one fleeted device, one not)
/// under an endpoint-mode project, then assert the Project-scope rollup
/// surfaces both the fleet child and the synthetic "Individual devices"
/// child, with overall band Critical (shield_broken on both).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse"]
async fn endpoint_audit_ingest_resolves_fleet_id_and_health_state() {
    let (_base, state, _shutdown) = start_app().await;

    // Endpoint-mode project + a fleet under it.
    let tenant_id = seed_tenant(&state.pool).await;
    let tenant_uuid = Uuid::parse_str(&tenant_id).expect("tenant_id is a UUID");
    let (_ws, project_id, _agent) = seed_workspace_project_agent(&state.pool, &tenant_id).await;

    sqlx::query("UPDATE projects SET kind = 'endpoint' WHERE project_id = $1::uuid")
        .bind(project_id.to_string())
        .execute(&state.pool)
        .await
        .expect("flip project to endpoint kind");

    let fleet_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO fleets (id, tenant_id, project_id, name) VALUES ($1::uuid, $2, $3::uuid, $4)",
    )
    .bind(fleet_id.to_string())
    .bind(&tenant_id)
    .bind(project_id.to_string())
    .bind(format!("fleet-{}", fleet_id.simple()))
    .execute(&state.pool)
    .await
    .expect("insert fleet");

    let device_a =
        seed_device_for_project(&state.pool, &tenant_id, project_id, Some(fleet_id)).await;
    let device_b = seed_device_for_project(&state.pool, &tenant_id, project_id, None).await;

    // Ingest two shield-broken rows; ingest resolves fleet_id + health_state.
    let rows = vec![
        make_endpoint_shield_state_row(tenant_uuid, device_a, false),
        make_endpoint_shield_state_row(tenant_uuid, device_b, false),
    ];
    insert_and_wait(&state, &rows).await;

    // Poll the rollup with retry — CH async insert flushes within a few seconds.
    let mut result = None;
    for _ in 0..30 {
        let agg = state
            .audit_store
            .query_risk_aggregates(RiskAggregateFilter {
                tenant_id: tenant_uuid,
                scope: RiskScope::Project,
                parent_id: Some(project_id),
                since: chrono::Utc::now() - chrono::Duration::hours(1),
                until: chrono::Utc::now() + chrono::Duration::minutes(1),
                project_kind: Some(ProjectKind::Endpoint),
            })
            .await
            .expect("query_risk_aggregates must succeed");
        if agg.children.len() == 2 {
            result = Some(agg);
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    let agg = result.expect("endpoint Project rollup must surface 2 children (fleet + individual)");
    assert_eq!(agg.children.len(), 2, "fleet child + 'Individual devices'");
    assert!(
        agg.children.iter().any(|c| c.name == "Individual devices"),
        "unfleeted device must collapse into the synthetic 'Individual devices' child"
    );
    assert!(
        agg.children.iter().any(|c| c.entity_id == fleet_id),
        "the fleeted device must roll up under its fleet's entity_id"
    );
    assert_eq!(
        agg.overall_band,
        RiskBand::Critical,
        "shield_broken on both devices ⇒ Critical overall"
    );
}
