//! WS-35 — DB-backed tests for the alerts + HITL project-scope filter
//! helpers and the `HumanApprovalGate` filtered-list accessor.
//!
//! Mirrors `ws_14a_audit_scope.rs`: per-test schema over a live Postgres
//! gated on `AGENTUM_PG_TEST_URL` / `TEST_DATABASE_URL`. All cases are
//! `#[ignore]` so they only run under the integration tier
//! (`make test-integration` with the env vars set).
//!
//! Test 10 + Test 11 (added in the WS-35 follow-up commit after the
//! policy review of `ff4b96d2`) exercise the `decide_request` handler at
//! the route boundary — not just the gate helper — so a future refactor
//! that reorders the guard inside `decide_request` will fail the test
//! instead of silently re-opening the bypass. They use a minimal Axum
//! `build_router` + `reqwest` harness (full `AppState`, real
//! ClickHouse + Scylla); `#[ignore]`-gated alongside the other
//! DB-backed tests.

use std::sync::Arc;
use std::time::Duration;

use agentum_api::middleware::auth::{OperatorRole, PlatformRole};
use agentum_api::middleware::scope_access::{
    allowed_project_ids_for_alerts, allowed_project_ids_for_hitl,
};
use agentum_authz::hitl::HumanApprovalGate;
use sqlx::Row;
use uuid::Uuid;

const DEFAULT_DB_URL: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";

/// Build a per-test schema + AnyPool, mirroring `ws_14a_audit_scope.rs`.
async fn pg_pool_from_env() -> (sqlx::AnyPool, String) {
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
        .unwrap_or_else(|_| DEFAULT_DB_URL.to_string());
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .expect("connect AGENTUM_PG_TEST_URL/TEST_DATABASE_URL");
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
    (pool, schema)
}

async fn seed_tenant(pool: &sqlx::AnyPool) -> String {
    let tenant_id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("ws-35-{}", &tenant_id[..8]))
        .execute(pool)
        .await
        .expect("insert tenant");
    tenant_id
}

async fn grant_project_role(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    operator_email: &str,
    project_id: &str,
    role: &str,
) {
    sqlx::query(
        "INSERT INTO role_grants \
         (grant_id, tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, granted_by_email) \
         VALUES ($1::uuid, $2, 'operator', $3, $4, 'project', $5, 'ws-35-test@example.com')",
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

// ─── allowed_project_ids_for_alerts ─────────────────────────────────────

#[tokio::test]
#[ignore = "requires live Postgres (AGENTUM_PG_TEST_URL or TEST_DATABASE_URL)"]
async fn alerts_legacy_admin_returns_none() {
    let (pool, _schema) = pg_pool_from_env().await;
    let tenant_id = seed_tenant(&pool).await;

    let result = allowed_project_ids_for_alerts(
        &pool,
        "legacy-admin@example.com",
        &tenant_id,
        &OperatorRole::Admin,
        PlatformRole::None,
    )
    .await
    .expect("call helper");
    assert!(
        result.is_none(),
        "legacy Admin must return None (tenant-wide visibility); got {:?}",
        result
    );
}

#[tokio::test]
#[ignore = "requires live Postgres (AGENTUM_PG_TEST_URL or TEST_DATABASE_URL)"]
async fn alerts_project_viewer_returns_singleton_set() {
    // Direct project-plane grant of ProjectViewer on P → Ok(Some({P})).
    // ProjectViewer's static action set includes ProjectAlertsView per
    // WS-35's role-action wiring.
    let (pool, _schema) = pg_pool_from_env().await;
    let tenant_id = seed_tenant(&pool).await;

    let project_id = Uuid::new_v4().to_string();
    let operator = "alerts-viewer@example.com";
    grant_project_role(&pool, &tenant_id, operator, &project_id, "ProjectViewer").await;

    let result = allowed_project_ids_for_alerts(
        &pool,
        operator,
        &tenant_id,
        &OperatorRole::Viewer,
        PlatformRole::None,
    )
    .await
    .expect("call helper");
    match result {
        Some(set) => {
            assert!(
                set.contains(&project_id),
                "expected {project_id} in allowlist; got {set:?}"
            );
            assert_eq!(set.len(), 1);
        }
        None => panic!("ProjectViewer with a direct grant must return Some(set)"),
    }
}

#[tokio::test]
#[ignore = "requires live Postgres (AGENTUM_PG_TEST_URL or TEST_DATABASE_URL)"]
async fn alerts_empty_grants_strict_returns_empty_set() {
    // Viewer with zero project-plane grants → strict deny-all (caller
    // renders this as `1 = 0` in the SQL WHERE clause).
    let (pool, _schema) = pg_pool_from_env().await;
    let tenant_id = seed_tenant(&pool).await;

    let result = allowed_project_ids_for_alerts(
        &pool,
        "fresh-viewer@example.com",
        &tenant_id,
        &OperatorRole::Viewer,
        PlatformRole::None,
    )
    .await
    .expect("call helper");

    match result {
        Some(set) => assert!(set.is_empty(), "expected empty set; got {set:?}"),
        None => panic!("strict default must return Some(empty); got None"),
    }
}

// ─── allowed_project_ids_for_hitl ───────────────────────────────────────

#[tokio::test]
#[ignore = "requires live Postgres (AGENTUM_PG_TEST_URL or TEST_DATABASE_URL)"]
async fn hitl_legacy_admin_returns_none() {
    let (pool, _schema) = pg_pool_from_env().await;
    let tenant_id = seed_tenant(&pool).await;

    let result = allowed_project_ids_for_hitl(
        &pool,
        "legacy-admin@example.com",
        &tenant_id,
        &OperatorRole::Admin,
        PlatformRole::None,
    )
    .await
    .expect("call helper");
    assert!(result.is_none(), "legacy Admin must return None");
}

#[tokio::test]
#[ignore = "requires live Postgres (AGENTUM_PG_TEST_URL or TEST_DATABASE_URL)"]
async fn hitl_project_viewer_returns_singleton_set() {
    // ProjectViewer holds ProjectHitlView per the WS-35 role-action
    // wiring (mirrors ProjectAlertsView role set).
    let (pool, _schema) = pg_pool_from_env().await;
    let tenant_id = seed_tenant(&pool).await;

    let project_id = Uuid::new_v4().to_string();
    let operator = "hitl-viewer@example.com";
    grant_project_role(&pool, &tenant_id, operator, &project_id, "ProjectViewer").await;

    let result = allowed_project_ids_for_hitl(
        &pool,
        operator,
        &tenant_id,
        &OperatorRole::Viewer,
        PlatformRole::None,
    )
    .await
    .expect("call helper");
    match result {
        Some(set) => {
            assert!(set.contains(&project_id));
            assert_eq!(set.len(), 1);
        }
        None => panic!("ProjectViewer with a direct grant must return Some(set)"),
    }
}

#[tokio::test]
#[ignore = "requires live Postgres (AGENTUM_PG_TEST_URL or TEST_DATABASE_URL)"]
async fn hitl_empty_grants_strict_returns_empty_set() {
    let (pool, _schema) = pg_pool_from_env().await;
    let tenant_id = seed_tenant(&pool).await;

    let result = allowed_project_ids_for_hitl(
        &pool,
        "fresh-viewer@example.com",
        &tenant_id,
        &OperatorRole::Viewer,
        PlatformRole::None,
    )
    .await
    .expect("call helper");

    match result {
        Some(set) => assert!(set.is_empty()),
        None => panic!("strict default must return Some(empty)"),
    }
}

// ─── HumanApprovalGate::list_pending_for_tenant_filtered ────────────────
//
// In-memory gate semantics — no DB required, so these run without the
// `#[ignore]` gate.

#[tokio::test]
async fn gate_filtered_list_none_allowlist_is_unfiltered() {
    let gate = Arc::new(HumanApprovalGate::new(Duration::from_secs(30)));
    let tenant = "tenant-a";
    let p1 = Uuid::new_v4();

    // Create one project-scoped + one tenant-wide request in the same tenant.
    gate.create_request(
        "agent-1",
        "tool:x",
        "r",
        serde_json::Value::Null,
        tenant,
        None,
        Some(p1),
        None,
        None,
        None,
        1,
    )
    .await
    .unwrap();
    gate.create_request(
        "agent-2",
        "tool:x",
        "r",
        serde_json::Value::Null,
        tenant,
        None,
        None,
        None,
        None,
        None,
        1,
    )
    .await
    .unwrap();

    // None allowlist → SuperAdmin path; both requests visible.
    let out = gate.list_pending_for_tenant_filtered(tenant, None);
    assert_eq!(out.len(), 2);
}

#[tokio::test]
async fn gate_filtered_list_empty_allowlist_keeps_tenant_wide_only() {
    let gate = Arc::new(HumanApprovalGate::new(Duration::from_secs(30)));
    let tenant = "tenant-a";
    let p1 = Uuid::new_v4();

    gate.create_request(
        "agent-1",
        "tool:x",
        "r",
        serde_json::Value::Null,
        tenant,
        None,
        Some(p1),
        None,
        None,
        None,
        1,
    )
    .await
    .unwrap();
    gate.create_request(
        "agent-2",
        "tool:x",
        "r",
        serde_json::Value::Null,
        tenant,
        None,
        None,
        None,
        None,
        None,
        1,
    )
    .await
    .unwrap();

    // Empty allowlist → only the tenant-wide (project_id=None) request
    // remains visible. Matches WS-14a audit semantics: tenant-wide rows
    // pre-date the workspace concept and stay visible to anyone with
    // TenantRead.
    let out = gate.list_pending_for_tenant_filtered(tenant, Some(&[]));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].agent_id, "agent-2");
    assert!(out[0].project_id.is_none());
}

#[tokio::test]
async fn gate_filtered_list_some_allowlist_keeps_matches_and_tenant_wide() {
    let gate = Arc::new(HumanApprovalGate::new(Duration::from_secs(30)));
    let tenant = "tenant-a";
    let p1 = Uuid::new_v4();
    let p2 = Uuid::new_v4();
    let p3 = Uuid::new_v4();

    // Three project-scoped + one tenant-wide.
    gate.create_request(
        "agent-p1",
        "t",
        "r",
        serde_json::Value::Null,
        tenant,
        None,
        Some(p1),
        None,
        None,
        None,
        1,
    )
    .await
    .unwrap();
    gate.create_request(
        "agent-p2",
        "t",
        "r",
        serde_json::Value::Null,
        tenant,
        None,
        Some(p2),
        None,
        None,
        None,
        1,
    )
    .await
    .unwrap();
    gate.create_request(
        "agent-p3",
        "t",
        "r",
        serde_json::Value::Null,
        tenant,
        None,
        Some(p3),
        None,
        None,
        None,
        1,
    )
    .await
    .unwrap();
    gate.create_request(
        "agent-wide",
        "t",
        "r",
        serde_json::Value::Null,
        tenant,
        None,
        None,
        None,
        None,
        None,
        1,
    )
    .await
    .unwrap();

    // Allow p1 + p3 → 3 visible (p1, p3, tenant-wide); p2 hidden.
    let out = gate.list_pending_for_tenant_filtered(tenant, Some(&[p1, p3]));
    assert_eq!(out.len(), 3);
    let agent_ids: std::collections::HashSet<_> = out.iter().map(|r| r.agent_id.clone()).collect();
    assert!(agent_ids.contains("agent-p1"));
    assert!(agent_ids.contains("agent-p3"));
    assert!(agent_ids.contains("agent-wide"));
    assert!(!agent_ids.contains("agent-p2"));
}

#[tokio::test]
async fn gate_filtered_list_isolates_by_tenant() {
    // Defence-in-depth: an operator under tenant-B with the right
    // project allowlist cannot see tenant-A's matching request.
    let gate = Arc::new(HumanApprovalGate::new(Duration::from_secs(30)));
    let p1 = Uuid::new_v4();

    gate.create_request(
        "agent-a-p1",
        "t",
        "r",
        serde_json::Value::Null,
        "tenant-a",
        None,
        Some(p1),
        None,
        None,
        None,
        1,
    )
    .await
    .unwrap();

    let out_b = gate.list_pending_for_tenant_filtered("tenant-b", Some(&[p1]));
    assert!(out_b.is_empty(), "tenant boundary must hold");
    let out_a = gate.list_pending_for_tenant_filtered("tenant-a", Some(&[p1]));
    assert_eq!(out_a.len(), 1);
}

// ─── load_pending_from_db rehydration (closes the latent tenant_id bug) ─

#[tokio::test]
#[ignore = "requires live Postgres (AGENTUM_PG_TEST_URL or TEST_DATABASE_URL)"]
async fn load_pending_from_db_rehydrates_full_scope() {
    // Seed `approval_requests` with explicit tenant_id + workspace_id +
    // project_id, then rehydrate via `HumanApprovalGate::load_from_db`
    // and assert all three fields round-trip. Pre-WS-35 the SELECT
    // omitted tenant_id, so try_get fell back to "" — defeating tenant
    // isolation across process restarts. Closes that latent bug as a
    // side-effect of adding the new scope columns.
    let (pool, _schema) = pg_pool_from_env().await;

    let tenant_id = format!("tenant-{}", Uuid::new_v4().simple());
    let workspace_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    let request_id = format!("req-{}", Uuid::new_v4());

    sqlx::query(
        "INSERT INTO approval_requests \
         (request_id, tenant_id, agent_id, tool, resource, reason, \
          requested_at, timeout_at, status, required_approvals, \
          workspace_id, project_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending', 1, $9::uuid, $10::uuid)",
    )
    .bind(&request_id)
    .bind(&tenant_id)
    .bind("agent-rehydrate")
    .bind("tool:rehydrate")
    .bind("resource://r")
    .bind("seed")
    .bind(chrono::Utc::now().to_rfc3339())
    .bind((chrono::Utc::now() + chrono::Duration::seconds(60)).to_rfc3339())
    .bind(workspace_id.to_string())
    .bind(project_id.to_string())
    .execute(&pool)
    .await
    .expect("seed approval_requests row");

    // Sanity check the seed: confirm the row is visible directly.
    let row = sqlx::query(
        "SELECT tenant_id, workspace_id::text AS ws, project_id::text AS pj \
         FROM approval_requests WHERE request_id = $1",
    )
    .bind(&request_id)
    .fetch_one(&pool)
    .await
    .expect("read seeded row");
    let seen_tenant: String = row.try_get("tenant_id").unwrap();
    assert_eq!(seen_tenant, tenant_id);

    // Rehydrate via the gate. `load_pending_from_db` swallows errors
    // (silent best-effort), so we sanity-check by reading the rehydrated
    // request out of the in-memory map afterwards.
    let gate = HumanApprovalGate::with_pool(Duration::from_secs(60), pool.clone());
    gate.load_pending_from_db().await;

    let req = gate
        .get(&request_id)
        .expect("rehydrated request should be present");
    assert_eq!(
        req.tenant_id, tenant_id,
        "tenant_id must round-trip (latent bug)"
    );
    assert_eq!(req.workspace_id, Some(workspace_id));
    assert_eq!(req.project_id, Some(project_id));
}

// ─── Handler-level decide-guard tests (Tests 10 + 11) ───────────────────
//
// Added after the policy review of `ff4b96d2` flagged that the
// decide-guard had only helper-level coverage, leaving the route-layer
// wiring (handler ordering, the `if let Some(req_pid)` short-circuit,
// the 403 status, the response body shape) untested. These two tests
// drive the live `/hitl/requests/:id/decide` route through `build_router`
// + reqwest so a future refactor that reorders the guard fails the test
// instead of silently re-opening the bypass.
//
// Heavy harness — requires Postgres + ClickHouse + Scylla. Same env-var
// gating as the other DB-backed cases in this file.

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

/// Compute a valid `X-Agentum-Operator` HMAC header value for an
/// arbitrary `(email, role, tenant_id)` triple. Mirrors the helper in
/// `integration.rs` but lets us bind to a tenant other than the system
/// tenant (Test 10 needs a per-tenant operator so the project-grant
/// lookup in `allowed_project_ids_for_hitl` actually returns a row).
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

/// Build a per-test AppState + spin up the full Axum router on a
/// random port. Mirrors `crates/agentum-integration-tests/tests/integration.rs::start_server`
/// but trimmed to what Tests 10 + 11 need.
///
/// Returns `(base_url, state, shutdown_tx)`. Drop `shutdown_tx` (or
/// keep it for explicit shutdown); the underlying `tokio::spawn` is
/// implicitly cancelled when the test future drops.
async fn start_handler_app() -> (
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
        .unwrap_or_else(|_| DEFAULT_DB_URL.to_string());

    // Per-test schema. We bake the schema into the connection URL's
    // libpq `options` so every pool `AppState::from_config` constructs
    // internally inherits the same search_path. Mirrors the
    // `agentum-api/src/lib.rs::test_app_with_state` pattern; without
    // it the sidecar PgPools constructed by `from_config` would read
    // from `public` and miss the migrations applied below.
    let schema = format!("test_{}", Uuid::new_v4().simple());
    let bootstrap = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .expect("bootstrap connect");
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&bootstrap)
        .await
        .expect("create schema");
    bootstrap.close().await;

    let url_with_schema = if db_url.contains('?') {
        format!("{db_url}&options=-csearch_path%3D{schema}")
    } else {
        format!("{db_url}?options=-csearch_path%3D{schema}")
    };
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(5)
        .connect(&url_with_schema)
        .await
        .expect("connect with schema");

    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("run workspace migrations against test schema");

    let (_, enc_hex) = CredentialEncryptor::generate();
    let (_, cap_hex) = CredentialEncryptor::generate();

    let cfg = AgentumConfig {
        encryption_key_hex: enc_hex,
        capability_secret_hex: cap_hex[..64].to_string(),
        operator_secret_hex: TEST_OPERATOR_SECRET_HEX.to_string(),
        hitl_timeout_seconds: 5,
        access_review_days: 90,
        database_url: url_with_schema.clone(),
        clickhouse_url: Some(
            std::env::var("TEST_CLICKHOUSE_URL")
                .unwrap_or_else(|_| "http://agentum:agentum_secret@localhost:8123".to_string()),
        ),
        scylla_nodes: vec!["127.0.0.1:9042".to_string()],
        ..AgentumConfig::default()
    };

    let state = Arc::new(
        AppState::from_config(&cfg, pool)
            .await
            .expect("build AppState"),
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
    tokio::time::sleep(Duration::from_millis(10)).await;

    (base_url, state, shutdown_tx)
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (handler-level harness)"]
async fn hitl_decide_request_blocks_unauthorized_project() {
    // Test 10 — operator with `ProjectHitlView` on P1; the pending
    // request lives under P2 (no grant). POST /hitl/requests/:id/decide
    // must return 403 with body `{"error":"no read access ..."}`.
    // Closes the WS-35 spec's verification gap for the decide-side
    // route wiring (gate-helper coverage exists; this exercises the
    // handler boundary).
    let (base, state, _shutdown) = start_handler_app().await;

    // Seed: a fresh tenant + role_grant on P1 only for our operator.
    let tenant_id = seed_tenant(&state.pool).await;
    let project_id_p1 = Uuid::new_v4().to_string();
    let project_id_p2 = Uuid::new_v4().to_string();
    let operator_email = "decide-blocked@example.com";
    grant_project_role(
        &state.pool,
        &tenant_id,
        operator_email,
        &project_id_p1,
        "ProjectViewer",
    )
    .await;

    // Seed an in-memory pending request scoped to P2 (no grant). We
    // talk directly to the gate so we don't need an agent-JWT round-
    // trip; the route under test (`POST /hitl/requests/:id/decide`)
    // consults `state.hitl.get(...)` which reads the same map.
    let p2_uuid = Uuid::parse_str(&project_id_p2).expect("parse p2 uuid");
    let request_id = state
        .hitl
        .create_request(
            "agent-in-p2",
            "tool:x",
            "r",
            serde_json::Value::Null,
            &tenant_id,
            None,
            Some(p2_uuid),
            None,
            None,
            None,
            1,
        )
        .await
        .expect("create request");

    // POST decide as our operator. Operator role passes
    // `require_role(Operator)`; the role-grant query inside the guard
    // returns Some({P1}) which does NOT contain P2 → 403.
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{base}/api/v1/hitl/requests/{request_id}/decide"))
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "operator", &tenant_id),
        )
        .json(&serde_json::json!({
            "approved": true,
            "reason": "should not be allowed",
        }))
        .send()
        .await
        .expect("send decide");

    assert_eq!(
        resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "decide on a project the operator can't read must 403",
    );
    let body: serde_json::Value = resp.json().await.expect("json body");
    let err_msg = body["error"].as_str().unwrap_or_default();
    assert!(
        err_msg.contains("no decide access to project") || err_msg.contains("no read access"),
        "403 body must surface a project-scope denial; got: {body:?}",
    );

    // Sanity: the request was NOT decided (still pending in memory).
    let still_pending = state
        .hitl
        .get(&request_id)
        .expect("request retained after blocked decide");
    assert!(
        still_pending.decided_at.is_none(),
        "blocked decide must not transition the request",
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (handler-level harness)"]
async fn hitl_decide_request_tenant_wide_request_still_decidable() {
    // Test 11 — tenant-wide (`project_id = None`) request remains
    // decidable by an operator with no project-plane grants. Mirrors
    // the list-side tenant-wide exemption: rows that pre-date the
    // workspace concept stay visible to anyone with TenantRead. The
    // decide-side guard short-circuits via `if let Some(req_pid)`, so
    // a None-project request bypasses the project allowlist entirely.
    let (base, state, _shutdown) = start_handler_app().await;

    let tenant_id = seed_tenant(&state.pool).await;
    let operator_email = "decide-tenantwide@example.com";

    // No project grants for this operator. `allowed_project_ids_for_hitl`
    // returns Some(empty) for any project-scoped request, denying every
    // decide. The assertion below proves the project_id=None branch is
    // exempt.

    // Seed a tenant-wide pending request (project_id = None).
    let request_id = state
        .hitl
        .create_request(
            "agent-tenant-wide",
            "tool:x",
            "r",
            serde_json::Value::Null,
            &tenant_id,
            None,
            None,
            None,
            None,
            None,
            1,
        )
        .await
        .expect("create tenant-wide request");

    // POST decide as our zero-grants operator.
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{base}/api/v1/hitl/requests/{request_id}/decide"))
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "operator", &tenant_id),
        )
        .json(&serde_json::json!({
            "approved": true,
            "reason": "tenant-wide ok",
        }))
        .send()
        .await
        .expect("send decide");

    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "tenant-wide (project_id=None) request must remain decidable",
    );
    let body: serde_json::Value = resp.json().await.expect("json body");
    assert_eq!(body["decided"], true);
    assert_eq!(body["approved"], true);
}
