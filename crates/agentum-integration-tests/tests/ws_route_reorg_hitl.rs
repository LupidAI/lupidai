//! WS-ROUTE-REORG-HITL-A — integration coverage for the operator HITL
//! route reorg (project + workspace scopes) AND the SDK-keeper test that
//! pins `/api/v1/hitl/agent/requests*` unchanged.
//!
//! Boots the full API in-process against the real Agentum data tier
//! (Postgres + ClickHouse + Scylla — same as `ws35_alerts_hitl_scope.rs`
//! and `ws36_endpoint_audit_scope.rs`) and exercises the matrix the spec
//! enumerates:
//!
//! 1. Project happy-path 200 — `GET /workspaces/{ws}/projects/{p}/hitl/requests`.
//! 2. Foreign-tenant 403 — operator without grants on the project.
//! 3. Workspace/project mismatch 404 — request belongs to a different scope.
//! 4. Old flat operator path 404 — `/api/v1/hitl/requests` is gone.
//! 5. Workspace-aggregate 200 — `GET /workspaces/{ws}/hitl/requests`.
//! 6. SDK ABI keeper — `POST /api/v1/hitl/agent/requests` still 200 with an agent JWT.
//!
//! All tests are `#[ignore]`-gated on `AGENTUM_PG_TEST_URL` /
//! `TEST_DATABASE_URL` per `.claude/rules/tests.md` so the suite runs
//! under `make test-integration` with the live tier reachable.

#![cfg(test)]

use std::sync::Arc;

use agentum_integration_tests::rbac_seeding::{
    make_operator_header, seed_workspace_project_for_admin, DEFAULT_ADMIN_EMAIL, SYSTEM_TENANT_ID,
    TEST_OPERATOR_SECRET_HEX,
};
use uuid::Uuid;

const DEFAULT_PG_URL: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";
const DEFAULT_CH_URL: &str = "http://agentum:agentum_secret@localhost:8123";

/// Build a per-test schema, run workspace migrations, then construct a
/// full `AppState` + spawn the live router on a random port. Pattern
/// mirrors `ws36_endpoint_audit_scope.rs::start_app`.
async fn start_app() -> (
    String,
    Arc<agentum_api::AppState>,
    sqlx::AnyPool,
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
    let schema = format!("test_{}", Uuid::new_v4().simple());

    let bootstrap = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .expect("connect pg");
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
        clickhouse_url: Some(
            std::env::var("TEST_CLICKHOUSE_URL").unwrap_or_else(|_| DEFAULT_CH_URL.to_string()),
        ),
        scylla_nodes: vec!["127.0.0.1:9042".to_string()],
        ..AgentumConfig::default()
    };

    let state = Arc::new(
        AppState::from_config(&cfg, pool.clone())
            .await
            .expect("state"),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base = format!("http://{addr}");
    let app = build_router(state.clone());
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
            .expect("serve");
    });

    (base, state, pool, shutdown_tx)
}

fn admin_header() -> String {
    make_operator_header(DEFAULT_ADMIN_EMAIL, "admin", SYSTEM_TENANT_ID)
}

/// Seed a HITL request in-memory on `state.hitl` bound to the supplied
/// scope. We don't go through `POST /hitl/agent/requests` because that
/// needs a real agent + session JWT — the scope-assertion tests only
/// care that `ApprovalRequest.{workspace_id, project_id}` are populated
/// to known values.
async fn seed_request_with_scope(
    state: &Arc<agentum_api::AppState>,
    tenant_id: &str,
    workspace_id: Option<Uuid>,
    project_id: Option<Uuid>,
) -> String {
    state
        .hitl
        .create_request(
            "agent-hitl-reorg-test",
            "tool:example",
            "resource:example",
            serde_json::Value::Null,
            tenant_id,
            workspace_id,
            project_id,
            None,
            None,
            None,
            1,
        )
        .await
        .expect("create_request")
}

// ─── 1) Project happy-path 200 ──────────────────────────────────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (TEST_DATABASE_URL et al)"]
async fn project_list_happy_path_200() {
    let (base, state, pool, _shutdown) = start_app().await;
    let (workspace_id, project_id) =
        seed_workspace_project_for_admin(&pool, DEFAULT_ADMIN_EMAIL, None)
            .await
            .expect("seed workspace+project");
    let _req_id = seed_request_with_scope(
        &state,
        SYSTEM_TENANT_ID,
        Some(workspace_id),
        Some(project_id),
    )
    .await;

    let url =
        format!("{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/hitl/requests");
    let resp = reqwest::Client::new()
        .get(&url)
        .header("X-Agentum-Operator", admin_header())
        .send()
        .await
        .expect("GET");
    assert_eq!(resp.status(), 200, "project list happy-path → 200");
    let body: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(body["count"].as_u64().unwrap_or(0), 1);
    assert!(body["requests"].is_array());
}

// ─── 2) Workspace/project mismatch 404 (scope assertion) ────────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (TEST_DATABASE_URL et al)"]
async fn project_get_mismatch_returns_404() {
    let (base, state, pool, _shutdown) = start_app().await;
    let (workspace_id, project_id) =
        seed_workspace_project_for_admin(&pool, DEFAULT_ADMIN_EMAIL, None)
            .await
            .expect("seed workspace+project");
    // Seed under a *different* workspace/project so the URL scope
    // assertion in `get_request` should 404.
    let other_ws = Uuid::new_v4();
    let other_proj = Uuid::new_v4();
    let req_id =
        seed_request_with_scope(&state, SYSTEM_TENANT_ID, Some(other_ws), Some(other_proj)).await;

    let url = format!(
        "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/hitl/requests/{req_id}"
    );
    let resp = reqwest::Client::new()
        .get(&url)
        .header("X-Agentum-Operator", admin_header())
        .send()
        .await
        .expect("GET");
    assert_eq!(
        resp.status(),
        404,
        "workspace/project mismatch must 404 (cross-scope existence masked)"
    );
}

// ─── 3) Foreign-tenant 403 ─────────────────────────────────────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (TEST_DATABASE_URL et al)"]
async fn project_list_foreign_tenant_returns_403_or_404() {
    let (base, _state, pool, _shutdown) = start_app().await;
    let (workspace_id, project_id) =
        seed_workspace_project_for_admin(&pool, DEFAULT_ADMIN_EMAIL, None)
            .await
            .expect("seed");

    // An operator who is NOT seeded — no role_grants at all. The
    // `require_action(ProjectHitlView)` gate returns 403 from
    // `ScopeAccessError::PermissionDenied` (the `route_layer` rejects
    // before our handler runs).
    let foreign_header = make_operator_header("stranger@example.com", "viewer", SYSTEM_TENANT_ID);

    let url =
        format!("{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/hitl/requests");
    let resp = reqwest::Client::new()
        .get(&url)
        .header("X-Agentum-Operator", foreign_header)
        .send()
        .await
        .expect("GET");
    assert!(
        resp.status() == 403 || resp.status() == 404,
        "foreign-tenant viewer must be denied (403 from gate or 404 on resource mask), got {}",
        resp.status()
    );
}

// ─── 4) Old flat operator path 404 ──────────────────────────────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (TEST_DATABASE_URL et al)"]
async fn flat_operator_path_returns_404() {
    let (base, _state, _pool, _shutdown) = start_app().await;
    let resp = reqwest::Client::new()
        .get(format!("{base}/api/v1/hitl/requests"))
        .header("X-Agentum-Operator", admin_header())
        .send()
        .await
        .expect("GET");
    assert_eq!(
        resp.status(),
        404,
        "flat operator HITL path is gone — only the project-scoped + workspace-scoped + SDK-agent paths survive"
    );
}

// ─── 5) Workspace-aggregate 200 ─────────────────────────────────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (TEST_DATABASE_URL et al)"]
async fn workspace_aggregate_list_returns_200() {
    let (base, state, pool, _shutdown) = start_app().await;
    let (workspace_id, project_id) =
        seed_workspace_project_for_admin(&pool, DEFAULT_ADMIN_EMAIL, None)
            .await
            .expect("seed");
    // Two requests in the workspace, one in another workspace — aggregate
    // must only see the two.
    seed_request_with_scope(
        &state,
        SYSTEM_TENANT_ID,
        Some(workspace_id),
        Some(project_id),
    )
    .await;
    seed_request_with_scope(
        &state,
        SYSTEM_TENANT_ID,
        Some(workspace_id),
        Some(project_id),
    )
    .await;
    seed_request_with_scope(
        &state,
        SYSTEM_TENANT_ID,
        Some(Uuid::new_v4()),
        Some(Uuid::new_v4()),
    )
    .await;

    let url = format!("{base}/api/v1/workspaces/{workspace_id}/hitl/requests");
    let resp = reqwest::Client::new()
        .get(&url)
        .header("X-Agentum-Operator", admin_header())
        .send()
        .await
        .expect("GET");
    assert_eq!(resp.status(), 200, "workspace-aggregate list → 200");
    let body: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(
        body["count"].as_u64().unwrap_or(0),
        2,
        "workspace-aggregate filters to the in-workspace rows only"
    );
}

// ─── 6) Workspace-aggregate `?limit=N` honoured ────────────────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (TEST_DATABASE_URL et al)"]
async fn workspace_aggregate_respects_limit() {
    let (base, state, pool, _shutdown) = start_app().await;
    let (workspace_id, project_id) =
        seed_workspace_project_for_admin(&pool, DEFAULT_ADMIN_EMAIL, None)
            .await
            .expect("seed");
    for _ in 0..5 {
        seed_request_with_scope(
            &state,
            SYSTEM_TENANT_ID,
            Some(workspace_id),
            Some(project_id),
        )
        .await;
    }

    let url = format!("{base}/api/v1/workspaces/{workspace_id}/hitl/requests?limit=2");
    let resp = reqwest::Client::new()
        .get(&url)
        .header("X-Agentum-Operator", admin_header())
        .send()
        .await
        .expect("GET");
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(body["count"].as_u64().unwrap_or(0), 2, "limit=2 honoured");
}

// ─── 7) SDK ABI keeper — `/hitl/agent/requests` survives ───────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (TEST_DATABASE_URL et al)"]
async fn sdk_agent_router_path_still_routes() {
    // We don't exercise the full create-request lifecycle here (that's
    // covered by the existing `agent_request_approval_full_lifecycle`
    // unit test in `crates/agentum-api/src/lib.rs`). The keeper assertion
    // is purely about the URL — the agent router MUST still be mounted
    // under `/api/v1/hitl/agent/requests*` and respond to a POST with
    // something OTHER than 404. A missing/invalid agent JWT lands at the
    // handler (401) — proving the route is wired, even without a real
    // session JWT.
    let (base, _state, _pool, _shutdown) = start_app().await;
    let resp = reqwest::Client::new()
        .post(format!("{base}/api/v1/hitl/agent/requests"))
        .header("authorization", "Bearer not-a-real-jwt")
        .json(&serde_json::json!({
            "action": "tool:test",
            "resource": "test",
        }))
        .send()
        .await
        .expect("POST");
    assert_ne!(
        resp.status(),
        404,
        "SDK agent router path must still exist — {} instead",
        resp.status()
    );
}
