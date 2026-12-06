//! WS-ROUTE-REORG-AUDIT-A — minimal regression coverage for the
//!     project-scoped audit core (GET `/workspaces/{ws}/projects/{p}/audit`
//!     + POST `/workspaces/{ws}/projects/{p}/audit/prune`) and the deleted
//!     flat `/audit/:agent_id` carrier path.
//!
//! Sub-spec scope per the orchestrator brief is narrow:
//!   1. Path-scoped GET returns 200 for the seeded admin operator.
//!   2. Conflicting `?project_id=` query param is rejected.
//!   3. POST prune validates the 7-day minimum behind the new gate.
//!   4. The deleted flat `/audit/:agent_id` path returns 404 (parent
//!      §1.2 R-D5 — confirms axum's route resolver no longer has the
//!      wildcard carrier shadowing the static-segment routes).
//!
//! Broader coverage (timeline / cost-rollup / verify / SSE / tenant
//! cross) lives in sub-specs B + C's dedicated test files. Boots the
//! full API in-process against the real Agentum data tier (Postgres +
//! ClickHouse + Scylla — same shape as `ws_route_reorg_hitl.rs`) and
//! is `#[ignore]`-gated on `AGENTUM_PG_TEST_URL` / `TEST_DATABASE_URL`
//! per `.claude/rules/tests.md` so the suite runs under
//! `make test-integration` with the live tier reachable.

#![cfg(test)]

use std::sync::Arc;

use agentum_integration_tests::rbac_seeding::{
    seed_workspace_project_for_admin, standard_admin_setup, DEFAULT_ADMIN_EMAIL,
    TEST_OPERATOR_SECRET_HEX,
};
use uuid::Uuid;

const DEFAULT_PG_URL: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";
const DEFAULT_CH_URL: &str = "http://agentum:agentum_secret@localhost:8123";

/// Build an isolated per-test schema, run workspace migrations, return
/// the pool. Mirrors `ws_route_reorg_hitl.rs::start_app` but split into
/// three factories so `standard_admin_setup` can compose them.
async fn setup_db() -> sqlx::AnyPool {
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
    pool
}

async fn build_test_state(pool: sqlx::AnyPool) -> Arc<agentum_api::AppState> {
    use agentum_api::AppState;
    use agentum_core::config::AgentumConfig;
    use agentum_identity::CredentialEncryptor;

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

    Arc::new(
        AppState::from_config(&cfg, pool)
            .await
            .expect("build AppState"),
    )
}

async fn start_server(
    state: Arc<agentum_api::AppState>,
) -> (String, tokio::sync::oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base = format!("http://{addr}");
    let app = agentum_api::build_router(state);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
            .expect("serve");
    });
    (base, shutdown_tx)
}

// ─── 1) Path-scoped GET 200 ──────────────────────────────────────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (TEST_DATABASE_URL et al)"]
async fn project_audit_get_200_for_admin() {
    let setup = standard_admin_setup(setup_db, build_test_state, start_server)
        .await
        .expect("standard_admin_setup");

    let url = format!(
        "{base}/api/v1/workspaces/{ws}/projects/{p}/audit?limit=10",
        base = setup.base,
        ws = setup.workspace_id,
        p = setup.project_id,
    );
    let resp = setup.http.get(&url).send().await.expect("GET");
    assert_eq!(
        resp.status(),
        200,
        "project-scoped audit GET → 200 for admin operator"
    );
    let body: serde_json::Value = resp.json().await.expect("json");
    assert!(
        body["events"].is_array(),
        "response shape is unchanged from the flat-path version"
    );
}

// ─── 2) Conflicting `?project_id=` query param is rejected ──────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (TEST_DATABASE_URL et al)"]
async fn project_audit_get_rejects_conflicting_project_id_query() {
    let setup = standard_admin_setup(setup_db, build_test_state, start_server)
        .await
        .expect("standard_admin_setup");

    let other_project = Uuid::new_v4();
    let url = format!(
        "{base}/api/v1/workspaces/{ws}/projects/{p}/audit?project_id={other}",
        base = setup.base,
        ws = setup.workspace_id,
        p = setup.project_id,
        other = other_project,
    );
    let resp = setup.http.get(&url).send().await.expect("GET");
    // `AgentumError::Config` maps to 422 (UNPROCESSABLE_ENTITY). The
    // exact status matters less than the rejection — the regression
    // would be a 200 with sibling-project rows leaking through.
    assert!(
        resp.status().is_client_error(),
        "conflicting ?project_id= must be rejected (got {})",
        resp.status()
    );
}

// ─── 3) POST prune 7-day minimum + gated by new action ──────────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (TEST_DATABASE_URL et al)"]
async fn project_audit_prune_rejects_under_seven_days() {
    let setup = standard_admin_setup(setup_db, build_test_state, start_server)
        .await
        .expect("standard_admin_setup");

    let url = format!(
        "{base}/api/v1/workspaces/{ws}/projects/{p}/audit/prune?days=0",
        base = setup.base,
        ws = setup.workspace_id,
        p = setup.project_id,
    );
    let resp = setup.http.post(&url).send().await.expect("POST");
    assert_eq!(
        resp.status(),
        422,
        "days=0 must be rejected by the 7-day minimum guard"
    );

    let url7 = format!(
        "{base}/api/v1/workspaces/{ws}/projects/{p}/audit/prune?days=7",
        base = setup.base,
        ws = setup.workspace_id,
        p = setup.project_id,
    );
    let resp7 = setup.http.post(&url7).send().await.expect("POST");
    assert_eq!(
        resp7.status(),
        200,
        "days=7 is the minimum allowed and must succeed"
    );
    let body: serde_json::Value = resp7.json().await.expect("json");
    assert_eq!(body["older_than_days"].as_u64(), Some(7));
    assert_eq!(
        body["workspace_id"].as_str(),
        Some(setup.workspace_id.to_string().as_str()),
        "response echoes the path workspace_id (proves the prune was scoped)"
    );
    assert_eq!(
        body["project_id"].as_str(),
        Some(setup.project_id.to_string().as_str()),
        "response echoes the path project_id (proves the prune was scoped)"
    );
}

// ─── 4) Deleted flat `/audit/:agent_id` path returns 404 ────────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (TEST_DATABASE_URL et al)"]
async fn flat_audit_agent_id_path_returns_404() {
    let pool = setup_db().await;
    // Seed a workspace+project so an admin-HMAC request that *does* hit
    // a router-gated route would otherwise succeed — making the 404
    // unambiguously a "route is gone" signal (not a "gate refused" one).
    let (_workspace_id, _project_id) =
        seed_workspace_project_for_admin(&pool, DEFAULT_ADMIN_EMAIL, None)
            .await
            .expect("seed workspace+project");
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    // Any UUID-shaped agent_id will do; the router resolver runs before
    // any DB lookup so this is a pure routing assertion.
    let bogus_agent = Uuid::new_v4();
    let url = format!("{base}/api/v1/audit/{bogus_agent}");
    let resp = reqwest::Client::new()
        .get(&url)
        .header(
            "X-Agentum-Operator",
            agentum_integration_tests::rbac_seeding::make_admin_header(),
        )
        .send()
        .await
        .expect("GET");
    assert_eq!(
        resp.status(),
        404,
        "flat /audit/:agent_id path is gone (parent §1.2 R-D5); only \
         /workspaces/{{ws}}/projects/{{p}}/audit?agent_id=… survives"
    );
}
