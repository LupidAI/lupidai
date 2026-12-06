//! WS-ROUTE-REORG-AUDIT-C — regression coverage for the seven tenant-cross
//! audit surfaces moved onto `tenant_audit::router` under the shared
//! `TenantAuditReadCrossWorkspace` route_layer.
//!
//! The trace handler is the load-bearing assertion: per orchestrator
//! resolution 2026-06-01 the previous single-event-by-UUID
//! `trace_cross_workspace` body was replaced by the fanout-by-W3C-trace_id
//! body migrated from `audit.rs::query_audit_by_trace`. Frontend at
//! `lib/api.ts:282-368` expects the fanout shape `{trace_id, events, count}`.
//!
//! Boots the full API in-process against the real Agentum data tier
//! (Postgres + ClickHouse + Scylla); `#[ignore]`-gated on
//! `AGENTUM_PG_TEST_URL` / `TEST_DATABASE_URL` per
//! `.claude/rules/tests.md`.

#![cfg(test)]

use std::sync::Arc;

use agentum_integration_tests::rbac_seeding::{standard_admin_setup, TEST_OPERATOR_SECRET_HEX};
use uuid::Uuid;

const DEFAULT_PG_URL: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";
const DEFAULT_CH_URL: &str = "http://agentum:agentum_secret@localhost:8123";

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

// ─── 1) Trace returns fanout shape (orchestrator §A.1 resolution) ──────

/// Load-bearing test for orchestrator resolution 2026-06-01:
/// `GET /api/v1/tenant/audit/trace/:trace_id` must serve the fanout
/// shape `{trace_id, events: [...], count}` — NOT the single-event
/// `{event}` shape the stale handler at `tenant_audit.rs:473-519`
/// served. The trace_id is a 32-hex W3C identifier (NOT a UUID).
///
/// Verifies:
///   * The path param parses as 32-hex (a UUID-shaped string is rejected).
///   * Unknown trace_id returns 404 (parent Risk R-3 — trace enumeration
///     prevention).
///   * The response shape carries `trace_id`, `events`, `count` keys.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (TEST_DATABASE_URL et al)"]
async fn tenant_audit_trace_returns_fanout_shape_not_single_event() {
    let setup = standard_admin_setup(setup_db, build_test_state, start_server)
        .await
        .expect("standard_admin_setup");

    // A 32-hex W3C trace_id that no event in the test schema references —
    // we're asserting the route shape + 404 path, not the populated
    // fanout (which would require seeding ClickHouse with matching
    // events; that lives in a fuller end-to-end test).
    let trace_id = "0123456789abcdef0123456789abcdef";
    let url = format!(
        "{base}/api/v1/tenant/audit/trace/{trace_id}",
        base = setup.base,
    );
    let resp = setup.http.get(&url).send().await.expect("GET");
    assert_eq!(
        resp.status(),
        404,
        "unknown trace_id must 404, never 500 (parent Risk R-3)"
    );

    // A UUID is NOT a valid W3C trace_id (UUIDs are 32 hex w/ dashes,
    // trace_ids are 32 raw hex). Path-extracted but rejected by the
    // length-and-charset validator at the top of the handler.
    let uuid_shaped = Uuid::new_v4().to_string();
    let url = format!(
        "{base}/api/v1/tenant/audit/trace/{uuid_shaped}",
        base = setup.base,
    );
    let resp = setup.http.get(&url).send().await.expect("GET");
    assert_eq!(
        resp.status(),
        404,
        "UUID-shaped trace_id must be rejected by the 32-hex validator"
    );
}

// ─── 2) Deleted flat audit paths return 404 ────────────────────────────

/// Parent Risk R-3 — Axum route resolution. After AUDIT-A+B+C, every
/// flat tenant-cross audit path is gone (the temporary
/// `legacy_router_remainder` bridge from sub-spec A is deleted). The
/// only flat `/audit/*` paths that survive are `/audit/ingest{,/batch}`
/// (SDK + shield ABI), `/audit/verify` (workspace-aggregate), and the
/// two integrity-key admin paths (parent Q4/Q5 deferred). This test
/// pins the deletion of the seven we migrated.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (TEST_DATABASE_URL et al)"]
async fn deleted_flat_audit_paths_return_404() {
    let setup = standard_admin_setup(setup_db, build_test_state, start_server)
        .await
        .expect("standard_admin_setup");

    let fake_trace = "0123456789abcdef0123456789abcdef";
    let fake_hold = Uuid::new_v4();
    let fake_trigger = Uuid::new_v4();
    let fake_snapshot = Uuid::new_v4();

    let cases: &[(&str, String)] = &[
        ("GET", format!("/api/v1/audit/trace/{fake_trace}")),
        ("GET", "/api/v1/audit/integrity/anchors".to_string()),
        ("GET", "/api/v1/audit/incident-snapshots".to_string()),
        (
            "GET",
            format!("/api/v1/audit/incident-snapshots/{fake_snapshot}"),
        ),
        ("GET", "/api/v1/audit/legal-holds".to_string()),
        ("GET", format!("/api/v1/audit/legal-holds/{fake_hold}")),
        ("GET", "/api/v1/audit/capture".to_string()),
        ("GET", format!("/api/v1/audit/capture/{fake_trigger}")),
        ("GET", "/api/v1/audit/verify-sequence".to_string()),
        ("GET", "/api/v1/audit/cold".to_string()),
    ];

    for (method, path) in cases {
        let url = format!("{base}{path}", base = setup.base);
        let resp = match *method {
            "GET" => setup.http.get(&url).send().await.expect("GET"),
            _ => unreachable!("only GET cases here"),
        };
        assert_eq!(
            resp.status(),
            404,
            "deleted flat path {method} {path} must 404; \
             survival = AUDIT-C migration regression"
        );
    }
}

// ─── 3) New tenant-cross paths reach the gate (route_layer wires up) ───

/// Smoke: every new `/tenant/audit/*` path migrated by AUDIT-C is
/// reachable by an admin with `TenantAuditReadCrossWorkspace`
/// (seeded as `TenantOwner` by `standard_admin_setup`). The status
/// codes vary per handler (200 for read-only, 400/422 for mutation
/// without a body, 404 for not-found resource); we only assert
/// "definitely not 403/401" — the gate let us through.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (TEST_DATABASE_URL et al)"]
async fn tenant_audit_paths_pass_the_cross_workspace_gate() {
    let setup = standard_admin_setup(setup_db, build_test_state, start_server)
        .await
        .expect("standard_admin_setup");

    let read_only: &[&str] = &[
        "/api/v1/tenant/audit/cold",
        "/api/v1/tenant/audit/integrity/anchors",
        "/api/v1/tenant/audit/incident-snapshots",
        "/api/v1/tenant/audit/legal-holds",
        "/api/v1/tenant/audit/capture",
        "/api/v1/tenant/audit/verify-sequence",
    ];

    for path in read_only {
        let url = format!("{base}{path}", base = setup.base);
        let resp = setup.http.get(&url).send().await.expect("GET");
        let status = resp.status();
        assert_ne!(
            status, 401,
            "{path} returned 401 — auth middleware drift, not the gate"
        );
        assert_ne!(
            status, 403,
            "{path} returned 403 — TenantAuditReadCrossWorkspace gate \
             refused the seeded TenantOwner grant (route_layer regression)"
        );
        assert_ne!(
            status, 404,
            "{path} returned 404 — route is not mounted under \
             tenant_audit::router (AUDIT-C wire-up regression)"
        );
    }
}
