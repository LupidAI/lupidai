//! EV-BE-FIRING-GRAPH (#58) — audit + alert + endpoint observability plan A.4.
//!
//! Handler-level integration tests for
//! `GET /workspaces/:workspace_id/projects/:project_id/alerts/:alert_id/graph`.
//!
//! All cases are `#[ignore]` and require a live Postgres reachable at
//! `AGENTUM_PG_TEST_URL` / `TEST_DATABASE_URL`. ClickHouse-touching
//! assertions degrade gracefully when `TEST_CLICKHOUSE_URL` is unset —
//! the handler's `evidence_for_rule` helper returns an empty `Vec` when
//! the audit store has no ClickHouse client, so the graph still renders
//! a threat-root-only response, which is enough to exercise the route
//! wiring, auth gate, scoping, and wire shape.
//!
//! Mirrors the harness pattern in `ev_be_firing_detail.rs` and
//! `ev_be_firing_notes.rs`.
//!
//! Per `.claude/rules/tests.md`: tests are `#[ignore]`-gated and the
//! suite stays green under `make test-unit` without external DBs.

use std::sync::Arc;
use std::time::Duration;

use uuid::Uuid;

const DEFAULT_DB_URL: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";
const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

/// Compute a valid `X-Agentum-Operator` HMAC header. Mirrors
/// `ev_be_firing_detail.rs::make_operator_header`.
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

/// Build a per-test AppState + spin up the full Axum router on a random
/// port. Same shape as `ev_be_firing_detail.rs::start_handler_app`.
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

/// Seed the chain `tenant → workspace → project → agent` and grant the
/// operator `ProjectViewer` on the project (covers `ProjectAlertsView`).
async fn seed_chain_and_grant(
    pool: &sqlx::AnyPool,
    operator_email: &str,
) -> (String, Uuid, Uuid, String) {
    let tenant_id = Uuid::new_v4().to_string();
    let workspace_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    let agent_id = format!("agt_evgraph_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = chrono::Utc::now().to_rfc3339();

    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("evgraph-{}", &tenant_id[..8]))
        .execute(pool)
        .await
        .expect("insert tenant");

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'evgraph@example.com')",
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
         VALUES ($1, $2, $3, 'evgraph@example.com', 'evgraph-test', 'custom', \
                 'active', '-----BEGIN PUBLIC KEY-----\nevgraph-test\n-----END PUBLIC KEY-----', \
                 '', $4, $4)",
    )
    .bind(&agent_id)
    .bind(&tenant_id)
    .bind(format!("agent-evgraph-{}", &tenant_id[..8]))
    .bind(&now)
    .execute(pool)
    .await
    .expect("insert agent");

    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                               agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, 'evgraph@example.com')",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("proj-evgraph-{}", &tenant_id[..8]))
    .bind(format!("proj-evgraph-{}", &tenant_id[..8]))
    .bind(&agent_id)
    .execute(pool)
    .await
    .expect("insert project");

    sqlx::query("UPDATE agents SET project_id = $1::uuid WHERE agent_id = $2")
        .bind(project_id.to_string())
        .bind(&agent_id)
        .execute(pool)
        .await
        .expect("link agent to project");

    sqlx::query(
        "INSERT INTO role_grants \
         (grant_id, tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, granted_by_email) \
         VALUES ($1::uuid, $2, 'operator', $3, 'ProjectViewer', 'project', $4, 'evgraph-test@example.com')",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&tenant_id)
    .bind(operator_email)
    .bind(project_id.to_string())
    .execute(pool)
    .await
    .expect("insert role_grants");

    (tenant_id, workspace_id, project_id, agent_id)
}

/// Seed an alert row scoped to (tenant, workspace, project, agent) with
/// the rolled-up lifecycle columns populated. Mirrors
/// `ev_be_firing_detail.rs::seed_alert_row`.
async fn seed_alert_row(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    workspace_id: Uuid,
    project_id: Uuid,
    agent_id: &str,
    rule_id: Option<&str>,
    rule_name: Option<&str>,
) -> String {
    let alert_id = format!("alt_evgraph_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let dedup_key = format!("v1:evgraph:{}", Uuid::new_v4().simple());
    let first_seen = chrono::Utc::now() - chrono::Duration::minutes(30);
    let last_seen = chrono::Utc::now();
    let detail_json = match (rule_id, rule_name) {
        (Some(rid), Some(rname)) => {
            serde_json::json!({"rule_id": rid, "rule_name": rname}).to_string()
        }
        (Some(rid), None) => serde_json::json!({"rule_id": rid}).to_string(),
        (None, _) => "{}".to_string(),
    };

    sqlx::query(
        "INSERT INTO alerts \
         (alert_id, tenant_id, agent_id, alert_type, severity, title, detail, status, \
          first_seen_at, last_seen_at, occurrence_count, dedup_key, \
          workspace_id, project_id) \
         VALUES ($1, $2, $3, 'evgraph_test', 'warning', 'evgraph seed alert', $4, 'open', \
                 $5, $6, 1, $7, $8::uuid, $9::uuid)",
    )
    .bind(&alert_id)
    .bind(tenant_id)
    .bind(agent_id)
    .bind(&detail_json)
    .bind(first_seen.to_rfc3339())
    .bind(last_seen.to_rfc3339())
    .bind(&dedup_key)
    .bind(workspace_id.to_string())
    .bind(project_id.to_string())
    .execute(pool)
    .await
    .expect("insert alert");
    alert_id
}

// ────────────────────────────────────────────────────────────────────────
// Tests
// ────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "requires live Postgres (+ optional ClickHouse + Scylla)"]
async fn firing_graph_happy_path_returns_threat_root_with_wire_shape() {
    // Operator with ProjectViewer requests the firing graph; the alert
    // exists. Even with no contributing events (no ClickHouse seed in
    // this test), the threat root must render and the wire shape must
    // be exactly `{nodes, edges, is_truncated}`.
    let operator_email = "firing-graph-happy@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, workspace_id, project_id, agent_id) =
        seed_chain_and_grant(&state.pool, operator_email).await;
    let alert_id = seed_alert_row(
        &state.pool,
        &tenant_id,
        workspace_id,
        project_id,
        &agent_id,
        None,
        Some("evgraph-happy rule"),
    )
    .await;

    let url = format!(
        "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/alerts/{alert_id}/graph"
    );
    let resp = reqwest::Client::new()
        .get(&url)
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "viewer", &tenant_id),
        )
        .send()
        .await
        .expect("send GET");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "happy-path GET must return 200"
    );
    let body: serde_json::Value = resp.json().await.expect("json");

    // Wire shape: nodes / edges / is_truncated, no extra keys.
    let obj = body.as_object().expect("object");
    let mut keys: Vec<&str> = obj.keys().map(|s| s.as_str()).collect();
    keys.sort();
    assert_eq!(keys, vec!["edges", "is_truncated", "nodes"]);

    // Threat root must render with the rule_name extracted from detail.
    let nodes = body["nodes"].as_array().expect("nodes array");
    let threat_node = nodes
        .iter()
        .find(|n| n["kind"] == "threat")
        .expect("threat root node");
    assert_eq!(threat_node["id"], "threat-root");
    assert_eq!(threat_node["label"], "evgraph-happy rule");

    // `is_truncated` must be a boolean (not omitted).
    assert!(body["is_truncated"].is_boolean());
}

#[tokio::test]
#[ignore = "requires live Postgres"]
async fn firing_graph_unknown_alert_returns_404() {
    let operator_email = "firing-graph-404@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, workspace_id, project_id, _agent_id) =
        seed_chain_and_grant(&state.pool, operator_email).await;
    let alert_id = format!("alt_evgraph_unknown_{}", Uuid::new_v4().simple());

    let url = format!(
        "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/alerts/{alert_id}/graph"
    );
    let resp = reqwest::Client::new()
        .get(&url)
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_email, "viewer", &tenant_id),
        )
        .send()
        .await
        .expect("send GET");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::NOT_FOUND,
        "unknown alert_id must collapse to 404 (never 403)"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres"]
async fn firing_graph_cross_tenant_returns_404() {
    // Tenant A has an alert. Tenant B's operator probes A's URL — must
    // 404 (never leak existence of A's row). Mirrors the firing-detail
    // cross-tenant test.
    let operator_a_email = "firing-graph-tenant-a@example.com";
    let operator_b_email = "firing-graph-tenant-b@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_a, workspace_a, project_a, agent_a) =
        seed_chain_and_grant(&state.pool, operator_a_email).await;
    let alert_id_a = seed_alert_row(
        &state.pool,
        &tenant_a,
        workspace_a,
        project_a,
        &agent_a,
        None,
        Some("tenant-a rule"),
    )
    .await;
    let (tenant_b, _workspace_b, _project_b, _agent_b) =
        seed_chain_and_grant(&state.pool, operator_b_email).await;

    let url = format!(
        "{base}/api/v1/workspaces/{workspace_a}/projects/{project_a}/alerts/{alert_id_a}/graph"
    );
    let resp = reqwest::Client::new()
        .get(&url)
        .header(
            "X-Agentum-Operator",
            make_operator_header(operator_b_email, "viewer", &tenant_b),
        )
        .send()
        .await
        .expect("send GET");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::NOT_FOUND,
        "cross-tenant graph read must be 404, not 403"
    );
}
