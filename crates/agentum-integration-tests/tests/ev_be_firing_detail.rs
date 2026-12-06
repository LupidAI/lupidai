//! EV-BE-FIRING-DETAIL (A.2 — audit + alert + endpoint observability plan).
//!
//! Handler-level integration tests for
//! `GET /workspaces/:workspace_id/projects/:project_id/alerts/:alert_id`.
//!
//! All cases are `#[ignore]` and require a live Postgres reachable at
//! `AGENTUM_PG_TEST_URL` / `TEST_DATABASE_URL` (plus ClickHouse + Scylla
//! for the cases that spin up the full `AppState`). Mirrors the harness
//! pattern in `ws35_alerts_hitl_scope.rs`:
//!   1. Bake a per-test schema into the libpq `options` so every PgPool
//!      `AppState::from_config` constructs inherits the same search_path.
//!   2. Run all workspace migrations against that schema.
//!   3. Build the full `AppState` and serve `build_router(state)` on a
//!      random localhost port; drive it with `reqwest`.
//!
//! What this file does NOT cover:
//!   * The "contributing-events list capped at 512" path. That depends on
//!     a live ClickHouse round-trip with >512 matching rows; an
//!     `#[ignore]`d harness for that is tracked separately so this file
//!     stays Postgres-only.
//!
//! Per `.claude/rules/tests.md`: tests are `#[ignore]`-gated and the
//! suite stays green under `make test-unit` without external DBs.

use std::sync::Arc;
use std::time::Duration;

use sqlx::Row;
use uuid::Uuid;

const DEFAULT_DB_URL: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";
const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

/// Compute a valid `X-Agentum-Operator` HMAC header. Mirrors
/// `ws35_alerts_hitl_scope.rs::make_operator_header`.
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
/// port. Same shape as `ws35_alerts_hitl_scope.rs::start_handler_app`.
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
    let agent_id = format!("agt_evbe_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = chrono::Utc::now().to_rfc3339();

    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("evbe-{}", &tenant_id[..8]))
        .execute(pool)
        .await
        .expect("insert tenant");

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'evbe@example.com')",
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
         VALUES ($1, $2, $3, 'evbe@example.com', 'evbe-test', 'custom', \
                 'active', '-----BEGIN PUBLIC KEY-----\nevbe-test\n-----END PUBLIC KEY-----', \
                 '', $4, $4)",
    )
    .bind(&agent_id)
    .bind(&tenant_id)
    .bind(format!("agent-evbe-{}", &tenant_id[..8]))
    .bind(&now)
    .execute(pool)
    .await
    .expect("insert agent");

    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                               agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, 'evbe@example.com')",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("proj-evbe-{}", &tenant_id[..8]))
    .bind(format!("proj-evbe-{}", &tenant_id[..8]))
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
         VALUES ($1::uuid, $2, 'operator', $3, 'ProjectViewer', 'project', $4, 'evbe-test@example.com')",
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
/// the rolled-up lifecycle columns populated. `dedup_key` is unique per
/// call so consecutive seeds don't collide on the
/// `u_alerts_open_dedup` partial unique index (mig 087).
async fn seed_alert_row(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    workspace_id: Uuid,
    project_id: Uuid,
    agent_id: &str,
    rule_id: Option<&str>,
    occurrence_count: i32,
) -> String {
    let alert_id = format!("alt_evbe_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let dedup_key = format!("v1:evbe:{}", Uuid::new_v4().simple());
    let first_seen = chrono::Utc::now() - chrono::Duration::minutes(30);
    let last_seen = chrono::Utc::now();
    let detail_json = match rule_id {
        Some(rid) => serde_json::json!({"rule_id": rid}).to_string(),
        None => "{}".to_string(),
    };

    sqlx::query(
        "INSERT INTO alerts \
         (alert_id, tenant_id, agent_id, alert_type, severity, title, detail, status, \
          first_seen_at, last_seen_at, occurrence_count, dedup_key, \
          workspace_id, project_id) \
         VALUES ($1, $2, $3, 'evbe_test', 'warning', 'evbe seed alert', $4, 'open', \
                 $5, $6, $7, $8, $9::uuid, $10::uuid)",
    )
    .bind(&alert_id)
    .bind(tenant_id)
    .bind(agent_id)
    .bind(&detail_json)
    .bind(first_seen.to_rfc3339())
    .bind(last_seen.to_rfc3339())
    .bind(occurrence_count)
    .bind(&dedup_key)
    .bind(workspace_id.to_string())
    .bind(project_id.to_string())
    .execute(pool)
    .await
    .expect("insert alert");
    alert_id
}

/// Seed an `alert_rules` row (Postgres-only — no compile-time validation
/// of the predicate; the handler tolerates compile failures by emitting
/// an empty contributing-events list).
async fn seed_alert_rule(pool: &sqlx::AnyPool, tenant_id: &str, name: &str) -> String {
    let rule_id = format!("rule_evbe_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO alert_rules \
         (rule_id, tenant_id, name, description, severity, predicate_json, \
          window_seconds, threshold, dedup_key_template, sinks_json, enabled, \
          created_by, created_at, updated_at) \
         VALUES ($1, $2, $3, '', 'warning', $4, 600, 1, '', '[]', TRUE, \
                 'evbe-test@example.com', $5, $5)",
    )
    .bind(&rule_id)
    .bind(tenant_id)
    .bind(name)
    .bind(r#"{"all": []}"#)
    .bind(&now)
    .execute(pool)
    .await
    .expect("insert alert_rule");
    rule_id
}

// ────────────────────────────────────────────────────────────────────────
// Tests
// ────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn firing_detail_happy_path_returns_rolled_up_row() {
    // Operator with ProjectViewer on the project requests the firing
    // detail. The alert row exists, the rule still exists, and the
    // response surfaces the rolled-up columns + the rule_name. (We
    // don't assert on `contributing_event_ids` length because that
    // would require ClickHouse-seeded events — covered by the
    // separate cap test.)
    let operator_email = "firing-happy@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, workspace_id, project_id, agent_id) =
        seed_chain_and_grant(&state.pool, operator_email).await;
    let rule_id = seed_alert_rule(&state.pool, &tenant_id, "evbe happy rule").await;
    let alert_id = seed_alert_row(
        &state.pool,
        &tenant_id,
        workspace_id,
        project_id,
        &agent_id,
        Some(&rule_id),
        3,
    )
    .await;

    let url =
        format!("{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/alerts/{alert_id}");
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
        "happy-path GET must return 200; body: {:?}",
        resp.text().await
    );
    let body: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(body["alert_id"], serde_json::Value::String(alert_id));
    assert_eq!(body["rule_id"], serde_json::Value::String(rule_id.clone()));
    assert_eq!(
        body["rule_name"],
        serde_json::Value::String("evbe happy rule".to_string())
    );
    assert_eq!(
        body["severity"],
        serde_json::Value::String("warning".into())
    );
    assert_eq!(body["status"], serde_json::Value::String("open".into()));
    assert_eq!(body["occurrence_count"], serde_json::Value::from(3u64));
    assert!(
        body["dedup_key"]
            .as_str()
            .unwrap_or_default()
            .starts_with("v1:evbe:"),
        "dedup_key must round-trip"
    );
    // contributing_event_ids must be present and be an array (may be
    // empty if ClickHouse has no events matching the seeded predicate).
    assert!(
        body["contributing_event_ids"].is_array(),
        "contributing_event_ids must be an array (got {:?})",
        body["contributing_event_ids"]
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn firing_detail_unknown_alert_returns_404() {
    let operator_email = "firing-404-unknown@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, workspace_id, project_id, _agent_id) =
        seed_chain_and_grant(&state.pool, operator_email).await;
    // No alert seeded — request a fabricated id.
    let alert_id = format!("alt_evbe_unknown_{}", Uuid::new_v4().simple());

    let url =
        format!("{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/alerts/{alert_id}");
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
        "unknown alert_id must be 404 (never 403)"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn firing_detail_cross_tenant_returns_404() {
    // Tenant A has an alert. Tenant B's operator (also a ProjectViewer
    // on the SAME project_id, but in tenant B) requests it — must 404,
    // never 403, never leak the existence of tenant A's data.
    let operator_a_email = "firing-tenant-a@example.com";
    let operator_b_email = "firing-tenant-b@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_a, workspace_a, project_a, agent_a) =
        seed_chain_and_grant(&state.pool, operator_a_email).await;
    let rule_id_a = seed_alert_rule(&state.pool, &tenant_a, "tenant-a rule").await;
    let alert_id_a = seed_alert_row(
        &state.pool,
        &tenant_a,
        workspace_a,
        project_a,
        &agent_a,
        Some(&rule_id_a),
        1,
    )
    .await;
    // Tenant B has its own chain + grant — but importantly a *different*
    // workspace and project. The cross-tenant probe sends tenant B's
    // operator header against tenant A's URL (which tenant B's grant has
    // no scope over) — must 404.
    let (tenant_b, _workspace_b, _project_b, _agent_b) =
        seed_chain_and_grant(&state.pool, operator_b_email).await;

    let url =
        format!("{base}/api/v1/workspaces/{workspace_a}/projects/{project_a}/alerts/{alert_id_a}");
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
        "cross-tenant read must collapse to 404, not 403"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn firing_detail_cross_project_returns_404() {
    // Same tenant, but the alert lives in project P1 and we hit
    // `/projects/P2/alerts/<id>`. The middleware authorises P2 (the
    // operator has ProjectViewer on P2), then the handler's
    // `project_id = $3::uuid` filter rejects the alert → 404.
    let operator_email = "firing-cross-project@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, workspace_id, project_p1, agent_id) =
        seed_chain_and_grant(&state.pool, operator_email).await;
    let rule_id = seed_alert_rule(&state.pool, &tenant_id, "evbe cross-project rule").await;
    let alert_id_p1 = seed_alert_row(
        &state.pool,
        &tenant_id,
        workspace_id,
        project_p1,
        &agent_id,
        Some(&rule_id),
        1,
    )
    .await;
    // Create a second project in the same tenant + workspace and grant
    // ProjectViewer there too, so the middleware passes; the handler's
    // own scope filter is what rejects the lookup.
    let project_p2 = Uuid::new_v4();
    let agent_p2 = format!("agt_evbe_p2_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO agents (agent_id, tenant_id, name, owner_email, purpose, framework, \
                             status, public_key_pem, private_key_enc, created_at, updated_at) \
         VALUES ($1, $2, $3, 'evbe@example.com', 'evbe-test', 'custom', \
                 'active', '-----BEGIN PUBLIC KEY-----\nevbe-test\n-----END PUBLIC KEY-----', \
                 '', $4, $4)",
    )
    .bind(&agent_p2)
    .bind(&tenant_id)
    .bind(format!("agent-evbe-p2-{}", &tenant_id[..8]))
    .bind(&now)
    .execute(&state.pool)
    .await
    .expect("insert agent p2");
    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                               agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, 'evbe@example.com')",
    )
    .bind(project_p2.to_string())
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("proj-evbe-p2-{}", &tenant_id[..8]))
    .bind(format!("proj-evbe-p2-{}", &tenant_id[..8]))
    .bind(&agent_p2)
    .execute(&state.pool)
    .await
    .expect("insert project p2");
    sqlx::query(
        "INSERT INTO role_grants \
         (grant_id, tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, granted_by_email) \
         VALUES ($1::uuid, $2, 'operator', $3, 'ProjectViewer', 'project', $4, 'evbe-test@example.com')",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&tenant_id)
    .bind(operator_email)
    .bind(project_p2.to_string())
    .execute(&state.pool)
    .await
    .expect("insert role_grants p2");

    // Probe: hit the URL with P2 in the path but the P1 alert id.
    let url = format!(
        "{base}/api/v1/workspaces/{workspace_id}/projects/{project_p2}/alerts/{alert_id_p1}"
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
        "alert in a different project must collapse to 404"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn firing_detail_deleted_rule_falls_back_to_placeholder() {
    // The alert row's `detail.rule_id` points at a rule that was
    // subsequently deleted from `alert_rules`. The handler must still
    // return 200 with `rule_name == "(deleted rule)"` and an empty
    // `contributing_event_ids` list — operators need to be able to see
    // the firing even when the rule is gone.
    let operator_email = "firing-deleted-rule@example.com";
    let (base, state, _shutdown) = start_handler_app().await;
    let (tenant_id, workspace_id, project_id, agent_id) =
        seed_chain_and_grant(&state.pool, operator_email).await;
    let rule_id = seed_alert_rule(&state.pool, &tenant_id, "evbe rule then deleted").await;
    let alert_id = seed_alert_row(
        &state.pool,
        &tenant_id,
        workspace_id,
        project_id,
        &agent_id,
        Some(&rule_id),
        2,
    )
    .await;
    // Delete the rule. The alert row still carries the rule_id in its
    // `detail` JSON column.
    sqlx::query("DELETE FROM alert_rules WHERE rule_id = $1 AND tenant_id = $2")
        .bind(&rule_id)
        .bind(&tenant_id)
        .execute(&state.pool)
        .await
        .expect("delete rule");
    // Sanity: the rule is gone.
    let remaining: i64 = sqlx::query("SELECT COUNT(*) AS c FROM alert_rules WHERE rule_id = $1")
        .bind(&rule_id)
        .fetch_one(&state.pool)
        .await
        .expect("count rules")
        .get("c");
    assert_eq!(remaining, 0, "rule row should be gone");

    let url =
        format!("{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/alerts/{alert_id}");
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
        "deleted rule must still allow the alert detail to load"
    );
    let body: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(
        body["rule_name"],
        serde_json::Value::String("(deleted rule)".into()),
        "rule_name must fall back to placeholder when the rule has been deleted"
    );
    assert_eq!(body["rule_id"], serde_json::Value::String(rule_id));
    let events = body["contributing_event_ids"]
        .as_array()
        .expect("contributing_event_ids is an array");
    assert!(
        events.is_empty(),
        "contributing_event_ids must be empty when the rule is gone"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse with >512 matching events"]
async fn firing_detail_contributing_events_capped_at_512() {
    // Placeholder for the ClickHouse-dependent cap test. Implementing
    // it requires seeding >512 `audit_events` rows that match the
    // rule's predicate within `[first_seen_at, last_seen_at]`, which
    // is a heavier harness than the project-mode-choice swimlane
    // currently needs. The handler enforces the cap at the
    // `reconstruct_rule_evidence(..., CONTRIBUTING_EVENTS_CAP)` call
    // site (`crates/agentum-api/src/routes/projects_alerts.rs`), and a
    // pure-logic unit test in that module asserts the constant value.
    //
    // When this is wired, the assertion shape is:
    //   assert!(body["contributing_event_ids"].as_array().unwrap().len() <= 512);
    //   assert_eq!(body["contributing_event_ids"].as_array().unwrap().len(), 512);
}
