//! WS-V2-03 (Fix 1 part A) — the load-bearing test.
//!
//! Proves that an administrative access-change event (empty `agent_id`)
//! carries a NON-NULL `workspace_id` in the ClickHouse `audit_events` row.
//! Before the `write_batch` carve-out (`crates/agentum-audit/src/store.rs`),
//! the column was unconditionally NULLed and only refilled from the
//! `AgentResolver` (which is skipped for empty `agent_id`), so this row's
//! `workspace_id` stayed NULL regardless of the struct field.
//!
//! Flow: boot the API in-process, seed a tenant + workspace + a
//! WorkspaceOwner grant for the caller + the invitee operator, POST
//! `/workspaces/{ws}/members`, force a FlightRecorder flush, then query
//! ClickHouse for the `workspace.member.added` StateTransition row and
//! assert its `workspace_id` is `Some(workspace_id)`.
//!
//! Gated on a live Postgres + ClickHouse (+ Scylla) tier via the same
//! `TEST_DATABASE_URL` / `AGENTUM_PG_TEST_URL` + `clickhouse_url` envs the
//! ws07 / ws36 harnesses use. `#[ignore]` so it runs only under
//! `make test-integration` (or `cargo test -- --ignored`).

#![cfg(test)]

use std::sync::Arc;
use std::time::Duration;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
use uuid::Uuid;

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
const DEFAULT_PG_URL: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";
const DEFAULT_CH_URL: &str = "http://agentum:agentum_secret@localhost:8123";

fn make_operator_header(email: &str, role: &str, tenant_id: &str) -> String {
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

async fn start_app() -> (String, Arc<AppState>, tokio::sync::oneshot::Sender<()>) {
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
        .unwrap_or_else(|_| DEFAULT_PG_URL.to_string());
    let bootstrap = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "WS-V2-03 test requires Postgres at TEST_DATABASE_URL/AGENTUM_PG_TEST_URL \
                 ({db_url}); connect failed: {e}. Start the agentum data tier."
            )
        });
    let schema = format!("test_wsv203a_{}", Uuid::new_v4().simple());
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
        .expect("run workspace migrations against WS-V2-03 test schema");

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
            .expect("WS-V2-03 test requires reachable ClickHouse + Scylla"),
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

async fn seed_tenant(state: &AppState) -> String {
    let tenant_id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("wsv203-{}", &tenant_id[..8]))
        .execute(&state.pool)
        .await
        .expect("insert tenant");
    tenant_id
}

async fn seed_workspace(state: &AppState, tenant_id: &str) -> Uuid {
    let workspace_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'wsv203@example.com')",
    )
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(format!("ws-{}", workspace_id.simple()))
    .bind(format!("ws-{}", workspace_id.simple()))
    .execute(&state.pool)
    .await
    .expect("insert workspace");
    workspace_id
}

async fn seed_workspace_owner_grant(
    state: &AppState,
    tenant_id: &str,
    operator_email: &str,
    workspace_id: Uuid,
) {
    sqlx::query(
        "INSERT INTO role_grants ( \
            grant_id, tenant_id, grantee_kind, grantee_id, role, \
            scope_kind, scope_id, granted_by_email, granted_at \
         ) \
         VALUES ($1::uuid, $2, 'operator', $3, 'WorkspaceOwner', \
                 'workspace', $4, $3, NOW())",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(operator_email)
    .bind(workspace_id.to_string())
    .execute(&state.pool)
    .await
    .expect("seed WorkspaceOwner role_grant");
}

async fn seed_operator(state: &AppState, tenant_id: &str, email: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO operators ( \
            operator_id, tenant_id, email, password_hash, full_name, role, \
            is_active, created_by, created_at, updated_at \
         ) \
         VALUES ($1, $2, $3, '$2b$10$placeholder', 'WS-V2-03 Test', 'admin', \
                 TRUE, 'test', $4::timestamptz, $4::timestamptz) \
         ON CONFLICT (operator_id) DO NOTHING",
    )
    .bind(format!("usr_test_{}", Uuid::new_v4().simple()))
    .bind(tenant_id)
    .bind(email)
    .bind(now)
    .execute(&state.pool)
    .await
    .expect("seed operator");
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn ws_v2_03_workspace_id_populated_on_access_events() {
    let (base, state, _shutdown) = start_app().await;
    let tenant_id = seed_tenant(&state).await;
    let workspace_id = seed_workspace(&state, &tenant_id).await;

    let caller = "wsv203-owner@example.com";
    let invitee = "wsv203-invitee@example.com";
    seed_operator(&state, &tenant_id, caller).await;
    seed_operator(&state, &tenant_id, invitee).await;
    seed_workspace_owner_grant(&state, &tenant_id, caller, workspace_id).await;

    // POST /workspaces/{ws}/members — invite the second operator.
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{base}/api/v1/workspaces/{workspace_id}/members"))
        .header(
            "X-Agentum-Operator",
            make_operator_header(caller, "owner", &tenant_id),
        )
        .json(&serde_json::json!({
            "operator_email": invitee,
            "role": "WorkspaceViewer",
        }))
        .send()
        .await
        .expect("POST /workspaces/{ws}/members");
    assert_eq!(
        resp.status(),
        201,
        "invite must succeed; body={:?}",
        resp.text().await.ok()
    );

    // Force the FlightRecorder to drain its ring buffer to ClickHouse.
    state.recorder.flush().await;

    // Poll ClickHouse for the `workspace.member.added` StateTransition row.
    let from = chrono::Utc::now() - chrono::Duration::hours(1);
    let to = chrono::Utc::now() + chrono::Duration::hours(1);

    let mut matched: Option<agentum_core::models::audit::AuditEvent> = None;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let rows = state
            .audit_store
            .query(
                Some(&tenant_id),
                None,
                Some("state_transition"),
                &[],
                Some(from),
                Some(to),
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                &std::collections::HashMap::new(),
                200,
                0,
                true,
                None, // decision_source
                None, // turn_id
                None, // agent_user_id
                None, // session_id
                None, // mcp_server_id
                None, // user_tier
            )
            .await
            .expect("query audit_events");
        if let Some(ev) = rows
            .into_iter()
            .find(|e| e.tool == "workspace.member.added")
        {
            matched = Some(ev);
            break;
        }
    }

    let ev = matched.expect(
        "the workspace.member.added StateTransition row must land in ClickHouse within the \
         poll window",
    );
    assert!(
        ev.agent_id.is_empty(),
        "an access-change event must have an empty agent_id; got {:?}",
        ev.agent_id
    );
    assert_eq!(
        ev.workspace_id.as_deref(),
        Some(workspace_id.to_string().as_str()),
        "Fix 1 part A: write_batch must pass the route-supplied workspace_id through to the \
         ClickHouse column for an empty-agent_id administrative event; got {:?}",
        ev.workspace_id
    );
    assert!(
        ev.project_id.is_none(),
        "a workspace-scope event must carry a NULL project_id; got {:?}",
        ev.project_id
    );
}
