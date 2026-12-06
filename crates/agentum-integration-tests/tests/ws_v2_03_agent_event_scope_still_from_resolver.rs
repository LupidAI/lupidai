//! WS-V2-03 (Fix 1 part A — forgery-guard regression test).
//!
//! Proves the agent-event branch of the `write_batch` scope carve-out is
//! UNCHANGED: when an `AuditEvent` carries a NON-empty `agent_id`, the
//! ClickHouse row's `workspace_id` / `project_id` come from the
//! server-side `AgentResolver` (a lookup against Postgres), NOT from any
//! caller-supplied struct field. An agent cannot forge its own scope.
//!
//! The test seeds a workspace + project + agent in Postgres, then writes
//! an agent event whose struct `workspace_id` is a DIFFERENT, bogus UUID.
//! After `write_batch`, the persisted row must carry the agent's REAL
//! (resolver-derived) workspace_id, not the bogus one.
//!
//! Gated on a live Postgres + ClickHouse (+ Scylla) tier. `#[ignore]` so
//! it runs only under `make test-integration` / `cargo test -- --ignored`.

#![cfg(test)]

use std::sync::Arc;
use std::time::Duration;

use agentum_api::AppState;
use agentum_core::config::AgentumConfig;
use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_identity::CredentialEncryptor;
use uuid::Uuid;

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
const DEFAULT_PG_URL: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";
const DEFAULT_CH_URL: &str = "http://agentum:agentum_secret@localhost:8123";

async fn build_state() -> Arc<AppState> {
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
    let schema = format!("test_wsv203b_{}", Uuid::new_v4().simple());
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

    Arc::new(
        AppState::from_config(&cfg, pool)
            .await
            .expect("WS-V2-03 test requires reachable ClickHouse + Scylla"),
    )
}

async fn seed_tenant(state: &AppState) -> String {
    let tenant_id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("wsv203b-{}", &tenant_id[..8]))
        .execute(&state.pool)
        .await
        .expect("insert tenant");
    tenant_id
}

/// Seed a workspace + project + agent attached to the project. Returns
/// `(real_workspace_id, project_id, agent_id_text)`.
async fn seed_workspace_project_agent(state: &AppState, tenant_id: &str) -> (Uuid, Uuid, String) {
    let workspace_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    // The `query` read-path validates `agent_id` as a UUID before
    // interpolation, so use a UUID-shaped agent id here.
    let agent_id = Uuid::new_v4().to_string();

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'wsv203b@example.com')",
    )
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(format!("ws-{}", workspace_id.simple()))
    .bind(format!("ws-{}", workspace_id.simple()))
    .execute(&state.pool)
    .await
    .expect("insert workspace");

    // WS-V2-01 — `projects.agent_id` is NOT NULL (mig 132) and is TEXT with
    // no FK (only `uq_projects_agent`), so the project can carry the agent's
    // TEXT id before the agents row exists. The agents row is inserted after
    // (its `project_id` FK requires the project to exist first).
    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                                agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, 'wsv203b@example.com')",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(format!("proj-{}", project_id.simple()))
    .bind(format!("proj-{}", project_id.simple()))
    .bind(&agent_id)
    .execute(&state.pool)
    .await
    .expect("insert project");

    sqlx::query(
        "INSERT INTO agents \
           (agent_id, tenant_id, name, owner_email, public_key_pem, private_key_enc, project_id) \
         VALUES ($1, $2, $3, $4, \
                 '-----BEGIN PUBLIC KEY-----\nwsv203b-test\n-----END PUBLIC KEY-----', '', $5::uuid)",
    )
    .bind(&agent_id)
    .bind(tenant_id)
    .bind(format!("agent-{}", &agent_id[..8]))
    .bind("wsv203b@example.com")
    .bind(project_id.to_string())
    .execute(&state.pool)
    .await
    .expect("insert agent");

    (workspace_id, project_id, agent_id)
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn ws_v2_03_agent_event_scope_still_from_resolver() {
    let state = build_state().await;
    let tenant_id = seed_tenant(&state).await;
    let (real_workspace_id, real_project_id, agent_id) =
        seed_workspace_project_agent(&state, &tenant_id).await;

    // A bogus scope the (hypothetical) attacker stuffs into the struct.
    let bogus_workspace_id = Uuid::new_v4();
    let bogus_project_id = Uuid::new_v4();
    assert_ne!(bogus_workspace_id, real_workspace_id);
    assert_ne!(bogus_project_id, real_project_id);

    let now = chrono::Utc::now();
    let event = AuditEvent {
        event_id: Uuid::new_v4(),
        event_type: AuditEventType::PolicyAllow,
        ts: now,
        tenant_id: tenant_id.clone(),
        agent_id: agent_id.clone(),
        tool: "agent.forgery.probe".to_string(),
        resource: "probe".to_string(),
        outcome: "permit".to_string(),
        // Forged scope — must be IGNORED in favour of the resolver.
        workspace_id: Some(bogus_workspace_id.to_string()),
        project_id: Some(bogus_project_id.to_string()),
        ..AuditEvent::default()
    };

    state
        .audit_store
        .write_batch(&[event])
        .await
        .expect("write_batch agent event");

    // Read the row back (filter by the agent_id, which is the resolver key).
    let from = now - chrono::Duration::hours(1);
    let to = now + chrono::Duration::hours(1);

    let mut matched: Option<AuditEvent> = None;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let rows = state
            .audit_store
            .query(
                Some(&tenant_id),
                Some(&agent_id),
                None,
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
        if let Some(ev) = rows.into_iter().find(|e| e.tool == "agent.forgery.probe") {
            matched = Some(ev);
            break;
        }
    }

    let ev = matched.expect("the agent event must land in ClickHouse within the poll window");
    assert_eq!(
        ev.workspace_id.as_deref(),
        Some(real_workspace_id.to_string().as_str()),
        "forgery guard: an agent event's workspace_id must come from the AgentResolver \
         ({real_workspace_id}), NOT the forged struct field ({bogus_workspace_id}); got {:?}",
        ev.workspace_id
    );
    assert_eq!(
        ev.project_id.as_deref(),
        Some(real_project_id.to_string().as_str()),
        "forgery guard: an agent event's project_id must come from the AgentResolver \
         ({real_project_id}), NOT the forged struct field ({bogus_project_id}); got {:?}",
        ev.project_id
    );
    assert_ne!(
        ev.workspace_id.as_deref(),
        Some(bogus_workspace_id.to_string().as_str()),
        "the forged workspace_id must never be persisted"
    );
}
