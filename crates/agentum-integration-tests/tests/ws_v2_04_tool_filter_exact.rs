//! WS-V2-04 — `tool` exact-match filter on the audit-list query.
//!
//! Proves the single-value `tool` filter added to
//! `AuditStore::{query,count}` performs an exact `tool = '<value>'`
//! match (no `%` → no `LIKE`). The handler threads `?tool=` straight
//! into this same store argument, so exercising the store directly
//! validates the wire-level behaviour without the HMAC harness.
//!
//! Gated on a live Postgres + ClickHouse (+ Scylla) tier. `#[ignore]`
//! so it runs only under `make test-integration` /
//! `cargo test -- --ignored`.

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
                "WS-V2-04 test requires Postgres at TEST_DATABASE_URL/AGENTUM_PG_TEST_URL \
                 ({db_url}); connect failed: {e}. Start the agentum data tier."
            )
        });
    let schema = format!("test_wsv204_exact_{}", Uuid::new_v4().simple());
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
        .expect("run workspace migrations against WS-V2-04 test schema");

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
            .expect("WS-V2-04 test requires reachable ClickHouse + Scylla"),
    )
}

/// Tenant-scoped event (empty `agent_id`) so caller-supplied scope is
/// preserved and the `tool` value is stored verbatim — no resolver
/// carve-out.
fn tenant_event(tenant_id: &str, tool: &str, ts: chrono::DateTime<chrono::Utc>) -> AuditEvent {
    AuditEvent {
        event_id: Uuid::new_v4(),
        event_type: AuditEventType::StateTransition,
        ts,
        tenant_id: tenant_id.to_string(),
        tool: tool.to_string(),
        resource: "res".to_string(),
        outcome: "permit".to_string(),
        ..AuditEvent::default()
    }
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn ws_v2_04_tool_filter_exact() {
    let state = build_state().await;
    let tenant_id = Uuid::new_v4().to_string();
    let now = chrono::Utc::now();

    state
        .audit_store
        .write_batch(&[
            tenant_event(&tenant_id, "workspace.member.added", now),
            tenant_event(
                &tenant_id,
                "workspace.member.removed",
                now - chrono::Duration::seconds(1),
            ),
        ])
        .await
        .expect("write_batch");

    let from = now - chrono::Duration::hours(1);
    let to = now + chrono::Duration::hours(1);

    let mut rows = Vec::new();
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        rows = state
            .audit_store
            .query(
                Some(&tenant_id),
                None,
                None,
                &[],
                Some(from),
                Some(to),
                None,
                None,
                None,
                // WS-V2-04 — exact match: no `%`, so the store uses `tool = '...'`.
                Some("workspace.member.added"),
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
        if !rows.is_empty() {
            break;
        }
    }

    assert_eq!(
        rows.len(),
        1,
        "exact `?tool=workspace.member.added` must match exactly the one row; got {rows:?}"
    );
    assert_eq!(rows[0].tool, "workspace.member.added");

    // `count` must agree with `query` (pagination math).
    let total = state
        .audit_store
        .count(
            Some(&tenant_id),
            None,
            None,
            &[],
            Some(from),
            Some(to),
            None,
            None,
            None,
            Some("workspace.member.added"),
            &[],
            None,
            None,
            &std::collections::HashMap::new(),
            &[],
            None, // decision_source
            None, // turn_id
            None, // agent_user_id
            None, // session_id
            None, // mcp_server_id
            None, // user_tier
        )
        .await
        .expect("count audit_events");
    assert_eq!(total, 1, "count must reflect the exact-match narrowing");
}
