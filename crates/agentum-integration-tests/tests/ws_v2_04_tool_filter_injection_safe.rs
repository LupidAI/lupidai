//! WS-V2-04 — injection safety of the `tool` filter.
//!
//! The ClickHouse audit store does NOT parameterize WHERE predicates;
//! `ch_string_safe()` (rejects `'` and `\`) is the injection boundary
//! for every interpolated string filter, including the new `tool`
//! param. A `?tool=' OR 1=1 --` value must be REJECTED (the store
//! returns `AgentumError::AuditQuery`) rather than returning the whole
//! table.
//!
//! Gated on a live Postgres + ClickHouse (+ Scylla) tier. `#[ignore]`
//! so it runs only under `make test-integration` /
//! `cargo test -- --ignored`.

#![cfg(test)]

use std::sync::Arc;

use agentum_api::AppState;
use agentum_core::config::AgentumConfig;
use agentum_core::models::audit::{AuditEvent, AuditEventType};
use agentum_core::AgentumError;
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
    let schema = format!("test_wsv204_inj_{}", Uuid::new_v4().simple());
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

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn ws_v2_04_tool_filter_injection_safe() {
    let state = build_state().await;
    let tenant_id = Uuid::new_v4().to_string();
    let now = chrono::Utc::now();

    // Seed a benign row so a successful injection WOULD have something to
    // leak (the malicious `OR 1=1` would otherwise dump the whole table).
    state
        .audit_store
        .write_batch(&[AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: AuditEventType::StateTransition,
            ts: now,
            tenant_id: tenant_id.clone(),
            tool: "workspace.member.added".to_string(),
            resource: "res".to_string(),
            outcome: "permit".to_string(),
            ..AuditEvent::default()
        }])
        .await
        .expect("write_batch");

    let from = now - chrono::Duration::hours(1);
    let to = now + chrono::Duration::hours(1);
    // Classic breakout attempt — contains a `'` which `ch_string_safe`
    // rejects.
    let malicious = "' OR 1=1 --";

    let single = state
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
            Some(malicious),
            &[],
            None,
            None,
            &std::collections::HashMap::new(),
            200,
            0,
            true,
            None, // decision_source (LOG-R1c facet filter)
            None, // turn_id (LOG-R1c facet filter)
            None, // agent_user_id
            None, // session_id
            None, // mcp_server_id
            None, // user_tier
        )
        .await;
    assert!(
        matches!(single, Err(AgentumError::AuditQuery(_))),
        "malicious `?tool=' OR 1=1 --` must be rejected by ch_string_safe, not interpolated; \
         got {single:?}"
    );

    // The same guard must protect the multi-pattern surface.
    let patterns: Vec<String> = vec![malicious.to_string()];
    let multi = state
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
            None,
            &patterns,
            None,
            None,
            &std::collections::HashMap::new(),
            200,
            0,
            true,
            None, // decision_source (LOG-R1c facet filter)
            None, // turn_id (LOG-R1c facet filter)
            None, // agent_user_id
            None, // session_id
            None, // mcp_server_id
            None, // user_tier
        )
        .await;
    assert!(
        matches!(multi, Err(AgentumError::AuditQuery(_))),
        "malicious tool_patterns entry must be rejected by ch_string_safe; got {multi:?}"
    );

    // And `count` must reject identically (no leak via the total).
    let count = state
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
            Some(malicious),
            &[],
            None,
            None,
            &std::collections::HashMap::new(),
            &[],
            None, // decision_source (LOG-R1c facet filter)
            None, // turn_id (LOG-R1c facet filter)
            None, // agent_user_id
            None, // session_id
            None, // mcp_server_id
            None, // user_tier
        )
        .await;
    assert!(
        matches!(count, Err(AgentumError::AuditQuery(_))),
        "count must reject the malicious tool value too; got {count:?}"
    );
}
