//! V01a — server-side dimension-filter pushdown integration test.
//!
//! Boots `AppState` against a live Postgres + ClickHouse, seeds an
//! agent schema declaring `account_id` as a materialised dimension
//! BEFORE building AppState (so `ensure_schema` at boot adds the
//! `dim_account_id` ClickHouse column), writes 20 audit events
//! (10 with `dim_account_id=acme`, 10 with `dim_account_id=beta`),
//! then exercises `AuditStore::{query,count}` through the dim filter
//! and asserts:
//!
//! 1. `dim: {"account_id": "acme"}` returns exactly 10 rows.
//! 2. `count` agrees with `query` on the same filter.
//! 3. Empty dim filter returns all 20 — no regression for existing
//!    callers.
//! 4. Unknown dim returns `AgentumError::DimensionNotMaterialized`
//!    (Risk #1 mitigation).
//! 5. 11+ dim entries returns `AgentumError::DimensionLimitExceeded`.
//!
//! Gated `#[ignore]` because it requires live Postgres + ClickHouse +
//! Scylla. Run manually:
//!
//! ```bash
//! TEST_DATABASE_URL=postgres://agentum:agentum_secret@localhost:5432/agentum \
//! CLICKHOUSE_URL=http://agentum:agentum_secret@localhost:8123 \
//! SCYLLA_NODES=127.0.0.1:9042 \
//!   cargo test -p agentum-integration-tests \
//!     --test v01a_dim_filter_pushdown -- --ignored
//! ```

#![cfg(test)]

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use agentum_api::AppState;
use agentum_core::config::AgentumConfig;
use agentum_core::models::audit::{AuditEvent, AuditEventType, DimensionValue};
use agentum_core::AgentumError;
use agentum_identity::{CredentialEncryptor, NewAgentSchema, PgAgentSchemaStore};
use uuid::Uuid;

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
const DEFAULT_PG_URL: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";
const DEFAULT_CH_URL: &str = "http://agentum:agentum_secret@localhost:8123";

/// Connect to Postgres with a per-test isolated schema, run migrations,
/// and return the `AnyPool` ready for both schema seeding and AppState
/// construction.
async fn setup_db() -> (sqlx::AnyPool, String) {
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
                "V01a test requires Postgres at TEST_DATABASE_URL ({db_url}); \
                 connect failed: {e}. Start the agentum data tier."
            )
        });
    let schema = format!("test_v01a_{}", Uuid::new_v4().simple());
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
        .expect("run workspace migrations");
    (pool, url_with_schema)
}

/// Install + promote an `agent_schemas` row declaring `account_id` as a
/// scoping, materialised dimension. Run BEFORE building AppState so
/// `ensure_schema` at boot adds the `dim_account_id` ClickHouse column.
async fn seed_account_id_schema(pool: &sqlx::AnyPool, tenant_id: Uuid, agent_id: Uuid) {
    let definition = serde_json::json!({
        "version": 1,
        "scoping_dimension": "account_id",
        "dimensions": [
            {
                "name": "account_id",
                "source": { "kind": "context" },
                "scoping": true,
                "required": false,
                "clickhouse": {
                    "column": "dim_account_id",
                    "codec": "LowCardinality(String)",
                    "materialized": true
                },
                "pii": "none",
                "when_missing": "null"
            }
        ]
    });
    let store: Arc<PgAgentSchemaStore> = PgAgentSchemaStore::new(pool.clone());
    store
        .insert(NewAgentSchema {
            tenant_id,
            agent_id,
            version: 1,
            definition,
            scoping_dimension: Some("account_id".to_string()),
        })
        .await
        .expect("insert schema row");
    store
        .promote(tenant_id, agent_id, 1)
        .await
        .expect("promote schema to live");
}

async fn build_state(pool: sqlx::AnyPool, url_with_schema: String) -> Arc<AppState> {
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
            .expect("V01a test requires reachable ClickHouse + Scylla"),
    )
}

fn event_with_dim(tenant_id: &str, account: &str, ts: chrono::DateTime<chrono::Utc>) -> AuditEvent {
    let mut dims: BTreeMap<String, DimensionValue> = BTreeMap::new();
    dims.insert(
        "account_id".to_string(),
        DimensionValue::String(account.to_string()),
    );
    AuditEvent {
        event_id: Uuid::new_v4(),
        event_type: AuditEventType::ToolCall,
        ts,
        tenant_id: tenant_id.to_string(),
        tool: "lookup".to_string(),
        resource: "res".to_string(),
        outcome: "permit".to_string(),
        dimensions: dims,
        ..AuditEvent::default()
    }
}

/// Spec § Verification — main scenario.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn v01a_dim_filter_returns_only_matching_rows() {
    let (pool, url) = setup_db().await;
    let tenant_uuid = Uuid::new_v4();
    let tenant_id = tenant_uuid.to_string();
    let agent_uuid = Uuid::new_v4();

    // Schema MUST be seeded before AppState boot so `ensure_schema`
    // adds the `dim_account_id` materialised column.
    seed_account_id_schema(&pool, tenant_uuid, agent_uuid).await;
    let state = build_state(pool, url).await;

    let now = chrono::Utc::now();
    let mut events = Vec::with_capacity(20);
    for i in 0..10 {
        events.push(event_with_dim(
            &tenant_id,
            "acme",
            now - chrono::Duration::seconds(i),
        ));
    }
    for i in 0..10 {
        events.push(event_with_dim(
            &tenant_id,
            "beta",
            now - chrono::Duration::seconds(i + 10),
        ));
    }
    state
        .audit_store
        .write_batch(&events)
        .await
        .expect("write_batch");

    let from = now - chrono::Duration::hours(1);
    let to = now + chrono::Duration::hours(1);

    let mut acme_dim = HashMap::new();
    acme_dim.insert("account_id".to_string(), "acme".to_string());

    // Poll briefly for ClickHouse insert visibility.
    let mut acme_rows = Vec::new();
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        acme_rows = state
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
                &[],
                None,
                None,
                &acme_dim,
                100,
                0,
                false,
                None, // decision_source
                None, // turn_id
                None, // agent_user_id
                None, // session_id
                None, // mcp_server_id
                None, // user_tier
            )
            .await
            .expect("query with dim filter");
        if acme_rows.len() >= 10 {
            break;
        }
    }
    assert_eq!(
        acme_rows.len(),
        10,
        "dim filter must narrow to exactly the 10 acme rows; got {}",
        acme_rows.len()
    );

    // count() must agree with query() (pagination math).
    let acme_total = state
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
            None,
            &[],
            None,
            None,
            &acme_dim,
            &[],
            None, // decision_source
            None, // turn_id
            None, // agent_user_id
            None, // session_id
            None, // mcp_server_id
            None, // user_tier
        )
        .await
        .expect("count with dim filter");
    assert_eq!(acme_total, 10, "count must reflect the dim narrowing");

    // Empty dim → all 20 (no regression).
    let all_rows = state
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
            &[],
            None,
            None,
            &HashMap::new(),
            100,
            0,
            false,
            None, // decision_source
            None, // turn_id
            None, // agent_user_id
            None, // session_id
            None, // mcp_server_id
            None, // user_tier
        )
        .await
        .expect("query without dim filter");
    assert_eq!(
        all_rows.len(),
        20,
        "empty dim filter must return all 20 rows (no regression)"
    );
}

/// Risk #1 — referenced dimension column not materialised: store
/// surfaces `DimensionNotMaterialized` rather than silently returning
/// zero rows.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn v01a_unknown_dim_returns_not_materialized() {
    let (pool, url) = setup_db().await;
    // No schema seeded — so no `dim_<x>` column exists.
    let state = build_state(pool, url).await;
    let tenant_id = Uuid::new_v4().to_string();

    let mut bogus = HashMap::new();
    bogus.insert("bogus_dim".to_string(), "x".to_string());
    let res = state
        .audit_store
        .query(
            Some(&tenant_id),
            None,
            None,
            &[],
            None,
            None,
            None,
            None,
            None,
            None,
            &[],
            None,
            None,
            &bogus,
            10,
            0,
            false,
            None, // decision_source
            None, // turn_id
            None, // agent_user_id
            None, // session_id
            None, // mcp_server_id
            None, // user_tier
        )
        .await;
    match res {
        Err(AgentumError::DimensionNotMaterialized { dim_name }) => {
            assert_eq!(dim_name, "bogus_dim");
        }
        other => panic!("expected DimensionNotMaterialized for un-seeded dim; got {other:?}"),
    }
}

/// Per-request dim cap — 11 entries must surface
/// `DimensionLimitExceeded` rather than build a giant WHERE clause.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn v01a_too_many_dims_returns_limit_exceeded() {
    let (pool, url) = setup_db().await;
    let state = build_state(pool, url).await;
    let tenant_id = Uuid::new_v4().to_string();

    let mut over = HashMap::new();
    for i in 0..11 {
        over.insert(format!("k_{i}"), format!("v_{i}"));
    }
    let res = state
        .audit_store
        .query(
            Some(&tenant_id),
            None,
            None,
            &[],
            None,
            None,
            None,
            None,
            None,
            None,
            &[],
            None,
            None,
            &over,
            10,
            0,
            false,
            None, // decision_source
            None, // turn_id
            None, // agent_user_id
            None, // session_id
            None, // mcp_server_id
            None, // user_tier
        )
        .await;
    match res {
        Err(AgentumError::DimensionLimitExceeded { limit, got }) => {
            assert_eq!(limit, 10);
            assert_eq!(got, 11);
        }
        other => panic!("expected DimensionLimitExceeded, got {other:?}"),
    }
}
