//! S1-01 — integration tests for `PgAgentSchemaStore`.
//!
//! These tests require a live Postgres reachable via `TEST_DATABASE_URL`
//! (default `postgres://agentum:agentum_secret@localhost:5432/agentum`),
//! the same pattern as `integration.rs`. They are `#[ignore]` so the
//! workspace unit-test run never hits the network — run manually:
//!
//! ```bash
//! cargo test -p agentum-integration-tests \
//!   --test s1_tenant_schema_store -- --ignored
//! ```

use agentum_identity::{AgentSchemaStoreError, NewAgentSchema, PgAgentSchemaStore};
use serde_json::json;
use uuid::Uuid;

/// Per-test schema isolation, copied verbatim from `integration.rs:53-89`.
///
/// INVARIANT: `max_connections=1` is load-bearing. `SET search_path` is a
/// session-level setting; raising the pool size without encoding
/// `search_path` into `PgConnectOptions::options(&[("search_path",
/// schema)])` will spill `_sqlx_migrations` into the `public` schema and
/// break per-test isolation.
async fn setup_db() -> sqlx::AnyPool {
    sqlx::any::install_default_drivers();
    let db_url = std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string());
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .expect("connect to TEST_DATABASE_URL");
    let schema = format!("test_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&pool)
        .await
        .expect("create test schema");
    sqlx::query(&format!("SET search_path TO \"{schema}\", public"))
        .execute(&pool)
        .await
        .expect("set search_path");
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("run workspace migrations against test schema");
    pool
}

fn sample_definition(label: &str) -> serde_json::Value {
    json!({
        "version": 1,
        "dimensions": [
            { "name": "region", "type": "string", "label": label },
        ],
    })
}

#[tokio::test]
#[ignore = "requires live Postgres via TEST_DATABASE_URL"]
async fn insert_then_get_live_returns_none_before_promote() {
    let pool = setup_db().await;
    let store = PgAgentSchemaStore::new(pool);
    let tenant_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();

    store
        .insert(NewAgentSchema {
            tenant_id,
            agent_id,
            version: 1,
            definition: sample_definition("v1"),
            scoping_dimension: Some("region".to_string()),
        })
        .await
        .expect("insert v1");

    let live = store.get_live(tenant_id, agent_id).await.expect("get_live");
    assert!(
        live.is_none(),
        "freshly-inserted row is not live until promote()"
    );

    let v1 = store
        .get_version(tenant_id, agent_id, 1)
        .await
        .expect("get_version")
        .expect("v1 exists");
    assert_eq!(v1.version, 1);
    assert_eq!(v1.scoping_dimension.as_deref(), Some("region"));
    assert!(v1.applied_at.is_none());
    assert!(v1.retired_at.is_none());
    assert!(v1.manifest_revision_id.is_none(), "S1: stays NULL");
}

#[tokio::test]
#[ignore = "requires live Postgres via TEST_DATABASE_URL"]
async fn promote_flips_live_and_retires_previous() {
    let pool = setup_db().await;
    let store = PgAgentSchemaStore::new(pool);
    let tenant_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();

    // v1 inserted + promoted → live.
    store
        .insert(NewAgentSchema {
            tenant_id,
            agent_id,
            version: 1,
            definition: sample_definition("v1"),
            scoping_dimension: Some("region".to_string()),
        })
        .await
        .unwrap();
    store
        .promote(tenant_id, agent_id, 1)
        .await
        .expect("promote v1");

    let live = store
        .get_live(tenant_id, agent_id)
        .await
        .unwrap()
        .expect("v1 live");
    assert_eq!(live.version, 1);
    assert!(live.applied_at.is_some());
    assert!(live.retired_at.is_none());

    // v2 inserted + promoted → v1 retired, v2 live.
    store
        .insert(NewAgentSchema {
            tenant_id,
            agent_id,
            version: 2,
            definition: sample_definition("v2"),
            scoping_dimension: Some("region".to_string()),
        })
        .await
        .unwrap();
    store
        .promote(tenant_id, agent_id, 2)
        .await
        .expect("promote v2");

    let live = store
        .get_live(tenant_id, agent_id)
        .await
        .unwrap()
        .expect("v2 live");
    assert_eq!(live.version, 2);
    assert!(live.applied_at.is_some());
    assert!(live.retired_at.is_none());

    let v1 = store
        .get_version(tenant_id, agent_id, 1)
        .await
        .unwrap()
        .expect("v1 still present");
    assert!(v1.applied_at.is_some(), "v1 was applied before retirement");
    assert!(v1.retired_at.is_some(), "v1 retired when v2 promoted");
}

#[tokio::test]
#[ignore = "requires live Postgres via TEST_DATABASE_URL"]
async fn list_history_returns_rows_desc_by_created_at() {
    let pool = setup_db().await;
    let store = PgAgentSchemaStore::new(pool);
    let tenant_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();

    for v in [1, 2, 3] {
        store
            .insert(NewAgentSchema {
                tenant_id,
                agent_id,
                version: v,
                definition: sample_definition(&format!("v{v}")),
                scoping_dimension: None,
            })
            .await
            .unwrap();
        // Tiny sleep so created_at differs across rows; Postgres NOW() in a
        // tight loop can otherwise collide at microsecond resolution.
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }

    let history = store
        .list_history(tenant_id, agent_id, 10)
        .await
        .expect("list_history");
    assert_eq!(history.len(), 3);
    // Newest first.
    assert_eq!(history[0].version, 3);
    assert_eq!(history[1].version, 2);
    assert_eq!(history[2].version, 1);
}

#[tokio::test]
#[ignore = "requires live Postgres via TEST_DATABASE_URL"]
async fn insert_duplicate_pk_surfaces_db_error() {
    let pool = setup_db().await;
    let store = PgAgentSchemaStore::new(pool);
    let tenant_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();

    store
        .insert(NewAgentSchema {
            tenant_id,
            agent_id,
            version: 1,
            definition: sample_definition("v1"),
            scoping_dimension: None,
        })
        .await
        .unwrap();

    let err = store
        .insert(NewAgentSchema {
            tenant_id,
            agent_id,
            version: 1,
            definition: sample_definition("v1-dup"),
            scoping_dimension: None,
        })
        .await
        .expect_err("duplicate PK must fail");
    assert!(matches!(err, AgentSchemaStoreError::Db(_)));
}

#[tokio::test]
#[ignore = "requires live Postgres via TEST_DATABASE_URL"]
async fn promote_missing_version_returns_not_found() {
    let pool = setup_db().await;
    let store = PgAgentSchemaStore::new(pool);
    let tenant_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();

    let err = store
        .promote(tenant_id, agent_id, 42)
        .await
        .expect_err("missing version must error");
    assert!(matches!(err, AgentSchemaStoreError::NotFound { .. }));
}

#[tokio::test]
#[ignore = "requires live Postgres via TEST_DATABASE_URL"]
async fn promote_already_live_is_noop() {
    let pool = setup_db().await;
    let store = PgAgentSchemaStore::new(pool);
    let tenant_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();

    store
        .insert(NewAgentSchema {
            tenant_id,
            agent_id,
            version: 1,
            definition: sample_definition("v1"),
            scoping_dimension: None,
        })
        .await
        .unwrap();
    store.promote(tenant_id, agent_id, 1).await.unwrap();
    let applied_first = store
        .get_version(tenant_id, agent_id, 1)
        .await
        .unwrap()
        .unwrap()
        .applied_at
        .expect("v1 applied");

    // Second promote of the same version must succeed without changing
    // applied_at and without retiring the row.
    store
        .promote(tenant_id, agent_id, 1)
        .await
        .expect("re-promote is a no-op");
    let row = store
        .get_version(tenant_id, agent_id, 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        row.applied_at.expect("still applied"),
        applied_first,
        "re-promote preserves the original applied_at"
    );
    assert!(row.retired_at.is_none(), "re-promote does not retire");
}
