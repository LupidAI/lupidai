//! S1-02 — integration tests for `PgScopeIndexStore`.
//!
//! These tests require a live Postgres reachable via `TEST_DATABASE_URL`
//! (default `postgres://agentum:agentum_secret@localhost:5432/agentum`),
//! the same pattern as `integration.rs` and `s1_tenant_schema_store.rs`.
//! They are `#[ignore]` so the workspace unit-test run never hits the
//! network — run manually:
//!
//! ```bash
//! cargo test -p agentum-integration-tests \
//!   --test s1_scope_index_store -- --ignored
//! ```

use agentum_identity::{PgScopeIndexStore, UpsertScope};
use chrono::{Duration, Utc};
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

#[tokio::test]
#[ignore = "requires live Postgres via TEST_DATABASE_URL"]
async fn upsert_then_list_returns_inserted_row() {
    let pool = setup_db().await;
    let store = PgScopeIndexStore::new(pool);
    let tenant = Uuid::new_v4();
    let agent = Uuid::new_v4();
    let now = Utc::now();

    let touched = store
        .upsert_batch(vec![UpsertScope {
            tenant_id: tenant,
            agent_id: agent,
            scope_dimension: "account_id".into(),
            scope_value: "acme".into(),
            last_seen_at: now,
            event_count_delta: 1,
        }])
        .await
        .expect("upsert_batch");
    assert_eq!(touched, 1);

    let rows = store
        .list(tenant, "account_id", None, 10, None)
        .await
        .expect("list");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].scope_value, "acme");
    assert_eq!(rows[0].event_count, 1);
    assert!(rows[0].archived_at.is_none());
}

#[tokio::test]
#[ignore = "requires live Postgres via TEST_DATABASE_URL"]
async fn upsert_same_key_accumulates_event_count() {
    let pool = setup_db().await;
    let store = PgScopeIndexStore::new(pool);
    let tenant = Uuid::new_v4();
    let agent = Uuid::new_v4();
    let t0 = Utc::now();
    let t1 = t0 + Duration::seconds(60);

    let row = UpsertScope {
        tenant_id: tenant,
        agent_id: agent,
        scope_dimension: "account_id".into(),
        scope_value: "acme".into(),
        last_seen_at: t0,
        event_count_delta: 3,
    };
    store.upsert_batch(vec![row.clone()]).await.unwrap();
    store
        .upsert_batch(vec![UpsertScope {
            last_seen_at: t1,
            event_count_delta: 5,
            ..row
        }])
        .await
        .unwrap();

    let rows = store
        .list(tenant, "account_id", None, 10, None)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "same key must not insert a duplicate row");
    assert_eq!(rows[0].event_count, 8, "event_count accumulates");
    // last_seen_at overwrites — within a couple of seconds is enough
    // given Postgres TIMESTAMPTZ microsecond rounding.
    let drift = (rows[0].last_seen_at - t1).num_seconds().abs();
    assert!(drift < 2, "last_seen_at overwrote (drift {drift}s)");
}

#[tokio::test]
#[ignore = "requires live Postgres via TEST_DATABASE_URL"]
async fn archive_excludes_row_from_list_and_is_idempotent() {
    let pool = setup_db().await;
    let store = PgScopeIndexStore::new(pool);
    let tenant = Uuid::new_v4();
    let agent = Uuid::new_v4();
    let now = Utc::now();

    store
        .upsert_batch(vec![UpsertScope {
            tenant_id: tenant,
            agent_id: agent,
            scope_dimension: "account_id".into(),
            scope_value: "acme".into(),
            last_seen_at: now,
            event_count_delta: 1,
        }])
        .await
        .unwrap();

    store.archive(tenant, "account_id", "acme").await.unwrap();
    let rows = store
        .list(tenant, "account_id", None, 10, None)
        .await
        .unwrap();
    assert!(rows.is_empty(), "archived rows excluded from list");

    // Idempotent — second archive on an already-archived row is a no-op
    // (the partial UPDATE `WHERE archived_at IS NULL` short-circuits).
    store
        .archive(tenant, "account_id", "acme")
        .await
        .expect("second archive is a no-op");
}

#[tokio::test]
#[ignore = "requires live Postgres via TEST_DATABASE_URL"]
async fn set_metadata_round_trips_through_list() {
    let pool = setup_db().await;
    let store = PgScopeIndexStore::new(pool);
    let tenant = Uuid::new_v4();
    let agent = Uuid::new_v4();
    let now = Utc::now();

    store
        .upsert_batch(vec![UpsertScope {
            tenant_id: tenant,
            agent_id: agent,
            scope_dimension: "account_id".into(),
            scope_value: "acme".into(),
            last_seen_at: now,
            event_count_delta: 1,
        }])
        .await
        .unwrap();

    let meta = json!({ "display_name": "Acme Corp", "owner_email": "ops@acme.test" });
    store
        .set_metadata(tenant, "account_id", "acme", meta.clone())
        .await
        .unwrap();

    let rows = store
        .list(tenant, "account_id", None, 10, None)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].metadata, meta);
}

#[tokio::test]
#[ignore = "requires live Postgres via TEST_DATABASE_URL"]
async fn merge_metadata_overwrites_present_keys() {
    // S1-10 — overwrite semantics. Top-level key in the patch replaces
    // the existing same-key value; `||` is shallow / right-hand wins.
    let pool = setup_db().await;
    let store = PgScopeIndexStore::new(pool);
    let tenant = Uuid::new_v4();
    let agent = Uuid::new_v4();
    let now = Utc::now();

    store
        .upsert_batch(vec![UpsertScope {
            tenant_id: tenant,
            agent_id: agent,
            scope_dimension: "account_id".into(),
            scope_value: "acme".into(),
            last_seen_at: now,
            event_count_delta: 1,
        }])
        .await
        .unwrap();

    store
        .set_metadata(
            tenant,
            "account_id",
            "acme",
            json!({ "display_name": "Acme Old" }),
        )
        .await
        .unwrap();

    store
        .merge_metadata(
            tenant,
            "account_id",
            "acme",
            json!({ "display_name": "Acme New" }),
        )
        .await
        .unwrap();

    let rows = store
        .list(tenant, "account_id", None, 10, None)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].metadata, json!({ "display_name": "Acme New" }));
}

#[tokio::test]
#[ignore = "requires live Postgres via TEST_DATABASE_URL"]
async fn merge_metadata_preserves_omitted_keys() {
    // S1-10 — preservation semantics. Keys absent from the patch survive
    // unchanged. This is the headline difference between `merge_metadata`
    // (Postgres `||`) and `set_metadata` (full replace).
    let pool = setup_db().await;
    let store = PgScopeIndexStore::new(pool);
    let tenant = Uuid::new_v4();
    let agent = Uuid::new_v4();
    let now = Utc::now();

    store
        .upsert_batch(vec![UpsertScope {
            tenant_id: tenant,
            agent_id: agent,
            scope_dimension: "account_id".into(),
            scope_value: "acme".into(),
            last_seen_at: now,
            event_count_delta: 1,
        }])
        .await
        .unwrap();

    store
        .set_metadata(
            tenant,
            "account_id",
            "acme",
            json!({ "display_name": "Acme Corp", "owner_email": "ops@acme.test" }),
        )
        .await
        .unwrap();

    // Patch only `owner_email`; `display_name` must survive.
    store
        .merge_metadata(
            tenant,
            "account_id",
            "acme",
            json!({ "owner_email": "sec@acme.test" }),
        )
        .await
        .unwrap();

    let rows = store
        .list(tenant, "account_id", None, 10, None)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].metadata,
        json!({ "display_name": "Acme Corp", "owner_email": "sec@acme.test" })
    );
}

#[tokio::test]
#[ignore = "requires live Postgres via TEST_DATABASE_URL"]
async fn merge_metadata_inserts_when_row_absent() {
    // S1-10 — insert-on-absent. Customer attaches metadata to a known-good
    // scope before the populator has observed any events for it. Mirrors
    // the `set_metadata` insert path so callers don't need to seed first.
    let pool = setup_db().await;
    let store = PgScopeIndexStore::new(pool);
    let tenant = Uuid::new_v4();
    // No upsert_batch call here — metadata is keyed per-(tenant, dim, value);
    // the per-agent storage column is filled in by the DAO with the nil UUID
    // placeholder when no agent has observed events yet.

    // No upsert_batch call first — the row does not exist yet.
    store
        .merge_metadata(
            tenant,
            "account_id",
            "fresh-acct",
            json!({ "display_name": "Fresh" }),
        )
        .await
        .unwrap();

    let rows = store
        .list(tenant, "account_id", None, 10, None)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "merge_metadata must insert when row absent");
    assert_eq!(rows[0].scope_value, "fresh-acct");
    assert_eq!(rows[0].metadata, json!({ "display_name": "Fresh" }));
    assert_eq!(rows[0].event_count, 0);
}

#[tokio::test]
#[ignore = "requires live Postgres via TEST_DATABASE_URL"]
async fn list_search_is_case_insensitive_prefix() {
    let pool = setup_db().await;
    let store = PgScopeIndexStore::new(pool);
    let tenant = Uuid::new_v4();
    let agent = Uuid::new_v4();
    let now = Utc::now();

    let mut batch = Vec::new();
    for v in ["acme", "Acme-EU", "globex", "ACME-US"] {
        batch.push(UpsertScope {
            tenant_id: tenant,
            agent_id: agent,
            scope_dimension: "account_id".into(),
            scope_value: v.into(),
            last_seen_at: now,
            event_count_delta: 1,
        });
    }
    store.upsert_batch(batch).await.unwrap();

    let rows = store
        .list(tenant, "account_id", Some("acm"), 10, None)
        .await
        .unwrap();
    let mut values: Vec<&str> = rows.iter().map(|r| r.scope_value.as_str()).collect();
    values.sort();
    assert_eq!(values, vec!["ACME-US", "Acme-EU", "acme"]);
}

#[tokio::test]
#[ignore = "requires live Postgres via TEST_DATABASE_URL"]
async fn keyset_pagination_walks_without_overlap() {
    let pool = setup_db().await;
    let store = PgScopeIndexStore::new(pool);
    let tenant = Uuid::new_v4();
    let agent = Uuid::new_v4();
    let base = Utc::now();

    // 5 rows with staggered last_seen_at; newest is index 4.
    let mut batch = Vec::new();
    for i in 0..5 {
        batch.push(UpsertScope {
            tenant_id: tenant,
            agent_id: agent,
            scope_dimension: "account_id".into(),
            scope_value: format!("acct-{i}"),
            last_seen_at: base + Duration::seconds(i),
            event_count_delta: 1,
        });
    }
    store.upsert_batch(batch).await.unwrap();

    let page1 = store
        .list(tenant, "account_id", None, 2, None)
        .await
        .unwrap();
    assert_eq!(page1.len(), 2);
    let cursor = (page1[1].scope_value.clone(), page1[1].last_seen_at);
    let page2 = store
        .list(tenant, "account_id", None, 2, Some(cursor))
        .await
        .unwrap();
    assert_eq!(page2.len(), 2);

    // No overlap between page 1 and page 2.
    let p1_keys: Vec<&str> = page1.iter().map(|r| r.scope_value.as_str()).collect();
    for r in &page2 {
        assert!(
            !p1_keys.contains(&r.scope_value.as_str()),
            "page 2 row {:?} appeared in page 1",
            r.scope_value
        );
    }

    // Newest-first ordering: page 1 starts at acct-4.
    assert_eq!(page1[0].scope_value, "acct-4");
}

#[tokio::test]
#[ignore = "requires live Postgres via TEST_DATABASE_URL"]
async fn keyset_pagination_handles_tied_last_seen_at() {
    // Regression test for the row-constructor pagination bug caught in
    // the S1-02 policy review. All rows share `last_seen_at`, so the
    // tie-break must walk `scope_value ASC` without overlap or omission.
    let pool = setup_db().await;
    let store = PgScopeIndexStore::new(pool);
    let tenant = Uuid::new_v4();
    let agent = Uuid::new_v4();
    let tied = Utc::now();

    let mut batch = Vec::new();
    for i in 0..5 {
        batch.push(UpsertScope {
            tenant_id: tenant,
            agent_id: agent,
            scope_dimension: "account_id".into(),
            scope_value: format!("acct-{i}"),
            last_seen_at: tied,
            event_count_delta: 1,
        });
    }
    store.upsert_batch(batch).await.unwrap();

    let page1 = store
        .list(tenant, "account_id", None, 2, None)
        .await
        .unwrap();
    assert_eq!(page1.len(), 2);

    let cursor = (page1[1].scope_value.clone(), page1[1].last_seen_at);
    let page2 = store
        .list(tenant, "account_id", None, 2, Some(cursor))
        .await
        .unwrap();
    assert_eq!(page2.len(), 2);

    let cursor = (page2[1].scope_value.clone(), page2[1].last_seen_at);
    let page3 = store
        .list(tenant, "account_id", None, 2, Some(cursor))
        .await
        .unwrap();
    assert_eq!(page3.len(), 1);

    let mut seen: Vec<String> = Vec::new();
    for r in page1.iter().chain(page2.iter()).chain(page3.iter()) {
        assert!(
            !seen.contains(&r.scope_value),
            "row {:?} appeared on multiple pages",
            r.scope_value
        );
        seen.push(r.scope_value.clone());
    }
    assert_eq!(seen.len(), 5, "expected all 5 rows across the pages");
    // Within tied last_seen_at the tie-break is scope_value ASC, so the
    // walk order is acct-0, acct-1, ..., acct-4.
    let expected: Vec<String> = (0..5).map(|i| format!("acct-{i}")).collect();
    assert_eq!(seen, expected);
}
