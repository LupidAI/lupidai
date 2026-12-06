//! F-54 — push-principals DAO must not 500 on Postgres.
//!
//! `crates/agentum-api/src/dao/push_principals.rs` binds
//! `tenant_id.to_string()` / `agent_id.to_string()` (text) against the
//! `uuid` `tenant_id` / `agent_id` columns. On Postgres an un-cast
//! `uuid = text` comparison (and a text VALUES bind into a uuid column)
//! raises `42883: operator does not exist: uuid = text`, so both the
//! list (GET) and add (POST) paths 500. The fix casts the binds
//! (`$1::uuid` / `$2::uuid`); this test exercises the real SQL against a
//! migrated Postgres backend and would fail (DB error) without the cast.
//!
//! Gating: `TEST_DATABASE_URL` unset → the test prints a skip line and
//! returns cleanly (mirrors `tests/operator_role_grants.rs`).

use std::env;

use sqlx::any::AnyPoolOptions;
use uuid::Uuid;

use agentum_api::dao::push_principals;

/// Bootstrap an isolated Postgres schema with just migration 136 (the
/// `agent_revisions_push_principals` table). Returns `None` when
/// `TEST_DATABASE_URL` is unset.
async fn bootstrap_pool(label: &str) -> Option<sqlx::AnyPool> {
    let db_url = match env::var("TEST_DATABASE_URL") {
        Ok(v) => v,
        Err(_) => {
            eprintln!("{label} skipped — set TEST_DATABASE_URL to run");
            return None;
        }
    };

    sqlx::any::install_default_drivers();

    let schema = format!("test_f54_{}", Uuid::new_v4().simple());

    let bootstrap = match AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{label} skipped — could not connect to TEST_DATABASE_URL: {e}");
            return None;
        }
    };
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&bootstrap)
        .await
        .expect("create test schema");
    bootstrap.close().await;

    let url_with_schema = if db_url.contains('?') {
        format!("{db_url}&options=-csearch_path%3D{schema}")
    } else {
        format!("{db_url}?options=-csearch_path%3D{schema}")
    };
    let pool = AnyPoolOptions::new()
        .max_connections(4)
        .connect(&url_with_schema)
        .await
        .expect("connect with search_path");

    sqlx::query(include_str!(
        "../../../migrations/136_agent_revisions_push_principals.sql"
    ))
    .execute(&pool)
    .await
    .expect("apply migration 136 (agent_revisions_push_principals)");

    Some(pool)
}

#[tokio::test]
async fn list_and_add_do_not_500_on_postgres() {
    let pool = match bootstrap_pool("list_and_add_do_not_500_on_postgres").await {
        Some(p) => p,
        None => return,
    };

    let tenant_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();

    // GET path — list against an empty table. Without the `$N::uuid` casts
    // this raises `42883: operator does not exist: uuid = text` and 500s.
    let initial = push_principals::list_for_agent(&pool, tenant_id, agent_id)
        .await
        .expect("list_for_agent must not error (uuid=text 42883 regression)");
    assert!(initial.is_empty(), "fresh agent has no push principals");

    // POST path — insert a principal, then read it back.
    let added = push_principals::add(
        &pool,
        tenant_id,
        agent_id,
        "https://token.actions.githubusercontent.com",
        "repo:org/repo:ref:refs/heads/main",
        Some("CI main branch"),
        "tester@example.com",
    )
    .await
    .expect("add must not error (uuid=text 42883 regression)");
    assert_eq!(added.tenant_id, tenant_id);
    assert_eq!(added.agent_id, agent_id);
    assert_eq!(added.oidc_sub_pattern, "repo:org/repo:ref:refs/heads/main");

    let listed = push_principals::list_for_agent(&pool, tenant_id, agent_id)
        .await
        .expect("list_for_agent after add must not error");
    assert_eq!(listed.len(), 1, "the added principal is returned by list");
    assert_eq!(listed[0].agent_id, agent_id);

    pool.close().await;
}
