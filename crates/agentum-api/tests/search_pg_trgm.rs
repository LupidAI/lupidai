//! D2+D3+D4 (2026-06-05 audit+alert iteration) — pg_trgm fuzzy search
//! plus the two new search kinds (`device`, `alert_rule`).
//!
//! Pins:
//! - The day-one usability bug — searching `"prod"` returns
//!   `"my-prod-workspace"`. The previous prefix-LIKE matcher (bind =
//!   `"prod%"`) returned zero rows for the substring case.
//! - The new `query_devices` / `query_alert_rules` slices return rows
//!   filtered by tenant, ranked by `pg_trgm` similarity. Mirror of the
//!   integration-test pattern used by `tests/alerts_incident_grouping.rs`.
//!
//! Gating: `TEST_DATABASE_URL` unset → skip cleanly (same posture as the
//! sibling integration test). The test bootstraps a fresh search-path
//! schema, replays only the minimal DDL the slice functions touch, and
//! calls the three slice functions directly via `routes::search::*`.

use std::env;

use sqlx::any::AnyPoolOptions;
use uuid::Uuid;

use agentum_api::routes::search::{query_alert_rules, query_devices, query_workspaces};

/// Bootstrap an isolated Postgres schema for one test. Returns `None`
/// when `TEST_DATABASE_URL` is unset (matches
/// `tests/alerts_incident_grouping.rs::bootstrap_pool` behaviour).
async fn bootstrap_pool(label: &str) -> Option<sqlx::AnyPool> {
    let db_url = match env::var("TEST_DATABASE_URL") {
        Ok(v) => v,
        Err(_) => {
            eprintln!("{label} skipped — set TEST_DATABASE_URL to run");
            return None;
        }
    };

    sqlx::any::install_default_drivers();

    let schema = format!("test_d234_search_{}", Uuid::new_v4().simple());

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

    // The slice queries depend on `pg_trgm`'s `<%` (word-similarity)
    // operator and the `word_similarity()` SQL function. CREATE
    // EXTENSION is install-wide and not per-schema (the operator/
    // functions are then resolved through search_path); idempotent via
    // IF NOT EXISTS so it's safe to fire from every test bootstrap.
    sqlx::query("CREATE EXTENSION IF NOT EXISTS pg_trgm")
        .execute(&bootstrap)
        .await
        .expect("install pg_trgm");

    bootstrap.close().await;

    // Append `public` so the `pg_trgm` operator (`<%`) and
    // `word_similarity()` function — created in `public` by `CREATE
    // EXTENSION` — remain resolvable from queries running under the test
    // schema. Without this, the slice SQL hits 42883 ("operator does not
    // exist: text <% text").
    let url_with_schema = if db_url.contains('?') {
        format!("{db_url}&options=-csearch_path%3D{schema},public")
    } else {
        format!("{db_url}?options=-csearch_path%3D{schema},public")
    };
    let pool = AnyPoolOptions::new()
        .max_connections(2)
        .connect(&url_with_schema)
        .await
        .expect("connect with search_path");

    // Minimal DDL — only the columns the slice queries read. Avoids
    // replaying every workspace/project/agent migration just to validate
    // the WHERE-clause rewrite. The slice functions cast UUIDs to text
    // (AnyPool can't decode UUID natively) so we mirror that — UUID
    // columns are fine here, the casts happen inside the slice.
    sqlx::query(
        r#"
        CREATE TABLE workspaces (
            workspace_id              UUID PRIMARY KEY,
            tenant_id                 TEXT NOT NULL,
            name                      TEXT NOT NULL,
            slug                      TEXT NOT NULL,
            cascade_tenant_admins     BOOLEAN NOT NULL DEFAULT FALSE,
            deleted_at                TIMESTAMPTZ NULL
        )
        "#,
    )
    .execute(&pool)
    .await
    .expect("create minimal workspaces table");

    sqlx::query(
        r#"
        CREATE TABLE projects (
            project_id      UUID PRIMARY KEY,
            tenant_id       TEXT NOT NULL,
            workspace_id    UUID NOT NULL,
            name            TEXT NOT NULL,
            slug            TEXT NOT NULL,
            archetype       TEXT NOT NULL DEFAULT 'sdk',
            agent_id        TEXT NULL,
            deleted_at      TIMESTAMPTZ NULL
        )
        "#,
    )
    .execute(&pool)
    .await
    .expect("create minimal projects table");

    sqlx::query(
        r#"
        CREATE TABLE agents (
            agent_id     TEXT PRIMARY KEY,
            tenant_id    TEXT NOT NULL,
            name         TEXT NOT NULL,
            project_id   UUID NULL,
            device_id    TEXT NULL
        )
        "#,
    )
    .execute(&pool)
    .await
    .expect("create minimal agents table");

    sqlx::query(
        r#"
        CREATE TABLE devices (
            device_id           TEXT PRIMARY KEY,
            tenant_id           TEXT NOT NULL,
            machine_hostname    TEXT NOT NULL
        )
        "#,
    )
    .execute(&pool)
    .await
    .expect("create minimal devices table");

    sqlx::query(
        r#"
        CREATE TABLE alert_rules (
            rule_id        TEXT PRIMARY KEY,
            tenant_id      TEXT NOT NULL,
            name           TEXT NOT NULL,
            workspace_id   UUID NULL,
            project_id     UUID NULL
        )
        "#,
    )
    .execute(&pool)
    .await
    .expect("create minimal alert_rules table");

    Some(pool)
}

/// D3 — the day-one usability bug. Searching `"prod"` must return
/// `"my-prod-workspace"` (substring match), and must NOT return
/// `"staging"`. The old `LIKE q_prefix` matcher returned zero rows for
/// substring queries.
#[tokio::test]
async fn prod_matches_my_prod_workspace() {
    let Some(pool) = bootstrap_pool("prod_matches_my_prod_workspace").await else {
        return;
    };

    let tenant = Uuid::new_v4().to_string();
    let prod_id = Uuid::new_v4();
    let staging_id = Uuid::new_v4();

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug) \
         VALUES ($1::uuid, $2, $3, $4)",
    )
    .bind(prod_id.to_string())
    .bind(&tenant)
    .bind("my-prod-workspace")
    .bind("my-prod-workspace")
    .execute(&pool)
    .await
    .expect("seed prod workspace");

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug) \
         VALUES ($1::uuid, $2, $3, $4)",
    )
    .bind(staging_id.to_string())
    .bind(&tenant)
    .bind("staging")
    .bind("staging")
    .execute(&pool)
    .await
    .expect("seed staging workspace");

    let hits = query_workspaces(&pool, &tenant, "prod", 10)
        .await
        .expect("query_workspaces ok");

    let names: Vec<String> = hits.iter().map(|h| h.name.clone()).collect();
    assert!(
        names.iter().any(|n| n == "my-prod-workspace"),
        "expected my-prod-workspace in hits, got {names:?}",
    );
    assert!(
        !names.iter().any(|n| n == "staging"),
        "staging must NOT appear when searching 'prod', got {names:?}",
    );
}

/// D4 — devices + alert_rules surface in their respective slices for a
/// tenant-scoped query. Pins the kind dispatch + tenant filter + the
/// new GIN-indexed pg_trgm WHERE clauses for both new slices.
#[tokio::test]
async fn devices_and_alert_rules_show_up_in_search() {
    let Some(pool) = bootstrap_pool("devices_and_alert_rules_show_up_in_search").await else {
        return;
    };

    let tenant = Uuid::new_v4().to_string();

    sqlx::query(
        "INSERT INTO devices (device_id, tenant_id, machine_hostname) \
         VALUES ($1, $2, $3)",
    )
    .bind("dev-1")
    .bind(&tenant)
    .bind("prod-host-01")
    .execute(&pool)
    .await
    .expect("seed device");

    // A device in another tenant — must NOT appear.
    sqlx::query(
        "INSERT INTO devices (device_id, tenant_id, machine_hostname) \
         VALUES ($1, $2, $3)",
    )
    .bind("dev-other-tenant")
    .bind("00000000-0000-0000-0000-000000000099")
    .bind("prod-host-99")
    .execute(&pool)
    .await
    .expect("seed cross-tenant device");

    let dev_hits = query_devices(&pool, &tenant, "prod", 10)
        .await
        .expect("query_devices ok");
    assert_eq!(
        dev_hits.len(),
        1,
        "expected exactly the in-tenant device, got {dev_hits:?}",
    );
    assert_eq!(dev_hits[0].device_id, "dev-1");
    assert_eq!(dev_hits[0].machine_hostname, "prod-host-01");

    sqlx::query(
        "INSERT INTO alert_rules (rule_id, tenant_id, name) \
         VALUES ($1, $2, $3)",
    )
    .bind("rule-1")
    .bind(&tenant)
    .bind("prod-tool-deny")
    .execute(&pool)
    .await
    .expect("seed alert rule");

    // Cross-tenant — must NOT leak.
    sqlx::query(
        "INSERT INTO alert_rules (rule_id, tenant_id, name) \
         VALUES ($1, $2, $3)",
    )
    .bind("rule-other-tenant")
    .bind("00000000-0000-0000-0000-000000000099")
    .bind("prod-foreign")
    .execute(&pool)
    .await
    .expect("seed cross-tenant rule");

    let rule_hits = query_alert_rules(&pool, &tenant, "prod", 10)
        .await
        .expect("query_alert_rules ok");
    assert_eq!(
        rule_hits.len(),
        1,
        "expected exactly the in-tenant rule, got {rule_hits:?}",
    );
    assert_eq!(rule_hits[0].rule_id, "rule-1");
    assert_eq!(rule_hits[0].name, "prod-tool-deny");
}
